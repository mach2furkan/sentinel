"""Collectors of the agent.

File integrity and removable storage are driven through real files and a controlled device list. The
metric, process and connection collectors read the computer the tests run on; the checks describe the
shape and the plausible range of what they return, which is what the server depends on.
"""

import json
import os
import stat
import subprocess
import sys

import pytest

from sentinel_agent import platform_utils, storage
from sentinel_agent.collectors import integrity as integrity_module
from sentinel_agent.collectors import usb as usb_module
from sentinel_agent.collectors.integrity import IntegrityMonitor, sha256_of
from sentinel_agent.collectors.metrics import MetricsCollector
from sentinel_agent.collectors.processes import ConnectionCollector, ProcessCollector
from sentinel_agent.collectors.security import _days_since, _parse_cim_date, collect_security
from sentinel_agent.collectors.system import collect_system_info, machine_id
from sentinel_agent.collectors.usb import UsbMonitor

# Private file storage ------------------------------------------------------------


def test_private_file_replaces_the_previous_content_and_leaves_no_temporary_file(tmp_path):
    path = tmp_path / "alt" / "state.json"
    storage.write_private(path, "ilk")
    storage.write_private(path, "ikinci içerik")
    assert path.read_text(encoding="utf-8") == "ikinci içerik"
    assert os.listdir(path.parent) == ["state.json"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX izin bitleri Windows üzerinde uygulanmaz")
def test_private_file_is_readable_by_its_owner_only(tmp_path):
    path = tmp_path / "state.json"
    storage.write_private(path, "anahtar")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


# File integrity ------------------------------------------------------------------


@pytest.fixture
def watched(tmp_path):
    folder = tmp_path / "izlenen"
    folder.mkdir()
    (folder / "hosts").write_text("127.0.0.1 localhost\n", encoding="utf-8")
    (folder / "servis.conf").write_text("port=22\n", encoding="utf-8")
    return folder


def actions(events: list[dict]) -> dict[str, str]:
    return {os.path.basename(event["details"]["path"]): event["details"]["action"] for event in events
            if event["category"] == "integrity"}


def test_first_scan_records_the_reference_without_raising_alerts(tmp_path, watched):
    monitor = IntegrityMonitor([str(watched)], tmp_path / "integrity.json")
    events = monitor.scan()
    assert [event["category"] for event in events] == ["agent"]
    assert events[0]["details"] == {"files": 2}
    assert monitor.scan() == []


def test_changes_between_scans_are_reported_with_both_digests(tmp_path, watched):
    monitor = IntegrityMonitor([str(watched)], tmp_path / "integrity.json")
    monitor.scan()
    before = sha256_of(watched / "hosts")

    (watched / "hosts").write_text("127.0.0.1 localhost\n203.0.113.9 banka.example\n", encoding="utf-8")
    (watched / "servis.conf").unlink()
    (watched / "yeni.dll").write_bytes(b"\x00\x01")
    events = monitor.scan()

    assert actions(events) == {"hosts": "modified", "servis.conf": "deleted", "yeni.dll": "created"}
    by_action = {event["details"]["action"]: event for event in events}
    modified = by_action["modified"]
    assert modified["severity"] == "high"
    assert modified["details"]["old_sha256"] == before
    assert modified["details"]["new_sha256"] == sha256_of(watched / "hosts") != before
    assert by_action["deleted"]["details"]["new_sha256"] is None
    assert by_action["created"]["severity"] == "medium" and by_action["created"]["details"]["old_sha256"] is None
    assert monitor.scan() == [], "a change is reported once"


def test_reference_survives_a_restart_so_changes_made_while_stopped_are_seen(tmp_path, watched):
    state = tmp_path / "integrity.json"
    IntegrityMonitor([str(watched)], state).scan()
    (watched / "hosts").write_text("değişti\n", encoding="utf-8")

    events = IntegrityMonitor([str(watched)], state).scan()
    assert actions(events) == {"hosts": "modified"}


@pytest.mark.parametrize("content", ["{bozuk", "[1, 2]", '{"dosya": 5}'])
def test_damaged_reference_file_is_rebuilt_instead_of_stopping_the_collector(tmp_path, watched, content):
    state = tmp_path / "integrity.json"
    state.write_text(content, encoding="utf-8")
    monitor = IntegrityMonitor([str(watched)], state)
    assert [event["category"] for event in monitor.scan()] == ["agent"]
    assert set(json.loads(state.read_text(encoding="utf-8"))) == {str(watched / "hosts"), str(watched / "servis.conf")}


def test_file_that_exists_but_cannot_be_read_is_not_reported_as_deleted(tmp_path, watched, monkeypatch):
    monitor = IntegrityMonitor([str(watched)], tmp_path / "integrity.json")
    monitor.scan()
    locked = watched / "hosts"
    real = integrity_module.sha256_of
    monkeypatch.setattr(integrity_module, "sha256_of", lambda path: None if path == locked else real(path))

    assert monitor.scan() == []
    monkeypatch.undo()
    assert monitor.scan() == [], "the kept reference still matches once the file is readable again"


def test_missing_path_is_skipped_and_reported_when_it_appears(tmp_path):
    target = tmp_path / "sonradan.conf"
    monitor = IntegrityMonitor([str(target)], tmp_path / "integrity.json")
    assert monitor.scan()[0]["details"] == {"files": 0}
    target.write_text("x", encoding="utf-8")
    assert actions(monitor.scan()) == {"sonradan.conf": "created"}


def test_directories_are_followed_into_subfolders_up_to_the_file_limit(tmp_path, watched, monkeypatch):
    (watched / "alt").mkdir()
    for index in range(5):
        (watched / "alt" / f"dosya{index}").write_text(str(index), encoding="utf-8")
    monkeypatch.setattr(integrity_module, "MAX_FILES_PER_DIRECTORY", 4)
    monitor = IntegrityMonitor([str(watched)], tmp_path / "integrity.json")
    assert monitor.scan()[0]["details"] == {"files": 4}


def test_digest_matches_a_known_value_and_unreadable_files_have_none(tmp_path):
    path = tmp_path / "abc.txt"
    path.write_bytes(b"abc")
    assert sha256_of(path) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert sha256_of(tmp_path / "yok") is None
    assert sha256_of(tmp_path) is None


# Removable storage ---------------------------------------------------------------


def test_devices_present_at_start_are_not_reported_and_later_changes_are(monkeypatch):
    devices: dict[str, dict] = {"disk1": {"device": "Dahili", "serial": "", "size": 1, "mount": "/Volumes/Dahili"}}
    monkeypatch.setattr(usb_module, "_windows_devices", lambda: dict(devices))
    monkeypatch.setattr(usb_module, "_unix_devices", lambda: dict(devices))
    monitor = UsbMonitor()
    assert monitor.scan() == []

    devices["disk2"] = {"device": "KINGSTON", "serial": "AA11", "size": 32_000_000_000, "mount": "/Volumes/KINGSTON"}
    connected = monitor.scan()
    assert len(connected) == 1
    assert connected[0]["category"] == "usb" and connected[0]["severity"] == "low"
    assert connected[0]["message"] == "Harici depolama aygıtı bağlandı: KINGSTON"
    assert connected[0]["details"] == {"action": "connected", **devices["disk2"]}
    assert monitor.scan() == []

    del devices["disk2"]
    removed = monitor.scan()
    assert [(item["details"]["action"], item["severity"]) for item in removed] == [("removed", "info")]


def test_device_scan_of_this_computer_returns_well_formed_entries():
    current = usb_module._windows_devices() if platform_utils.IS_WINDOWS else usb_module._unix_devices()
    for entry in current.values():
        assert set(entry) == {"device", "serial", "size", "mount"} and entry["device"]


# Metrics, processes, connections, system: read from this computer ------------------


def test_metrics_have_the_fields_and_ranges_the_server_reads():
    collector = MetricsCollector(sensor_interval=3600)
    first = collector.collect()
    second = collector.collect()

    assert first["net_sent_rate"] == 0.0 and first["disk_write_rate"] == 0.0, "rates need two readings"
    for metrics in (first, second):
        assert 0 <= metrics["cpu_percent"] <= 100 and 0 < metrics["mem_percent"] <= 100
        assert len(metrics["cpu_per_core"]) >= 1 and metrics["mem_total"] > metrics["mem_used"] > 0
        assert metrics["uptime_seconds"] > 0
        for rate in ("net_sent_rate", "net_recv_rate", "disk_read_rate", "disk_write_rate"):
            assert metrics[rate] >= 0
        for disk in metrics["disks"]:
            assert disk["mount"] and disk["total"] > 0 and 0 <= disk["percent"] <= 100
        assert metrics["temperature_c"] is None or metrics["temperature_c"] > 0
    json.dumps(second, allow_nan=False)


def test_sessions_have_the_fields_the_server_stores(monkeypatch):
    from types import SimpleNamespace

    from sentinel_agent.collectors import system

    json.dumps(system.collect_sessions(), allow_nan=False)
    monkeypatch.setattr(system.psutil, "users", lambda: [
        SimpleNamespace(name="ayse", terminal=None, host=None, started=1797600000.0, pid=1),
        SimpleNamespace(name="root", terminal="pts/0", host="203.0.113.7", started=1797600100.0, pid=2),
    ])
    assert system.collect_sessions() == [
        {"user": "ayse", "terminal": "", "origin": "", "started": 1797600000.0},
        {"user": "root", "terminal": "pts/0", "origin": "203.0.113.7", "started": 1797600100.0},
    ]


def test_process_list_is_limited_ranked_and_includes_this_process():
    collector = ProcessCollector(limit=10_000)
    rows = collector.collect()
    assert collector.total == len(rows) > 0
    own = next(row for row in rows if row["pid"] == os.getpid())
    assert own["name"] and own["mem_bytes"] > 0 and own["threads"] >= 1
    pressure = [row["cpu"] + row["mem"] for row in rows]
    assert pressure == sorted(pressure, reverse=True)

    limited = ProcessCollector(limit=5)
    assert len(limited.collect()) == 5 and limited.total >= 5
    json.dumps(rows, allow_nan=False)


def test_connection_list_reports_a_listening_socket_opened_by_the_test():
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        with socket.create_connection(("127.0.0.1", port)) as outgoing:
            collector = ConnectionCollector(limit=5000)
            connections, listening = collector.collect()
            local_port = outgoing.getsockname()[1]

    mine = [sock for sock in listening if sock["port"] == port]
    assert mine and mine[0]["protocol"] == "TCP" and mine[0]["ip"] == "127.0.0.1" and mine[0]["pid"] == os.getpid()
    established = [conn for conn in connections if conn["remote_port"] == port and conn["local_port"] == local_port]
    assert established and established[0]["remote_ip"] == "127.0.0.1" and established[0]["process"]
    assert collector.total >= len(connections) >= 1
    assert [sock["port"] for sock in listening] == sorted(sock["port"] for sock in listening)


def test_system_information_identifies_the_computer_consistently():
    info = collect_system_info()
    assert info["hostname"] and info["os_name"] in ("Windows", "macOS", "Linux") and info["cpu_cores"] >= 1
    assert info["memory_total"] > 0 and info["agent_version"]
    assert machine_id() == machine_id() and len(machine_id()) == 40


def test_security_audit_has_every_section_on_this_platform():
    audit = collect_security()
    assert {"firewall", "antivirus", "updates", "startup_items"} <= set(audit)
    assert audit["firewall"]["enabled"] in (True, False, None)
    assert isinstance(audit["startup_items"], list)
    for item in audit["startup_items"]:
        assert {"name", "command", "location", "user"} <= set(item)
    json.dumps(audit, allow_nan=False)


@pytest.mark.parametrize(("value", "expected"), [
    ("/Date(1765670400000)/", "2025-12-14T00:00:00+00:00"),
    ("2026-12-01T08:30:00Z", "2026-12-01T08:30:00+00:00"),
    ({"DateTime": "2026-12-01T08:30:00+03:00"}, "2026-12-01T08:30:00+03:00"),
    ("/Date(bozuk)/", None), ("dün", None), (None, None), ("", None),
])
def test_dates_from_both_powershell_generations_are_parsed(value, expected):
    parsed = _parse_cim_date(value)
    assert (parsed.isoformat() if parsed else None) == expected


def test_age_in_days_treats_naive_dates_as_utc_and_is_never_negative():
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    assert _days_since(None) is None
    assert _days_since(now - timedelta(days=3, hours=1)) == 3
    assert _days_since((now - timedelta(days=2, hours=1)).replace(tzinfo=None)) == 2
    assert _days_since(now + timedelta(days=5)) == 0


# Helpers for external commands ----------------------------------------------------


def test_command_output_is_returned_and_failures_yield_none():
    assert platform_utils.run([sys.executable, "-c", "print('tamam')"]).strip() == "tamam"
    assert platform_utils.run([sys.executable, "-c", "raise SystemExit(3)"]) is None
    assert platform_utils.run(["sentinel-olmayan-komut"]) is None
    assert platform_utils.run([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.2) is None


@pytest.mark.parametrize(("output", "expected"), [
    ('{"Name": "Defender"}', {"Name": "Defender"}), ("[1, 2]", [1, 2]), ("", None), ("   \n", None), ("bozuk{", None), (None, None),
])
def test_powershell_output_is_parsed_and_anything_else_is_none(monkeypatch, output, expected):
    commands: list[list[str]] = []

    def fake_run(command, timeout=15):
        commands.append(command)
        return output

    monkeypatch.setattr(platform_utils, "run", fake_run)
    assert platform_utils.powershell_json("Get-Date") == expected
    assert commands[0][0] == "powershell.exe" and "ConvertTo-Json" in commands[0][-1]


@pytest.mark.parametrize(("output", "expected"), [
    ('{"Id": 4625}', [{"Id": 4625}]), ('[{"Id": 1}, {"Id": 2}]', [{"Id": 1}, {"Id": 2}]),
    ("", []), ("  \n", []), ("bozuk{", None), (None, None),
])
def test_powershell_records_tell_an_empty_result_from_a_failed_command(monkeypatch, output, expected):
    monkeypatch.setattr(platform_utils, "run", lambda command, timeout=15: output)
    assert platform_utils.powershell_records("Get-WinEvent") == expected


def test_single_objects_are_wrapped_into_a_list():
    assert platform_utils.as_list(None) == []
    assert platform_utils.as_list({"a": 1}) == [{"a": 1}]
    assert platform_utils.as_list([1, 2]) == [1, 2]


def test_run_passes_a_timeout_to_the_child_process(monkeypatch):
    seen = {}

    def fake(command, **options):
        seen.update(options)
        return subprocess.CompletedProcess(command, 0, stdout="tamam", stderr="")

    monkeypatch.setattr(platform_utils.subprocess, "run", fake)
    assert platform_utils.run(["komut"], timeout=7) == "tamam"
    assert seen["timeout"] == 7 and seen["capture_output"] is True

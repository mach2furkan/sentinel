import asyncio
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import httpx
import pytest

from app import detection, mutes, posture, rules, telemetry
from app.notifier import Notifier
from app.shipper import Shipper, rejected_items
from app.thresholds import DEFAULTS, validate


def sample(cpu=10.0, mem=40.0, net_sent_rate=1000.0, process_count=150):
    return SimpleNamespace(cpu=cpu, mem=mem, net_sent_rate=net_sent_rate, process_count=process_count)


def keys(findings):
    return {finding.rule_key for finding in findings}


def test_cpu_alert_requires_sustained_load():
    metrics = {"cpu_percent": 97, "mem_percent": 40}
    calm = [sample(cpu=20), sample(cpu=20)]
    busy = [sample(cpu=95), sample(cpu=96)]

    assert "perf.cpu" not in keys(detection.performance_findings(metrics, calm, DEFAULTS))
    assert "perf.cpu" in keys(detection.performance_findings(metrics, busy, DEFAULTS))


def test_single_spike_without_history_is_ignored():
    assert detection.performance_findings({"cpu_percent": 100, "mem_percent": 99}, [], DEFAULTS) == []


def test_disk_and_temperature_thresholds():
    metrics = {
        "cpu_percent": 5,
        "mem_percent": 5,
        "temperature_c": 91,
        "disks": [{"mount": "C:\\", "percent": 98}, {"mount": "D:\\", "percent": 40}],
    }
    findings = {f.rule_key: f for f in detection.performance_findings(metrics, [], DEFAULTS)}

    assert findings["perf.disk:C:\\"].severity == "high"
    assert "perf.disk:D:\\" not in findings
    assert "perf.temperature" in findings


def test_statistical_anomaly_on_upload_rate():
    calm = [sample(net_sent_rate=50_000 + i % 7 * 1000) for i in range(120)]
    # History is ordered newest first: the two most recent samples already carry the surge.
    surging = [sample(net_sent_rate=8_500_000), sample(net_sent_rate=9_200_000)] + calm

    normal = detection.performance_findings({"net_sent_rate": 60_000}, calm, DEFAULTS)
    sustained = detection.performance_findings({"net_sent_rate": 9_000_000}, surging, DEFAULTS)

    assert "anomaly.upload" not in keys(normal)
    assert "anomaly.upload" in keys(sustained)


def test_single_outlying_sample_is_not_an_anomaly():
    calm = [sample(net_sent_rate=50_000 + i % 7 * 1000) for i in range(120)]
    interrupted = [sample(net_sent_rate=9_000_000), sample(net_sent_rate=55_000)] + calm

    assert "anomaly.upload" not in keys(detection.performance_findings({"net_sent_rate": 9_000_000}, calm, DEFAULTS))
    assert "anomaly.upload" not in keys(detection.performance_findings({"net_sent_rate": 9_000_000}, interrupted, DEFAULTS))


def test_sustained_zscore_is_the_weakest_of_the_consecutive_samples():
    baseline = [100.0, 110.0, 90.0, 105.0, 95.0] * 20
    strong = detection.sustained_zscore([400.0, 380.0, 390.0], baseline)
    weak = detection.sustained_zscore([400.0, 101.0, 390.0], baseline)

    assert strong == detection._zscore(380.0, baseline)
    assert weak == detection._zscore(101.0, baseline) < 1


def test_surging_samples_do_not_dilute_their_own_baseline():
    calm = [sample(cpu=20.0 + i % 5) for i in range(120)]
    history = [sample(cpu=85.0), sample(cpu=88.0)] + calm
    finding = next(
        f for f in detection.performance_findings({"cpu_percent": 86}, history, DEFAULTS) if f.rule_key == "anomaly.cpu"
    )

    assert finding.details["baseline_mean"] == 22.0
    assert finding.details["samples"] == 3


def test_anomaly_needs_enough_baseline():
    history = [sample(net_sent_rate=50_000) for _ in range(10)]
    assert detection.performance_findings({"net_sent_rate": 9_000_000}, history, DEFAULTS) == []


def test_small_deviation_on_flat_baseline_is_not_an_anomaly():
    history = [sample(cpu=60.0) for _ in range(120)]
    assert "anomaly.cpu" not in keys(detection.performance_findings({"cpu_percent": 63}, history, DEFAULTS))


def test_suspicious_and_temp_directory_processes():
    processes = [
        {"pid": 1, "name": "chrome.exe", "exe": r"C:\Program Files\Google\Chrome\chrome.exe"},
        {"pid": 2, "name": "Mimikatz.exe", "exe": r"C:\Tools\mimikatz.exe"},
        {"pid": 3, "name": "setup.exe", "exe": r"C:\Users\ali\AppData\Local\Temp\setup.exe"},
    ]
    findings = {f.rule_key: f for f in detection.process_findings(processes, DEFAULTS)}

    assert findings["proc.suspicious:mimikatz.exe"].severity == "critical"
    assert findings["proc.tempdir:setup.exe"].severity == "medium"
    assert len(findings) == 2


def test_network_rules_ignore_loopback_and_flag_external():
    connections = [
        {"remote_ip": "127.0.0.1", "remote_port": 4444, "process": "dev.exe"},
        {"remote_ip": "185.220.101.44", "remote_port": 4444, "process": "evil.exe"},
        {"remote_ip": "142.250.187.110", "remote_port": 443, "process": "chrome.exe"},
    ]
    listening = [
        {"ip": "0.0.0.0", "port": 3389, "process": "svchost.exe"},
        {"ip": "127.0.0.1", "port": 23, "process": "telnetd"},
    ]
    found = keys(detection.network_findings(connections, listening, DEFAULTS))

    assert found == {"net.port:4444:evil.exe", "net.listen:3389"}


def test_security_audit_distinguishes_unknown_from_disabled():
    unknown = {"firewall": {"enabled": None}, "antivirus": {"enabled": None}, "updates": {"days_since": None}}
    assert detection.security_findings(unknown, DEFAULTS) == []

    bad = {
        "firewall": {"enabled": False, "profiles": [{"name": "Public", "enabled": False}]},
        "antivirus": {"name": "Microsoft Defender", "enabled": True, "realtime": False, "definitions_age_days": 20},
        "updates": {"days_since": 90},
    }
    assert keys(detection.security_findings(bad, DEFAULTS)) == {
        "sec.firewall", "sec.realtime", "sec.definitions", "sec.updates",
    }


def test_new_startup_item_is_reported_once_baseline_exists():
    item = {"name": "Updater", "command": r"C:\Temp\u.exe"}
    assert detection.startup_findings(None, {"startup_items": [item]}) == []
    assert detection.startup_findings({"startup_items": [item]}, {"startup_items": [item]}) == []

    findings = detection.startup_findings({"startup_items": []}, {"startup_items": [item]})
    assert keys(findings) == {"evt.startup:Updater"}


def test_agent_events_mapped_to_alerts():
    integrity = detection.event_finding("integrity", "high", "degisti", {"path": "/etc/hosts", "action": "modified"})
    usb_in = detection.event_finding("usb", "low", "baglandi", {"action": "connected", "device": "Kingston"})
    usb_out = detection.event_finding("usb", "info", "cikarildi", {"action": "removed", "device": "Kingston"})

    assert integrity.rule_key == "evt.integrity:/etc/hosts"
    assert usb_in.rule_key == "evt.usb:Kingston"
    assert usb_out is None


def test_threshold_validation():
    clean = validate({"cpu_percent": "85", "zscore": 2, "suspicious_ports": ["22", 4444, 99999], "unknown": 1})
    assert clean == {"cpu_percent": 85, "zscore": 2.0, "suspicious_ports": [22, 4444]}

    with pytest.raises(ValueError):
        validate({"cpu_percent": 0})


# Robust baseline ----------------------------------------------------------------


def test_robust_score_ignores_outliers_inside_the_baseline():
    clean = [100.0, 104.0, 96.0, 102.0, 98.0] * 20
    contaminated = clean[:90] + [5000.0] * 10

    classical = detection._zscore(400.0, contaminated)
    robust = detection._zscore(400.0, contaminated, robust=True)

    assert robust == detection._zscore(400.0, clean, robust=True)
    assert classical < robust / 5


def test_robust_baseline_is_an_explicit_option():
    calm = [sample(cpu=20.0 + i % 5) for i in range(120)]
    history = [sample(cpu=85.0), sample(cpu=88.0)] + calm
    thresholds = {**DEFAULTS, "robust_baseline": True}

    finding = next(
        f for f in detection.performance_findings({"cpu_percent": 86}, history, thresholds) if f.rule_key == "anomaly.cpu"
    )
    assert finding.details["baseline_mean"] == 22.0


# Failed sign-ins -----------------------------------------------------------------


def test_burst_of_failed_sign_ins():
    limit = DEFAULTS["failed_logins"]
    assert detection.auth_failure_finding(limit - 1, {}, DEFAULTS) is None
    finding = detection.auth_failure_finding(limit, {"user": "admin", "address": "203.0.113.5"}, DEFAULTS)

    assert finding.rule_key == "evt.auth.bruteforce"
    assert finding.details["pattern"] == "burst"
    assert finding.details["window_minutes"] == DEFAULTS["failed_login_window_minutes"]
    assert finding.details["address"] == "203.0.113.5"


def test_slow_series_is_caught_by_the_long_window():
    assert detection.auth_failure_finding(1, {}, DEFAULTS, sustained=9) is None
    finding = detection.auth_failure_finding(1, {}, DEFAULTS, sustained=10)

    assert finding.rule_key == "evt.auth.bruteforce"
    assert finding.details["pattern"] == "slow"
    assert finding.details["count"] == 10
    assert finding.details["window_minutes"] == DEFAULTS["failed_login_slow_window_minutes"]


def test_many_targeted_accounts_are_mentioned():
    few = detection.auth_failure_finding(9, {}, DEFAULTS, sustained=9, users=2)
    many = detection.auth_failure_finding(9, {}, DEFAULTS, sustained=9, users=6)

    assert "farklı kullanıcı" not in few.description
    assert "6 farklı kullanıcı" in many.description


def test_failures_are_counted_in_both_windows():
    from datetime import datetime, timedelta, timezone

    now = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
    rows = [
        (now - timedelta(minutes=2), "admin", "203.0.113.5"),
        (now - timedelta(minutes=8), "yedek", "203.0.113.5"),
        (now - timedelta(minutes=25), "admin", "198.51.100.9"),
        (now - timedelta(minutes=59), None, None),
        (now - timedelta(minutes=61), "eski", "203.0.113.5"),
    ]

    summary = detection.summarize_auth_failures(rows, now, DEFAULTS)

    assert summary == {"burst": 2, "sustained": 4, "users": 2, "address": "203.0.113.5"}


# Trend rules ------------------------------------------------------------------


def timed(now, seconds_ago, mem=40.0, disk=50.0):
    return SimpleNamespace(cpu=10.0, mem=mem, net_sent_rate=1000.0, process_count=150, disk=disk, ts=now - timedelta(seconds=seconds_ago))


def test_linear_trend_recovers_slope_and_fit():
    slope, fit = detection.linear_trend([(x, 2.0 * x + 1.0) for x in range(10)])
    assert slope == pytest.approx(2.0)
    assert fit == pytest.approx(1.0)
    assert detection.linear_trend([(x, 5.0) for x in range(10)]) == (0.0, 0.0)
    assert detection.linear_trend([(1.0, 1.0)]) == (0.0, 0.0)


def test_steady_memory_growth_is_forecast_before_the_threshold():
    now = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
    # Forty minutes of history rising half a point per minute: 60 percent then, 80 percent now.
    history = [timed(now, s, mem=80.0 - s / 120) for s in range(5, 2400, 5)]
    findings = detection.trend_findings({"mem_percent": 80.0}, history, now, DEFAULTS)

    assert keys(findings) == {"trend.memory"}
    details = findings[0].details
    assert details["rate_per_hour"] == pytest.approx(30.0, abs=0.5)
    assert details["minutes_left"] == pytest.approx(20, abs=1)


def test_flat_or_noisy_memory_gives_no_forecast():
    now = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
    flat = [timed(now, s, mem=70.0 + (1.5 if (s // 5) % 2 else -1.5)) for s in range(5, 3600, 5)]
    assert detection.trend_findings({"mem_percent": 70.0}, flat, now, DEFAULTS) == []
    # A rise that is real but too slow to reach the threshold within the horizon.
    slow = [timed(now, s, mem=50.0 - s / 600) for s in range(5, 3600, 5)]
    assert detection.trend_findings({"mem_percent": 50.0}, slow, now, DEFAULTS) == []


def test_trend_needs_enough_history_and_time_stamps():
    now = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
    short = [timed(now, s, mem=80.0 - s / 60) for s in range(5, 600, 5)]
    assert detection.trend_findings({"mem_percent": 80.0}, short, now, DEFAULTS) == []
    assert detection.trend_findings({"mem_percent": 80.0}, [sample() for _ in range(500)], now, DEFAULTS) == []


def test_filling_disk_is_forecast():
    now = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
    # Two points per hour: 76 percent an hour ago, 78 now, full in 11 hours.
    history = [timed(now, s, disk=78.0 - s / 1800) for s in range(5, 3600, 5)]
    findings = detection.trend_findings({"mem_percent": 40.0, "disks": [{"mount": "/", "percent": 78.0}]}, history, now, DEFAULTS)

    assert keys(findings) == {"trend.disk"}
    assert findings[0].details["minutes_left"] == pytest.approx(660, abs=10)
    assert findings[0].severity == "medium"


# New listening ports, clock, distributed sign-in failures ----------------------


def test_new_external_listening_port_is_reported_once_a_previous_list_exists():
    before = [{"ip": "0.0.0.0", "port": 445, "process": "System"}]
    after = before + [
        {"ip": "0.0.0.0", "port": 4444, "process": "nc.exe"},
        {"ip": "127.0.0.1", "port": 5000, "process": "dev"},
        {"ip": "0.0.0.0", "port": 51234, "process": "chrome"},
    ]
    assert detection.new_listener_findings(None, after) == []
    assert keys(detection.new_listener_findings(before, after)) == {"evt.listen.new:4444"}
    assert detection.new_listener_findings(after, after) == []


def test_clock_skew_is_reported_in_both_directions():
    now = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
    assert detection.clock_finding(now - timedelta(seconds=20), now, DEFAULTS) is None
    behind = detection.clock_finding(now - timedelta(minutes=10), now, DEFAULTS)
    ahead = detection.clock_finding(now + timedelta(minutes=10), now, DEFAULTS)
    assert behind.details["skew_seconds"] == -600 and "geride" in behind.description
    assert ahead.details["skew_seconds"] == 600 and "ileride" in ahead.description


def test_distributed_sign_in_failures_need_several_hosts_and_attempts():
    assert detection.distributed_auth_finding("198.51.100.7", 2, 50, DEFAULTS) is None
    assert detection.distributed_auth_finding("198.51.100.7", 3, 5, DEFAULTS) is None
    assert detection.distributed_auth_finding("", 5, 50, DEFAULTS) is None
    finding = detection.distributed_auth_finding("198.51.100.7", 3, 6, DEFAULTS)
    assert finding.rule_key == "evt.auth.distributed:198.51.100.7"
    assert finding.severity == "critical"


# Hardware state, restarts and identity ------------------------------------------


def test_swap_counts_only_while_memory_is_under_pressure():
    full = {"swap_total": 4 * 2**30, "swap_percent": 92}

    assert "perf.swap" in keys(detection.performance_findings({**full, "mem_percent": 88}, [], DEFAULTS))
    # Swap left over from an earlier peak, with memory free again.
    assert "perf.swap" not in keys(detection.performance_findings({**full, "mem_percent": 40}, [], DEFAULTS))
    half = {"swap_total": 4 * 2**30, "swap_percent": 60, "mem_percent": 88}
    assert "perf.swap" not in keys(detection.performance_findings(half, [], DEFAULTS))
    # A computer without swap reports a total of zero.
    none = {"swap_total": 0, "swap_percent": 100, "mem_percent": 95}
    assert "perf.swap" not in keys(detection.performance_findings(none, [], DEFAULTS))


def test_gpu_temperature_battery_and_uptime():
    hot = {"gpu": {"name": "RTX", "temperature_c": 93}, "battery": {"percent": 9, "plugged": False}, "uptime_seconds": 75 * 86400}
    fine = {"gpu": {"name": "RTX", "temperature_c": 60}, "battery": {"percent": 9, "plugged": True}, "uptime_seconds": 3 * 86400}

    findings = {f.rule_key: f for f in detection.performance_findings(hot, [], DEFAULTS)}
    assert {"perf.gpu_temperature", "perf.battery", "perf.uptime"} <= set(findings)
    assert findings["perf.gpu_temperature"].severity == "high"
    assert findings["perf.uptime"].details["days"] == 75
    # A low battery that is charging is not a problem.
    assert detection.performance_findings(fine, [], DEFAULTS) == []
    assert detection.performance_findings({"battery": {"percent": 80, "plugged": False}}, [], DEFAULTS) == []


def test_readings_of_another_shape_are_ignored():
    broken = {"gpu": "yok", "battery": [1, 2], "uptime_seconds": "uzun", "swap_percent": None, "swap_total": "çok"}

    assert detection.performance_findings(broken, [], DEFAULTS) == []
    assert detection.performance_findings({"gpu": {"temperature_c": None}, "battery": {"plugged": False}}, [], DEFAULTS) == []


def test_restart_is_recognized_by_a_falling_uptime():
    finding = detection.reboot_finding({"uptime_seconds": 90_000}, {"uptime_seconds": 45})

    assert finding.rule_key == "evt.reboot"
    assert finding.details == {"previous_uptime_seconds": 90_000, "uptime_seconds": 45}
    assert detection.reboot_finding({"uptime_seconds": 90_000}, {"uptime_seconds": 90_005}) is None
    # A clock correction moves the computed uptime back by a few seconds.
    assert detection.reboot_finding({"uptime_seconds": 90_000}, {"uptime_seconds": 89_990}) is None
    assert detection.reboot_finding(None, {"uptime_seconds": 45}) is None
    assert detection.reboot_finding({"uptime_seconds": 90_000}, {}) is None


def test_changed_hostname():
    finding = detection.hostname_finding("MUHASEBE-01", "LAB-7")

    assert finding.rule_key == "evt.host.renamed"
    assert finding.details == {"previous": "MUHASEBE-01", "current": "LAB-7"}
    assert detection.hostname_finding("MUHASEBE-01", "muhasebe-01") is None
    assert detection.hostname_finding("bilinmiyor", "LAB-7") is None
    assert detection.hostname_finding("MUHASEBE-01", "") is None


# Masquerading, scanning and shells ----------------------------------------------


def test_system_process_name_outside_the_system_directory():
    processes = [
        {"pid": 1, "name": "svchost.exe", "exe": "C:\\Windows\\System32\\svchost.exe"},
        {"pid": 2, "name": "explorer.exe", "exe": "C:\\Windows\\explorer.exe"},
        {"pid": 3, "name": "lsass.exe", "exe": "C:\\Users\\Public\\lsass.exe"},
        {"pid": 4, "name": "csrss.exe", "exe": "C:\\Windows\\Temp\\csrss.exe"},
        {"pid": 5, "name": "sshd", "exe": "/usr/sbin/sshd"},
        {"pid": 6, "name": "cron", "exe": "/home/user/.cache/cron"},
        # The path of a process the agent may not inspect is empty.
        {"pid": 7, "name": "winlogon.exe", "exe": ""},
        {"pid": 8, "name": "notepad.exe", "exe": "C:\\Users\\Public\\notepad.exe"},
    ]
    findings = {f.rule_key: f for f in detection.process_findings(processes, DEFAULTS)}

    assert set(findings) == {"proc.masquerade:lsass.exe", "proc.masquerade:csrss.exe", "proc.masquerade:cron"}
    assert findings["proc.masquerade:lsass.exe"].severity == "critical"


def connection(process, remote_ip, remote_port):
    return {"process": process, "remote_ip": remote_ip, "remote_port": remote_port, "pid": 100}


def test_one_process_reaching_many_internal_hosts_on_one_port():
    sweep = [connection("worm.exe", f"10.0.3.{index}", 445) for index in range(1, 26)]
    # A browser holds as many connections, but to public addresses.
    browsing = [connection("chrome.exe", f"93.184.216.{index}", 443) for index in range(1, 40)]
    # Different processes that each reach a few computers do not add up.
    spread = [connection(f"app{index}.exe", f"10.0.3.{index}", 445) for index in range(1, 26)]

    findings = {f.rule_key: f for f in detection.network_findings(sweep + browsing, [], DEFAULTS)}
    assert set(findings) == {"net.scan:445:worm.exe"}
    assert findings["net.scan:445:worm.exe"].details["hosts"] == 25
    assert detection.network_findings(spread, [], DEFAULTS) == []
    assert detection.network_findings(sweep[:19], [], DEFAULTS) == []


def test_one_process_trying_many_ports_of_one_address():
    probing = [connection("scan", "203.0.113.5", port) for port in range(8000, 8020)]
    # Several connections to the same port are one port.
    repeated = [connection("backup", "203.0.113.5", 443) for _ in range(40)]

    findings = {f.rule_key: f for f in detection.network_findings(probing, [], DEFAULTS)}
    assert set(findings) == {"net.sweep:203.0.113.5:scan"}
    assert findings["net.sweep:203.0.113.5:scan"].details["ports"] == 20
    assert detection.network_findings(repeated, [], DEFAULTS) == []
    assert detection.network_findings([connection("scan", "127.0.0.1", port) for port in range(20, 60)], [], DEFAULTS) == []


def test_command_interpreter_with_a_network_connection():
    connections = [
        connection("bash", "198.51.100.20", 8443),
        connection("PowerShell.exe", "198.51.100.21", 443),
        connection("sh", "127.0.0.1", 5000),
        connection("python3", "198.51.100.22", 443),
    ]
    findings = {f.rule_key: f for f in detection.network_findings(connections, [], DEFAULTS)}

    assert set(findings) == {"net.shell:bash", "net.shell:powershell.exe"}
    assert findings["net.shell:bash"].details["remote_port"] == 8443


# Security posture and log records -----------------------------------------------


def test_disabled_uac_and_autorun_from_a_temporary_directory():
    audit = {
        "uac_enabled": False,
        "startup_items": [
            {"name": "OneDrive", "command": "C:\\Program Files\\OneDrive\\OneDrive.exe /background"},
            {"name": "Updater", "command": "C:\\Users\\a\\AppData\\Local\\Temp\\upd.exe -s"},
            {"name": "helper", "command": "/bin/sh /tmp/.x/run.sh"},
            {"name": "empty", "command": None},
        ],
    }
    findings = {f.rule_key: f for f in detection.security_findings(audit, DEFAULTS)}

    assert set(findings) == {"sec.uac", "sec.autorun:Updater", "sec.autorun:helper"}
    # Platforms without UAC report None, which is unknown and not disabled.
    assert detection.security_findings({"uac_enabled": None, "startup_items": []}, DEFAULTS) == []
    assert detection.security_findings({"uac_enabled": True}, DEFAULTS) == []


def test_deleted_account_and_sensitive_privileged_command():
    deleted = detection.event_finding("log", "medium", "Hesap silindi", {"kind": "account_deleted", "user": "stajyer"})
    assert deleted.rule_key == "evt.log.account_deleted:stajyer"

    def sudo(command):
        return detection.privilege_finding("sudo", {"kind": "privilege_use", "user": "ayse", "command": command}, DEFAULTS)

    finding = sudo("/usr/sbin/USERADD -m -G sudo yedek")
    assert finding.rule_key == "evt.log.privilege:ayse"
    assert finding.details["match"] == "useradd"
    assert sudo("/usr/bin/apt update") is None
    assert sudo("") is None
    assert detection.privilege_finding("x", {"kind": "auth_failure", "command": "visudo"}, DEFAULTS) is None
    # An emptied watch list turns the rule off.
    off = {**DEFAULTS, "sensitive_commands": []}
    assert detection.privilege_finding("x", {"kind": "privilege_use", "command": "visudo"}, off) is None


def test_many_watched_files_changing_at_once():
    assert detection.integrity_burst_finding(9, DEFAULTS) is None
    finding = detection.integrity_burst_finding(10, DEFAULTS)
    assert finding.rule_key == "evt.integrity.mass"
    assert finding.severity == "critical"
    assert finding.details == {"count": 10, "threshold": 10}


def test_new_settings_are_validated_like_the_others():
    clean = validate({"sensitive_commands": [" Visudo ", "", "chmod 777"], "scan_hosts": "30", "swap_percent": 85.0})

    assert clean == {"sensitive_commands": ["chmod 777", "visudo"], "scan_hosts": 30, "swap_percent": 85}
    with pytest.raises(ValueError):
        validate({"sweep_ports": 0})


# Process lineage, droppers and spreading threats --------------------------------


def test_command_interpreter_started_by_a_document_or_a_web_server():
    processes = [
        {"pid": 10, "ppid": 1, "name": "WINWORD.EXE"},
        {"pid": 11, "ppid": 10, "name": "powershell.exe"},
        {"pid": 20, "ppid": 1, "name": "nginx"},
        {"pid": 21, "ppid": 20, "name": "sh"},
        {"pid": 30, "ppid": 1, "name": "php-fpm8.2"},
        {"pid": 31, "ppid": 30, "name": "bash"},
        # A shell started from a terminal, and a document program that started something else.
        {"pid": 40, "ppid": 1, "name": "Terminal"},
        {"pid": 41, "ppid": 40, "name": "zsh"},
        {"pid": 50, "ppid": 10, "name": "splwow64.exe"},
        # The parent is not in the reported list.
        {"pid": 60, "ppid": 999, "name": "cmd.exe"},
    ]
    findings = {f.rule_key: f for f in detection.process_findings(processes, DEFAULTS)}

    assert set(findings) == {"proc.office_shell:winword.exe", "proc.webshell:nginx", "proc.webshell:php-fpm8.2"}
    assert findings["proc.office_shell:winword.exe"].details["ppid"] == 10
    assert all(finding.severity == "critical" for finding in findings.values())


def test_double_extension_hidden_file_and_remote_access_tool():
    processes = [
        {"pid": 1, "name": "Fatura.PDF.exe", "exe": "C:\\Users\\a\\Downloads\\Fatura.PDF.exe"},
        {"pid": 2, "name": "setup.v2.exe", "exe": "C:\\Users\\a\\Downloads\\setup.v2.exe"},
        {"pid": 3, "name": ".kworker", "exe": "/home/a/.kworker"},
        # A hidden directory is an ordinary place for programs; only a hidden file counts.
        {"pid": 4, "name": "uv", "exe": "/home/a/.local/bin/uv"},
        {"pid": 5, "name": "AnyDesk.exe", "exe": "C:\\Program Files\\AnyDesk\\AnyDesk.exe"},
    ]
    findings = {f.rule_key: f for f in detection.process_findings(processes, DEFAULTS)}

    assert set(findings) == {"proc.double_ext:fatura.pdf.exe", "proc.hidden:.kworker", "proc.remote:anydesk.exe"}
    assert findings["proc.remote:anydesk.exe"].severity == "medium"
    assert detection.process_findings(processes[4:], {**DEFAULTS, "remote_access_tools": []}) == []


def test_program_in_a_temporary_directory_that_reaches_the_internet():
    processes = [
        {"pid": 7, "name": "upd.exe", "exe": "C:\\Users\\a\\AppData\\Local\\Temp\\upd.exe"},
        {"pid": 8, "name": "chrome.exe", "exe": "C:\\Program Files\\Google\\chrome.exe"},
        {"pid": 9, "name": "build", "exe": "/tmp/build"},
    ]
    connections = [
        {"pid": 7, "remote_ip": "8.8.8.8", "remote_port": 443},
        {"pid": 8, "remote_ip": "8.8.4.4", "remote_port": 443},
        # A build tool in /tmp that talks to a computer of the same network.
        {"pid": 9, "remote_ip": "10.0.0.5", "remote_port": 8080},
    ]
    findings = detection.dropper_findings(processes, connections)

    assert keys(findings) == {"corr.dropper:upd.exe"}
    assert findings[0].details["remote_ip"] == "8.8.8.8"
    assert detection.dropper_findings(processes, []) == []


def test_same_malicious_process_on_several_hosts():
    found = detection.process_findings([{"pid": 1, "name": "xmrig.exe"}, {"pid": 2, "name": "AnyDesk.exe"}], DEFAULTS)

    # Only the malicious finding is looked up on the other hosts.
    assert detection.outbreak_candidates(found) == ["proc.suspicious:xmrig.exe"]
    assert detection.outbreak_findings(found, {"proc.suspicious:xmrig.exe": 1}, DEFAULTS) == []
    spreading = detection.outbreak_findings(found, {"proc.suspicious:xmrig.exe": 2, "proc.remote:anydesk.exe": 9}, DEFAULTS)
    assert keys(spreading) == {"corr.outbreak:proc.suspicious:xmrig.exe"}
    assert spreading[0].details["hosts"] == 3


def test_alerts_that_span_several_attack_stages_form_a_chain():
    # Credential access, defense evasion and impact.
    alerts = [("evt.auth.bruteforce", "high"), ("sec.antivirus", "critical"), ("evt.integrity.mass", "critical")]

    finding = detection.chain_finding(alerts, DEFAULTS)
    assert finding.rule_key == "corr.chain"
    assert finding.details["tactics"] == ["defense-evasion", "credential-access", "impact"]
    assert "Kimlik Bilgisi Erişimi" in finding.description
    # Two stages are not a chain, and neither are several alerts of one stage.
    assert detection.chain_finding(alerts[:2], DEFAULTS) is None
    assert detection.chain_finding([("sec.antivirus", "critical"), ("sec.firewall", "high"), ("sec.realtime", "high")], DEFAULTS) is None
    # Alerts below high and alerts without a technique are no stage; the chain does not count itself.
    weak = [("evt.auth.bruteforce", "high"), ("sec.antivirus", "critical"), ("evt.usb:disk", "low"), ("perf.disk:/", "high")]
    assert detection.chain_finding(weak, DEFAULTS) is None
    assert detection.chain_finding([*alerts[:2], ("corr.chain", "critical")], DEFAULTS) is None


def test_every_technique_of_the_catalogue_has_a_tactic():
    for rule in rules.RULES:
        for technique, _ in rule.mitre:
            assert rules.TECHNIQUE_TACTIC.get(technique.split(".")[0]) in rules.TACTICS, technique
    assert rules.tactics_for("net.scan:445:a.exe") == ["discovery", "lateral-movement"]
    assert rules.tactics_for("perf.memory") == []

    columns = rules.matrix({"evt.auth.bruteforce": 2, "evt.log.lockout": 1}, {"evt.auth.bruteforce": 5})
    assert [column["id"] for column in columns] == list(rules.TACTICS)
    credentials = next(column for column in columns if column["id"] == "credential-access")
    brute_force = next(item for item in credentials["techniques"] if item["id"] == "T1110")
    assert brute_force["active"] == 3 and brute_force["recent"] == 5
    assert {entry["key"] for entry in brute_force["rules"]} == {
        "evt.auth.bruteforce", "evt.log.lockout", "evt.auth.success", "evt.auth.targeted",
    }
    assert all(column["techniques"] for column in columns)


# Internet facing connections -----------------------------------------------------


def test_file_sharing_and_remote_access_across_the_internet():
    connections = [
        {"process": "System", "remote_ip": "8.8.8.8", "remote_port": 445, "local_port": 50123},
        {"process": "System", "remote_ip": "10.0.0.8", "remote_port": 445, "local_port": 50124},
        {"process": "svchost.exe", "remote_ip": "1.1.1.1", "remote_port": 61022, "local_port": 3389},
        {"process": "svchost.exe", "remote_ip": "192.168.1.20", "remote_port": 61023, "local_port": 3389},
    ]
    findings = {f.rule_key: f for f in detection.network_findings(connections, [], DEFAULTS)}

    assert set(findings) == {"net.smb:system", "net.inbound:3389"}
    assert findings["net.inbound:3389"].details["remote_ip"] == "1.1.1.1"


def test_command_interpreter_that_listens_on_a_port():
    listening = [
        {"process": "bash", "ip": "0.0.0.0", "port": 4545},
        {"process": "sh", "ip": "127.0.0.1", "port": 4546},
        {"process": "sshd", "ip": "0.0.0.0", "port": 22},
    ]
    findings = detection.network_findings([], listening, DEFAULTS)

    assert keys(findings) == {"net.bindshell:4545"}
    assert findings[0].severity == "critical"


def test_connection_to_a_blocked_address_or_range():
    watch = {**DEFAULTS, "blocked_addresses": ["203.0.113.0/24", "2001:db8::1", "bozuk-kayıt", "10.9.9.9"]}
    connections = [
        connection("a.exe", "203.0.113.77", 443), connection("a.exe", "198.51.100.1", 443),
        connection("b", "10.9.9.9", 22), connection("c", "2001:db8::1", 443), connection("d", "adres-değil", 1),
    ]

    assert keys(detection.network_findings(connections, [], watch)) == {
        "net.blocked:203.0.113.77", "net.blocked:10.9.9.9", "net.blocked:2001:db8::1",
    }
    assert detection.network_findings(connections, [], DEFAULTS) == []


def test_mining_pool_port_counts_only_under_processor_load():
    connections = [connection("xm", "8.8.8.8", 3333)]

    assert keys(detection.network_findings(connections, [], DEFAULTS, cpu=96.0)) == {"net.mining:3333:xm"}
    assert detection.network_findings(connections, [], DEFAULTS, cpu=12.0) == []
    assert detection.network_findings(connections, [], DEFAULTS) == []
    assert detection.network_findings([connection("xm", "10.0.0.3", 3333)], [], DEFAULTS, cpu=96.0) == []


# Hardening score ----------------------------------------------------------------


def test_hardening_score_weighs_the_checks_that_could_be_read():
    hardened = {
        "firewall": {"enabled": True}, "antivirus": {"name": "Defender", "enabled": True, "realtime": True, "definitions_age_days": 1},
        "updates": {"days_since": 3}, "uac_enabled": True, "startup_items": [],
    }
    result = posture.evaluate(hardened, {"listening": [{"ip": "0.0.0.0", "port": 443}]}, {"disks": [{"percent": 40}]}, DEFAULTS)
    assert result["score"] == 100 and result["grade"] == "A" and result["failed"] == 0

    weak = {**hardened, "firewall": {"enabled": False}, "uac_enabled": False,
            "startup_items": [{"name": "x", "command": "/tmp/x"}]}
    result = posture.evaluate(weak, {"listening": [{"ip": "0.0.0.0", "port": 3389}]}, {"disks": [{"percent": 95}]}, DEFAULTS)
    failed = {check["key"] for check in result["checks"] if check["status"] == "fail"}
    assert failed == {"firewall", "uac", "autorun", "services", "disk"}
    assert result["score"] == 50 and result["grade"] == "D"
    assert next(check for check in result["checks"] if check["key"] == "services")["note"] == "3389"

    # What the agent could not read is left out of the score instead of counting against the host.
    linux = {"firewall": {"enabled": True}, "antivirus": {"enabled": None}, "updates": {"days_since": 200}, "uac_enabled": None}
    result = posture.evaluate(linux, None, None, DEFAULTS)
    assert result["unknown"] == 7 and result["score"] == round(20 * 100 / 35)
    assert posture.evaluate(None, None, None, DEFAULTS)["score"] is None
    assert posture.evaluate("bozuk", ["x"], 3, DEFAULTS)["score"] is None


# Rule catalogue and mutes -------------------------------------------------------


def test_every_rule_key_the_engine_produces_is_in_the_catalogue():
    produced = [
        "perf.cpu", "perf.memory", "perf.disk:C:\\", "perf.temperature", "anomaly.cpu", "anomaly.memory", "anomaly.upload",
        "anomaly.processes", "trend.memory", "trend.disk", "proc.suspicious:xmrig.exe", "proc.tempdir:a.exe",
        "net.port:4444:nc.exe", "net.listen:3389", "net.count", "evt.listen.new:4444", "sec.firewall", "sec.antivirus",
        "sec.realtime", "sec.definitions", "sec.updates", "evt.startup:x", "evt.integrity:/etc/hosts", "evt.usb:disk",
        "evt.log.audit_cleared", "evt.log.audit_policy", "evt.log.service:svc", "evt.log.account:u", "evt.log.group:g:m",
        "evt.log.lockout:u", "evt.auth.bruteforce", "evt.auth.distributed:1.2.3.4", "agent.offline", "agent.clock",
        "perf.gpu_temperature", "perf.swap", "perf.battery", "perf.uptime", "proc.masquerade:svchost.exe",
        "net.scan:445:a.exe", "net.sweep:10.0.0.9:a.exe", "net.shell:bash", "sec.uac", "sec.autorun:x",
        "evt.integrity.mass", "evt.log.account_deleted:u", "evt.log.privilege:u", "evt.reboot", "evt.host.renamed",
        "proc.office_shell:winword.exe", "proc.webshell:nginx", "proc.double_ext:a.pdf.exe", "proc.hidden:.x",
        "proc.remote:anydesk.exe", "corr.dropper:a.exe", "corr.outbreak:proc.suspicious:xmrig.exe", "corr.chain",
        "net.smb:a.exe", "net.inbound:3389", "net.bindshell:4444", "net.blocked:203.0.113.5", "net.mining:3333:a.exe",
        "evt.auth.success:u", "evt.session.origin:u@203.0.113.5", "corr.session.spread:u", "evt.account.admin:u",
        "drift.listening:TCP/8080", "drift.startup:x", "agent.collector:logs",
    ]
    for key in produced:
        assert rules.find_rule(key) is not None, key
    assert rules.find_rule("evt.log.service:svc").key == "evt.log.service"
    # A longer key that begins like a shorter one names its own rule.
    assert rules.find_rule("evt.integrity.mass").key == "evt.integrity.mass"
    assert rules.find_rule("evt.integrity:/etc/hosts").key == "evt.integrity"
    assert rules.find_rule("evt.log.account_deleted:u").key == "evt.log.account_deleted"
    assert rules.find_rule("evt.log.account:u").key == "evt.log.account"
    assert rules.find_rule("evt.auth.success:u").key == "evt.auth.success"
    assert rules.find_rule("agent.collector:logs").key == "agent.collector"
    assert rules.find_rule("bilinmeyen.kural") is None
    assert {item["id"] for item in rules.mitre_for("evt.auth.bruteforce")} == {"T1110", "T1110.003"}
    assert len({rule.key for rule in rules.RULES}) == len(rules.RULES)


def test_catalogue_settings_exist_in_the_defaults():
    for item in rules.catalogue(DEFAULTS):
        assert all(value is not None for value in item["settings"].values()), item["key"]
        assert item["kind"] in ("state", "event")


def test_mute_matches_by_prefix_host_and_time():
    now = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
    later, earlier = now + timedelta(hours=1), now - timedelta(seconds=1)
    assert mutes.is_muted([(None, "perf.", later)], "h1", "perf.cpu", now)
    assert mutes.is_muted([("h1", "evt.usb", later)], "h1", "evt.usb:disk", now)
    assert not mutes.is_muted([("h2", "evt.usb", later)], "h1", "evt.usb:disk", now)
    assert not mutes.is_muted([(None, "perf.", earlier)], "h1", "perf.cpu", now)
    assert not mutes.is_muted([(None, "perf.", later)], "h1", "sec.firewall", now)


# Webhook notifications and metrics text ------------------------------------------


def test_webhook_receives_alerts_at_or_above_the_minimum_severity():
    received = []

    def handler(request: httpx.Request) -> httpx.Response:
        received.append(json.loads(request.content))
        return httpx.Response(200)

    async def scenario() -> Notifier:
        notifier = Notifier("http://alici.test/hook", "high", httpx.MockTransport(handler))
        notifier.enqueue({"severity": "medium", "title": "Orta", "hostname": "PC-1"})
        notifier.enqueue({"severity": "critical", "title": "Şüpheli süreç", "hostname": "PC-1", "description": "xmrig",
                          "mitre": [{"id": "T1496", "name": "Resource Hijacking"}]})
        async with httpx.AsyncClient(transport=notifier.transport) as client:
            await notifier.flush(client)
        return notifier

    notifier = asyncio.run(scenario())
    assert notifier.sent == 1 and len(received) == 1
    assert received[0]["text"].startswith("[Kritik] PC-1: Şüpheli süreç")
    assert "T1496" in received[0]["text"]
    assert received[0]["alert"]["severity"] == "critical"


def test_failed_webhook_delivery_is_retried_and_then_dropped():
    async def scenario() -> Notifier:
        notifier = Notifier("http://alici.test/hook", "low", httpx.MockTransport(lambda request: httpx.Response(500)))
        notifier.enqueue({"severity": "high", "title": "x"})
        async with httpx.AsyncClient(transport=notifier.transport) as client:
            for _ in range(5):
                await notifier.flush(client)
        return notifier

    notifier = asyncio.run(scenario())
    assert notifier.sent == 0 and notifier.failed == 1 and not notifier.queue
    assert Notifier("", "low").wants("critical") is False


def test_metrics_text_follows_the_exposition_format():
    text = telemetry.render([("sentinel_hosts", "Hosts.", {"state": "online"}, 3), ("sentinel_hosts", "Hosts.", {"state": "offline"}, 1)])
    assert text.count("# TYPE sentinel_hosts gauge") == 1
    assert 'sentinel_hosts{state="online"} 3' in text
    assert "sentinel_uptime_seconds " in text
    assert telemetry.route_group("/api/agent/ingest") == "ingest"
    assert telemetry.route_group("/bilgisayarlar") == "web"


def test_anomaly_title_is_lowercased_with_turkish_rules():
    history = [sample(cpu=10.0) for _ in range(100)]
    recent = [sample(cpu=95.0), sample(cpu=95.0)]
    findings = detection.performance_findings({"cpu_percent": 95.0}, recent + history, DEFAULTS)
    title = next(f.title for f in findings if f.rule_key == "anomaly.cpu")
    assert title == "Olağan dışı davranış: işlemci kullanımı"


# Log shipping ---------------------------------------------------------------------


def run_shipper(handler, documents: int = 3) -> tuple[Shipper, list[httpx.Request], Exception | None]:
    requests: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return handler(request)

    async def scenario() -> tuple[Shipper, Exception | None]:
        shipper = Shipper("http://es.test:9200/", "sentinel", httpx.MockTransport(record))
        for index in range(documents):
            shipper.enqueue("events", {"@timestamp": "2026-12-14T09:00:00+00:00", "message": f"kayıt {index}", "n": index})
        error: Exception | None = None
        async with httpx.AsyncClient(transport=shipper.transport) as client:
            try:
                await shipper.put_template(client)
                await shipper.flush(client)
            except Exception as exc:  # noqa: BLE001 - the scenario reports how the delivery ended
                error = exc
        return shipper, error

    shipper, error = asyncio.run(scenario())
    return shipper, requests, error


def test_queued_documents_are_sent_as_one_bulk_request_into_daily_indices():
    shipper, requests, error = run_shipper(lambda request: httpx.Response(200, json={"errors": False, "items": []}))
    assert error is None
    template, bulk = requests
    assert template.method == "PUT" and template.url.path == "/_index_template/sentinel"
    assert json.loads(template.content)["index_patterns"] == ["sentinel-*"]

    assert bulk.url.path == "/_bulk" and bulk.headers["content-type"] == "application/x-ndjson"
    lines = [json.loads(line) for line in bulk.content.decode().splitlines()]
    assert len(lines) == 6 and bulk.content.endswith(b"\n")
    index_name = lines[0]["index"]["_index"]
    assert index_name.startswith("sentinel-events-") and len(index_name.rsplit("-", 1)[1]) == 10
    assert [line["message"] for line in lines[1::2]] == ["kayıt 0", "kayıt 1", "kayıt 2"]
    identifiers = [line["index"]["_id"] for line in lines[0::2]]
    assert len(set(identifiers)) == 3 and all(len(identifier) == 32 for identifier in identifiers)
    assert shipper.status() == {"enabled": True, "queued": 0, "shipped": 3, "failed": 0, "last_error": None}


def test_batch_that_cannot_be_delivered_stays_queued_in_its_original_order():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={}) if request.method == "PUT" else httpx.Response(503)

    shipper, _, error = run_shipper(handler)
    assert isinstance(error, httpx.HTTPStatusError)
    assert [document["n"] for _, document in shipper.queue] == [0, 1, 2]
    assert shipper.shipped == 0 and shipper.failed == 0


def test_documents_elasticsearch_refuses_are_counted_and_not_sent_again():
    answer = {"errors": True, "items": [
        {"index": {"status": 201}},
        {"index": {"status": 400, "error": {"type": "mapper_parsing_exception", "reason": "failed to parse field [n]"}}},
        {"index": {"status": 201}},
    ]}
    shipper, _, error = run_shipper(lambda request: httpx.Response(200, json=answer))
    assert error is None and not shipper.queue
    assert shipper.shipped == 2 and shipper.failed == 1
    assert shipper.last_error == "Elasticsearch 1 belgeyi reddetti: failed to parse field [n]"


def test_bulk_answers_are_read_defensively():
    assert rejected_items({"errors": False, "items": [{"index": {"status": 400}}]}) == []
    assert rejected_items("metin") == [] and rejected_items({"errors": True}) == []
    assert rejected_items({"errors": True, "items": [{"index": {"status": 429, "error": "çok fazla istek"}}, {}, "x"]}) == [
        "çok fazla istek"
    ]
    assert rejected_items({"errors": True, "items": [{"create": {"status": 409}}]}) == ["HTTP 409"]


def test_batch_sent_again_carries_the_same_identifiers_and_indices():
    """Elasticsearch may have indexed a batch whose answer was lost; the second copy must replace the first."""
    attempts: list[list[dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/_bulk":
            return httpx.Response(200, json={})
        attempts.append([json.loads(line)["index"] for line in request.content.decode().splitlines()[0::2]])
        if len(attempts) == 1:
            raise httpx.ReadTimeout("yanıt alınamadı", request=request)
        return httpx.Response(200, json={"errors": False, "items": []})

    async def scenario() -> Shipper:
        shipper = Shipper("http://es.test:9200", "sentinel", httpx.MockTransport(handler))
        for index in range(3):
            shipper.enqueue("events", {"n": index})
        async with httpx.AsyncClient(transport=shipper.transport) as client:
            with pytest.raises(httpx.ReadTimeout):
                await shipper.flush(client)
            shipper.enqueue("metrics", {"n": 3})
            await shipper.flush(client)
        return shipper

    shipper = asyncio.run(scenario())
    assert len(attempts) == 2 and attempts[1][:3] == attempts[0]
    assert attempts[1][3]["_index"].startswith("sentinel-metrics-")
    assert shipper.shipped == 4 and not shipper.queue


def test_shipping_is_off_without_an_address_and_the_queue_is_bounded():
    disabled = Shipper("", "sentinel")
    disabled.enqueue("events", {"message": "x"})
    assert not disabled.enabled and not disabled.queue

    enabled = Shipper("http://es.test:9200", "sentinel")
    for index in range(enabled.queue.maxlen + 5):
        enabled.enqueue("metrics", {"n": index})
    assert len(enabled.queue) == enabled.queue.maxlen and enabled.queue[0][1]["n"] == 5

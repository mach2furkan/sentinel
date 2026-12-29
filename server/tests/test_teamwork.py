"""Rota, weekly report, time zone, banner, grouped alerts, case merging and review, computer notes, the usual day, syslog over TLS."""

import asyncio
import json
import socket
import ssl
import subprocess
import threading
from datetime import datetime, timedelta, timezone

import pytest

from app import alerting, automation, clock, duty, exports, governance, policy
from app.config import Settings
from app.models import MetricSample, utcnow
from app.notifier import SyslogNotifier, build_syslog, notifier

from .conftest import AgentSession
from .test_assurance import in_db
from .test_estate import CLEARED, DIGEST, alerts_of
from .test_stewardship import ALERT, announced, receiver, rules  # noqa: F401 - fixtures

UTC = timezone.utc


# Time zone ----------------------------------------------------------------------------------------------------


def test_a_named_zone_follows_summer_time(rules):  # noqa: F811
    winter, summer = datetime(2026, 1, 15, 21, 30, tzinfo=UTC), datetime(2026, 7, 15, 20, 30, tzinfo=UTC)
    night = {**policy.ALERTING_DEFAULTS, "quiet": True, "quiet_start": 1320, "quiet_end": 420, "utc_offset": 60}
    assert alerting.quiet_now(night, winter) and not alerting.quiet_now(night, summer), "a fixed distance is an hour off in summer"
    rules("timezone", name="Europe/Berlin")
    assert alerting.quiet_now(night, winter) and alerting.quiet_now(night, summer)
    assert governance.digest_due({"enabled": True, "minute": 1320, "utc_offset": 0}, None, summer) == "2026-07-15"
    # The clocks go forward in the night of 29 March: the quiet hours end at 7 local time, which is 5 in UTC.
    start, end = alerting.last_quiet_period(night, datetime(2026, 3, 29, 8, 0, tzinfo=UTC))
    assert (start, end) == (datetime(2026, 3, 28, 21, 0, tzinfo=UTC), datetime(2026, 3, 29, 5, 0, tzinfo=UTC))


def test_a_plan_keeps_its_hour_and_length_in_a_named_zone(rules):  # noqa: F811
    plan = automation.PlanView(1, "Gece", "", (7,), 60, 120, 0)
    rules("timezone", name="Europe/Berlin")
    start, end = automation.plan_window(plan, datetime(2026, 3, 29, 0, 30, tzinfo=UTC))
    assert start == datetime(2026, 3, 29, 0, 0, tzinfo=UTC) and end - start == timedelta(hours=2)
    assert automation.next_window(plan, datetime(2026, 3, 30, tzinfo=UTC)).astimezone(UTC) == datetime(2026, 4, 4, 23, 0, tzinfo=UTC)


def test_the_calendar_describes_the_zone(rules):  # noqa: F811
    plans = [{"id": 1, "name": "Gece", "tag": "", "days": [1], "start_minute": 60, "duration_minutes": 60, "utc_offset": 60}]
    now = datetime(2026, 5, 6, tzinfo=UTC)
    assert "BEGIN:VTIMEZONE" not in exports.calendar(plans, now)
    rules("timezone", name="Europe/Berlin")
    text = exports.calendar(plans, now)
    assert "DTSTART;TZID=Europe/Berlin:20260511T010000\r\n" in text and "BYDAY=MO" in text
    assert "BEGIN:DAYLIGHT\r\nDTSTART:20270328T020000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200" in text
    assert "BEGIN:STANDARD\r\nDTSTART:20261025T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100" in text


def test_the_zone_is_chosen_from_the_known_ones(client, admin, viewer, rules):  # noqa: F811
    rules("timezone")
    path = "/api/settings/timezone"
    assert "Europe/Istanbul" in client.get(path, headers=viewer).json()["names"]
    assert client.put(path, json={"name": "Europe/Istanbul"}, headers=viewer).status_code == 403
    assert client.put(path, json={"name": "Ay/Karanlık"}, headers=admin).status_code == 422
    assert client.put(path, json={"name": "Europe/Istanbul"}, headers=admin).json()["now"].endswith("+03:00")
    assert client.get("/api/system", headers=viewer).json()["timezone"] == "Europe/Istanbul"
    assert client.put(path, json={"name": ""}, headers=admin).json() == {"name": "", "now": None}


# Rota -----------------------------------------------------------------------------------------------------------


def test_the_turn_changes_at_the_handover_hour():
    rota = {**policy.ONCALL_DEFAULTS, "enabled": True, "members": ["ayse", "mehmet"], "start": "2026-01-05", "days": 7, "minute": 540}
    # 09:00 in Turkey is 06:00 in UTC.
    assert duty.on_duty(rota, datetime(2026, 1, 5, 5, 59, tzinfo=UTC)) is None
    assert duty.on_duty(rota, datetime(2026, 1, 5, 6, 0, tzinfo=UTC)) == "ayse"
    assert duty.on_duty(rota, datetime(2026, 1, 12, 5, 59, tzinfo=UTC)) == "ayse"
    assert duty.on_duty(rota, datetime(2026, 1, 12, 6, 0, tzinfo=UTC)) == "mehmet"
    listed = duty.schedule(rota, datetime(2026, 1, 13, tzinfo=UTC), 3)
    assert [(turn["username"], turn["current"]) for turn in listed] == [("mehmet", True), ("ayse", False), ("mehmet", False)]
    assert listed[0]["start"] == datetime(2026, 1, 12, 6, 0, tzinfo=UTC) and listed[0]["end"] == listed[1]["start"]
    assert duty.on_duty({**rota, "enabled": False}, utcnow()) is None and duty.schedule({**rota, "members": []}, utcnow()) == []


def test_a_serious_alert_goes_to_whoever_is_on_duty(client, admin, viewer, agent, rules):  # noqa: F811
    rules("oncall")
    rules("alerting", auto_case="critical")
    body = {"enabled": True, "members": ["admin"], "start": "2026-01-05", "days": 7, "minute": 0, "utc_offset": 180, "severity": "critical"}
    assert client.put("/api/settings/oncall", json=body, headers=viewer).status_code == 403
    assert client.put("/api/settings/oncall", json={**body, "members": ["izleyici"]}, headers=admin).status_code == 422
    assert client.put("/api/settings/oncall", json={**body, "members": []}, headers=admin).status_code == 422
    saved = client.put("/api/settings/oncall", json=body, headers=admin).json()
    assert saved["on_duty"] == "admin" and len(saved["schedule"]) == 6
    details = {"action": "connected", "device": "sdb"}
    agent.ingest(events=[CLEARED, {"category": "usb", "severity": "low", "message": "Aygıt", "details": details}])
    found = alerts_of(client, admin, agent.host_id)
    assert found["evt.log.audit_cleared"]["assigned_to"] == "admin" and found["evt.usb:sdb"]["assigned_to"] is None
    case = next(item for item in client.get("/api/cases", headers=admin).json()["items"] if item["created_by"] == "sistem")
    assert case["owner"] == "admin"
    policy.remember("oncall", {**policy.current("oncall"), "members": ["silinmis"]})
    other = AgentSession(client, "machine-nobetsiz", "PC-NOBETSIZ")
    other.ingest(events=[CLEARED])
    assert alerts_of(client, admin, other.host_id)["evt.log.audit_cleared"]["assigned_to"] is None


# Weekly report and banner -----------------------------------------------------------------------------------------


def test_the_weekly_report_goes_out_once_on_its_day(client, admin, agent, receiver, rules):  # noqa: F811
    monday = datetime(2026, 12, 28, 7, 0, tzinfo=UTC)
    plan = {"enabled": True, "weekday": 1, "minute": 540, "utc_offset": 180}
    assert duty.weekly_due(plan, None, monday) == "2026-12-28" and duty.weekly_due(plan, "2026-12-28", monday) is None
    assert duty.weekly_due(plan, None, monday + timedelta(days=1)) is None
    assert duty.weekly_due(plan, None, monday - timedelta(hours=2)) is None

    from app.api.teamwork import send_due_weekly

    rules("weekly")
    rules("weekly_state")
    agent.ingest(events=[CLEARED])
    today = clock.local(utcnow(), 0).isoweekday()
    body = {"enabled": True, "weekday": today, "minute": 0, "utc_offset": 0}
    assert client.put("/api/settings/weekly", json=body, headers=admin).json() == body
    assert in_db(client, send_due_weekly) and not in_db(client, send_due_weekly)
    message = announced("weekly")
    assert len(message) == 1 and message[0]["text"].startswith("Sentinel haftalık raporu\nAçılan uyarı: ")
    assert "Güvenlik denetim günlüğü temizlendi" in client.get("/api/settings/weekly", headers=admin).json()["text"]


def test_the_banner_disappears_by_itself(client, admin, viewer, rules):  # noqa: F811
    rules("announcement")
    path = "/api/announcement"
    assert client.get(path, headers=viewer).json() is None
    assert client.put(path, json={"text": "Bu gece bakım var"}, headers=viewer).status_code == 403
    assert client.put(path, json={"text": " Bu gece bakım var ", "tone": "warning", "hours": 2}, headers=admin).json()["by"] == "admin"
    shown = client.get(path, headers=viewer).json()
    assert shown["text"] == "Bu gece bakım var" and shown["tone"] == "warning"
    policy.remember("announcement", {**shown, "until": (utcnow() - timedelta(seconds=1)).isoformat()})
    assert client.get(path, headers=viewer).json() is None
    assert client.put(path, json={"text": ""}, headers=admin).json() is None


# Alerts by rule, cases ------------------------------------------------------------------------------------------------


def test_alerts_with_one_cause_are_one_group(client, admin, viewer):
    machines = [AgentSession(client, f"machine-kume-{index}", f"PC-KUME-{index}") for index in range(2)]
    for machine in machines:
        details = {"action": "connected", "device": f"kume-{machine.host_id}"}
        machine.ingest(events=[{"category": "usb", "severity": "low", "message": "Aygıt", "details": details}])
    groups = client.get("/api/workbench/alert-groups", headers=viewer).json()["groups"]
    group = next(item for item in groups if item["key"] == "evt.usb")
    ids = {alert["id"] for machine in machines for alert in alerts_of(client, admin, machine.host_id).values()}
    assert ids <= set(group["ids"]) and {"PC-KUME-0", "PC-KUME-1"} <= {host["name"] for host in group["hosts"]}
    assert group["alerts"] == len(group["ids"]) and group["open"] <= group["alerts"]


def test_merging_moves_everything_and_closes_the_other(client, admin, viewer, agent):
    agent.ingest(events=[CLEARED])
    alert = alerts_of(client, admin, agent.host_id)["evt.log.audit_cleared"]
    target, source = (client.post("/api/cases", json={"title": f"Birleşen {name}", "severity": severity}, headers=admin).json()["id"]
                      for name, severity in (("hedef", "low"), ("kaynak", "high")))
    client.post(f"/api/cases/{source}/alerts", json={"alert_ids": [alert["id"]]}, headers=admin)
    client.post(f"/api/cases/{source}/notes", json={"text": "Kaynak notu"}, headers=admin)
    client.post(f"/api/cases/{source}/tasks", json={"text": "Kaynak görevi"}, headers=admin)
    for case_id in (target, source):
        client.post(f"/api/cases/{case_id}/evidence", json={"name": "ortak.bin", "size": 1, "sha256": DIGEST}, headers=admin)
    client.post(f"/api/cases/{source}/evidence", json={"name": "tek.bin", "size": 1, "sha256": "cd" * 32}, headers=admin)

    path = f"/api/cases/{target}/merge"
    assert client.post(path, json={"source_id": source}, headers=viewer).status_code == 403
    assert client.post(path, json={"source_id": target}, headers=admin).status_code == 422
    assert client.post(path, json={"source_id": 999999}, headers=admin).status_code == 404
    merged = client.post(path, json={"source_id": source}, headers=admin).json()
    assert merged["severity"] == "high" and [item["id"] for item in merged["alerts"]] == [alert["id"]]
    assert any(note["text"] == "Kaynak notu" for note in merged["notes"]) and merged["tasks"][0]["text"] == "Kaynak görevi"
    assert sorted(item["name"] for item in merged["evidence"]) == ["ortak.bin", "tek.bin"]
    old = client.get(f"/api/cases/{source}", headers=admin).json()
    assert old["status"] == "closed" and f"#{target}" in old["resolution"] and [item["name"] for item in old["evidence"]] == ["ortak.bin"]
    assert client.post(path, json={"source_id": source}, headers=admin).status_code == 409


def test_a_closed_case_is_reviewed(client, admin):
    case = client.post("/api/cases", json={"title": "Değerlendirilen", "severity": "low"}, headers=admin).json()["id"]
    path, body = f"/api/cases/{case}/review", {"root_cause": "Eski sürüm | açık", "improve": "Güncelleme takvimi"}
    assert client.put(path, json=body, headers=admin).status_code == 409
    client.patch(f"/api/cases/{case}", json={"status": "closed", "resolution": "Bitti"}, headers=admin)
    assert client.put(path, json={"impact": "  "}, headers=admin).status_code == 422
    assert client.put(path, json=body, headers=admin).json()["review"]["updated_by"] == "admin"
    assert client.put(path, json={**body, "impact": "Yok"}, headers=admin).json()["review"]["impact"] == "Yok"
    text = client.get(f"/api/cases/{case}/export", headers=admin).text
    assert "## Değerlendirme (admin)" in text and r"| Kök neden | Eski sürüm \| açık |" in text


# Computers ---------------------------------------------------------------------------------------------------------------


def test_notes_about_a_computer(client, admin, viewer, agent):
    path = f"/api/hosts/{agent.host_id}/notes"
    assert client.post(path, json={"text": "Disk değişti"}, headers=viewer).status_code == 403
    assert client.post(path, json={"text": "   "}, headers=admin).status_code == 422
    assert client.post("/api/hosts/yok/notes", json={"text": "x"}, headers=admin).status_code == 404
    note = client.post(path, json={"text": " Disk değişti "}, headers=admin).json()
    assert client.get(path, headers=viewer).json() == [note] and note["text"] == "Disk değişti"
    assert client.delete(f"{path}/{note['id']}", headers=admin).status_code == 204
    assert client.delete(f"{path}/{note['id']}", headers=admin).status_code == 404


@pytest.mark.parametrize("zone", ["", "Europe/Istanbul"])
def test_the_usual_day_stands_beside_today(client, viewer, agent, rules, zone):  # noqa: F811
    rules("timezone", name=zone)
    today = clock.midnight(utcnow(), 180)

    async def measure(db):
        for days, cpu in ((1, 20), (2, 40), (0, 90)):
            db.add(MetricSample(host_id=agent.host_id, ts=today - timedelta(days=days) + timedelta(minutes=5), cpu=cpu))
        db.add(MetricSample(host_id=agent.host_id, ts=today - timedelta(days=1) + timedelta(minutes=6), cpu=-1))

    in_db(client, measure)
    answer = client.get(f"/api/hosts/{agent.host_id}/hourly", params={"tz_offset": 180}, headers=viewer).json()
    first = answer["hours"][0]
    assert (first["usual"], first["today"], first["samples"]) == (30, 90, 2) and first["high"] == 39 and len(answer["hours"]) == 24
    assert client.get("/api/hosts/yok/hourly", headers=viewer).status_code == 404
    assert client.get(f"/api/hosts/{agent.host_id}/hourly", params={"metric": "ts; --"}, headers=viewer).status_code == 422


# Syslog over TLS --------------------------------------------------------------------------------------------------------------


def test_syslog_over_tls_checks_the_receiver(tmp_path):
    certificate, key = tmp_path / "alici.pem", tmp_path / "alici.key"
    made = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
         "-addext", "subjectAltName=DNS:localhost", "-keyout", str(key), "-out", str(certificate)],
        capture_output=True, check=False,
    )
    if made.returncode:
        pytest.skip("openssl yok")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    listener = socket.create_server(("127.0.0.1", 0))
    received = []

    def serve():
        for _ in range(2):
            connection, _address = listener.accept()
            try:
                with context.wrap_socket(connection, server_side=True) as secured:
                    received.append(secured.recv(4096))
            except OSError:
                received.append(None)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    options = {"syslog_host": "localhost", "syslog_port": listener.getsockname()[1], "syslog_protocol": "tls"}
    message = {"type": "alert", "alert": ALERT}
    trusted = SyslogNotifier(Settings(**options, syslog_ca=str(certificate)))
    assert asyncio.run(trusted.deliver_now(message))["ok"]
    outcome = asyncio.run(SyslogNotifier(Settings(**options)).deliver_now(message))
    thread.join(timeout=10)
    listener.close()
    assert not outcome["ok"] and "certificate" in outcome["error"].lower()
    length, _, line = received[0].partition(b" ")
    assert int(length) == len(line) and line.startswith(b"<130>1 ") and not received[1]
    assert len(line) == len(build_syslog(message, utcnow()))
    assert json.dumps(notifier.status())

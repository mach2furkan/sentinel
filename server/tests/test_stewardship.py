"""Signed webhooks, syslog, quiet hours, escalation, automatic cases, daily work and the network restriction."""

import asyncio
import hashlib
import hmac
import json
import socket
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select, update
from starlette.websockets import WebSocketDisconnect

from app import alerting, archive, network, policy, upkeep
from app.config import Settings, get_settings
from app.main import follow_up_alerts
from app.models import Alert, utcnow
from app.notifier import CHANNELS, MailNotifier, Notifier, SyslogNotifier, build_mail, build_syslog, notifier, notify
from app.workbench_models import Case

from .conftest import AgentSession
from .test_assurance import in_db, mail_settings
from .test_estate import CLEARED, alerts_of

NIGHT = {**policy.ALERTING_DEFAULTS, "quiet": True}
ALERT = {
    "id": 7, "severity": "critical", "title": "Başlık | bir\n<34>1 sahte", "description": "a=b\\c", "hostname": "Muhasebe PC",
    "category": "log", "rule_key": "evt.auth.distributed:203.0.113.5", "details": {"address": "203.0.113.5"}, "mitre": [{"id": "T1110"}],
}


@pytest.fixture
def rules(client):
    """Sets policies for one test and puts the defaults back afterwards."""
    changed = []

    def change(key, **values):
        changed.append(key)
        policy.remember(key, {**policy.current(key), **values})

    yield change
    for key in changed:
        policy.remember(key, policy.SIMPLE_DEFAULTS.get(key, {}))


@pytest.fixture
def receiver(monkeypatch):
    """The webhook channel with a receiver that keeps what arrives."""
    received = []

    def take(request):
        received.append((request, json.loads(request.content)))
        return httpx.Response(200)

    monkeypatch.setattr(notifier, "url", "https://alici.test/kanca")
    monkeypatch.setattr(notifier, "minimum", 2)
    monkeypatch.setattr(notifier, "transport", httpx.MockTransport(take))
    yield received
    notifier.queue.clear()
    notifier.deliveries.clear()


def announced(kind):
    """The queued messages of one type; everything is taken off the queue."""
    found = [message for message, _ in notifier.queue if message.get("type") == kind]
    notifier.queue.clear()
    return found


# Channels -------------------------------------------------------------------------------------------------


def test_a_signed_message_can_be_checked_by_the_receiver(receiver, monkeypatch):
    asyncio.run(notifier.deliver_now({"text": "imzasız", "type": "test"}))
    assert "x-sentinel-signature" not in receiver[0][0].headers
    monkeypatch.setattr(notifier, "secret", "gizli")
    assert asyncio.run(notifier.deliver_now({"text": "çalışıyor", "type": "test"}))["ok"]
    request, body = receiver[1]
    signed = request.headers["x-sentinel-timestamp"].encode() + b"." + request.content
    assert request.headers["x-sentinel-signature"] == "sha256=" + hmac.new(b"gizli", signed, hashlib.sha256).hexdigest()
    assert body["text"] == "çalışıyor" and request.headers["content-type"] == "application/json"


def test_a_syslog_line_cannot_be_split_by_reported_text():
    line = build_syslog({"type": "alert", "alert": ALERT}, datetime(2026, 12, 28, 9, 0, tzinfo=timezone.utc)).decode()
    assert line.startswith("<130>1 2026-12-28T09:00:00.000Z Muhasebe-PC sentinel - alert - \ufeffCEF:0|Sentinel|Sentinel|")
    assert "\n" not in line and r"Başlık \| bir <34>1 sahte|10|" in line
    assert "src=203.0.113.5" in line and r"msg=a\=b\\c" in line and "cs2=T1110" in line and "|evt.auth.distributed|" in line
    long = build_syslog({"type": "alert", "alert": {**ALERT, "title": "ş" * 5000}}, utcnow())
    assert len(long) <= 2048 and long.decode()
    assert "İşlem kaydı mührü" in build_syslog({"type": "seal", "text": "x"}, utcnow()).decode()


def test_syslog_over_both_transports():
    def settings(port, protocol):
        return Settings(syslog_host="127.0.0.1", syslog_port=port, syslog_protocol=protocol)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("127.0.0.1", 0))
        server.settimeout(5)
        channel = SyslogNotifier(settings(server.getsockname()[1], "udp"))
        assert channel.enabled and asyncio.run(channel.deliver_now({"type": "alert", "text": "u", "alert": ALERT}))["ok"]
        assert server.recv(4096).startswith(b"<130>1 ")
    with socket.create_server(("127.0.0.1", 0)) as server:
        server.settimeout(5)
        channel = SyslogNotifier(settings(server.getsockname()[1], "tcp"))
        assert asyncio.run(channel.deliver_now({"type": "test", "text": "deneme"}))["ok"]
        connection, _ = server.accept()
        with connection:
            length, _, rest = connection.recv(4096).partition(b" ")
            assert int(length) == len(rest), "the length in front ends the message"
        port = server.getsockname()[1]
    assert not asyncio.run(SyslogNotifier(settings(port, "tcp")).deliver_now({"type": "test", "text": "x"}))["ok"]
    assert not SyslogNotifier(Settings(syslog_host="")).enabled


def test_the_seal_is_attached_to_the_letter():
    letter = build_mail({"text": "Mühür", "type": "seal", "seal": {"last_id": 5, "head": "ab"}}, "a@b.test", ["c@d.test"])
    attachment = next(letter.iter_attachments())
    assert attachment.get_filename() == "sentinel-muhur-5.json" and json.loads(attachment.get_content())["head"] == "ab"


# Quiet hours -------------------------------------------------------------------------------------------------


def test_quiet_hours_reach_over_midnight():
    at = lambda hour, minute=0: datetime(2026, 12, 28, hour, minute, tzinfo=timezone.utc)  # noqa: E731
    # 22:00 to 07:00 local time is 19:00 to 04:00 in UTC.
    assert [alerting.quiet_now(NIGHT, at(*moment)) for moment in ((18, 59), (19,), (23,), (3, 59), (4,), (12,))] == \
        [False, True, True, True, False, False]
    assert alerting.held(NIGHT, "high", at(20)) and not alerting.held(NIGHT, "critical", at(20))
    assert not alerting.quiet_now({**NIGHT, "quiet": False}, at(20))
    assert alerting.last_quiet_period(NIGHT, at(5)) == (at(19) - timedelta(days=1), at(4))
    assert alerting.last_quiet_period(NIGHT, at(3)) == (at(19) - timedelta(days=2), at(4) - timedelta(days=1))


def test_what_waited_is_sent_in_the_morning_once(client, agent, rules, receiver):
    local = utcnow() + timedelta(minutes=180)
    minute = local.hour * 60 + local.minute
    rules("alerting", quiet=True, quiet_start=(minute - 60) % 1440, quiet_end=(minute + 60) % 1440)
    notify({"severity": "high", "title": "bekler", "hostname": "pc"})
    assert not notifier.queue
    notify({"severity": "critical", "title": "beklemez", "hostname": "pc"})
    assert len(notifier.queue) == 1
    notifier.queue.clear()

    agent.ingest(events=[CLEARED])
    in_db(client, lambda db: db.execute(
        update(Alert).where(Alert.host_id == agent.host_id).values(first_seen=utcnow() - timedelta(minutes=30), severity="high")
    ))
    rules("alerting_state")
    client.portal.call(follow_up_alerts)
    assert not announced("quiet"), "the quiet hours are still running"
    rules("alerting", quiet_end=(minute - 5) % 1440)
    client.portal.call(follow_up_alerts)
    [message] = announced("quiet")
    assert "uyarı açıldı" in message["text"]
    client.portal.call(follow_up_alerts)
    assert not announced("quiet")


# Escalation and automatic cases ----------------------------------------------------------------------------------


def test_a_neglected_alert_is_announced_once(client, admin, rules, receiver):
    left, taken, resting = (AgentSession(client, f"machine-ihmal-{index}", f"PC-IHMAL-{index}") for index in range(3))
    for session in (left, taken, resting):
        session.ingest(events=[CLEARED])
    maintenance = client.put(f"/api/hosts/{resting.host_id}/maintenance", json={"hours": 1, "reason": "deneme"}, headers=admin)
    assert maintenance.status_code == 200
    alert = next(iter(alerts_of(client, admin, taken.host_id).values()))
    client.post(f"/api/alerts/{alert['id']}/acknowledge", headers=admin)
    ids = [session.host_id for session in (left, taken, resting)]
    in_db(client, lambda db: db.execute(
        update(Alert).where(Alert.host_id.in_(ids)).values(first_seen=utcnow() - timedelta(minutes=45), severity="critical")
    ))
    client.portal.call(follow_up_alerts)
    assert not announced("escalation"), "off unless it is switched on"
    rules("alerting", escalate_minutes=30, escalate_severity="critical")
    client.portal.call(follow_up_alerts)
    [message] = announced("escalation")
    assert "PC-IHMAL-0" in message["text"]
    assert "PC-IHMAL-1" not in message["text"] and "PC-IHMAL-2" not in message["text"]
    assert next(iter(alerts_of(client, admin, left.host_id).values()))["escalated_at"]
    client.portal.call(follow_up_alerts)
    assert not announced("escalation")


def test_a_serious_alert_opens_one_case_per_computer(client, admin, agent, rules):
    rules("alerting", auto_case="high")
    agent.ingest(events=[CLEARED])
    alert = next(iter(alerts_of(client, admin, agent.host_id).values()))
    assert alert["severity"] in ("high", "critical")
    find = lambda: in_db(client, lambda db: db.scalars(select(Case).where(Case.created_by == "sistem")))  # noqa: E731
    cases = [client.get(f"/api/cases/{item.id}", headers=admin).json() for item in find()]
    mine = [case for case in cases if [host["host_id"] for host in case["hosts"]] == [agent.host_id]]
    assert len(mine) == 1 and mine[0]["alerts"][0]["id"] == alert["id"] and mine[0]["tasks"]

    agent.ingest(events=[
        {"category": "log", "severity": "high", "message": "Hesap", "details": {"kind": "auth_failure", "user": f"u{index}", "address": ""}}
        for index in range(12)
    ])
    detail = client.get(f"/api/cases/{mine[0]['id']}", headers=admin).json()
    assert detail["alert_count"] == 2 and "Yeni uyarı eklendi" in detail["notes"][0]["text"]
    texts = [task["text"] for task in detail["tasks"]]
    assert len(texts) == len(set(texts)), "no step is written twice"


def test_alerting_settings(client, admin, viewer):
    body = client.get("/api/settings/alerting", headers=viewer).json()
    body.pop("quiet_now")
    assert client.put("/api/settings/alerting", json=body, headers=viewer).status_code == 403
    assert client.put("/api/settings/alerting", json={**body, "quiet": True, "quiet_end": 1320}, headers=admin).status_code == 422
    saved = client.put("/api/settings/alerting", json={**body, "escalate_minutes": 15}, headers=admin)
    assert saved.status_code == 200 and policy.current("alerting")["escalate_minutes"] == 15
    document = client.get("/api/automation/backup", headers=admin).json()
    assert document["alerting"]["escalate_minutes"] == 15
    document["alerting"]["escalate_minutes"] = 0
    assert client.post("/api/automation/backup", json=document, headers=admin).status_code == 200
    assert policy.current("alerting") == policy.ALERTING_DEFAULTS


# Daily work --------------------------------------------------------------------------------------------------------


def test_backups_are_written_checked_and_pruned(client, admin, viewer, tmp_path, monkeypatch, rules):
    body = {"seal": False, "backup": True, "keep": 2, "minute": 180, "utc_offset": 180}
    monkeypatch.setattr(get_settings(), "backup_dir", "")
    assert client.put("/api/settings/upkeep", json=body, headers=admin).status_code == 409
    assert client.post("/api/system/backups", headers=admin).status_code == 409
    monkeypatch.setattr(get_settings(), "backup_dir", str(tmp_path / "yedekler"))
    assert client.put("/api/settings/upkeep", json=body, headers=admin).json()["keep"] == 2
    assert client.post("/api/system/backups", headers=viewer).status_code == 403

    folder = tmp_path / "yedekler"
    folder.mkdir()
    for name in ("sentinel-oto-20200101-000000.zip", "sentinel-oto-20200102-000000.zip", "baskasinin.zip"):
        (folder / name).write_bytes(b"x")
    made = client.post("/api/system/backups", headers=admin).json()
    assert made["ok"] and made["rows"] > 0, made
    state = client.get("/api/system/upkeep", headers=admin).json()
    assert [item["name"] for item in state["files"]] == [made["name"], "sentinel-oto-20200102-000000.zip"]
    assert (folder / "baskasinin.zip").exists(), "a file of someone else is never removed"
    assert state["last_backup"]["ok"] and archive.check(folder / made["name"])["tables"]

    assert client.post(f"/api/system/backups/{made['name']}/check", headers=admin).json()["ok"]
    broken = client.post("/api/system/backups/sentinel-oto-20200102-000000.zip/check", headers=admin).json()
    assert not broken["ok"] and str(tmp_path) not in broken["error"]
    assert client.post("/api/system/backups/baskasinin.zip/check", headers=admin).status_code == 404

    monkeypatch.setattr(get_settings(), "backup_dir", str(folder / "baskasinin.zip"))
    assert not client.post("/api/system/backups", headers=admin).json()["ok"], "a path that cannot be written is an outcome, not a crash"
    client.put("/api/settings/upkeep", json={**body, "backup": False}, headers=admin)
    rules("upkeep_state")


def test_the_seal_goes_out_once_a_day(client, admin, receiver, rules):
    rules("upkeep_state")
    rules("upkeep", seal=True, minute=0)
    now = utcnow()

    async def day(moment):
        started = await upkeep.start_due(moment)
        await upkeep.stop()
        return started

    assert client.portal.call(day, now) is True and client.portal.call(day, now) is False
    [message] = announced("seal")
    checked = client.post("/api/audit/seal/verify", json=message["seal"], headers=admin)
    assert checked.status_code == 200 and checked.json()["valid"], checked.text
    assert client.get("/api/system/upkeep", headers=admin).json()["last_seal"]["ok"]


def test_a_seal_needs_a_channel(client, admin):
    assert not any(channel.enabled for channel in CHANNELS.values())
    body = {"seal": True, "backup": False, "keep": 7, "minute": 180, "utc_offset": 180}
    assert client.put("/api/settings/upkeep", json=body, headers=admin).status_code == 409


# Network restriction --------------------------------------------------------------------------------------------------


def test_addresses_and_networks():
    rules = {"enabled": True, "allowed": network.normalize(["10.0.0.7/8", " 192.0.2.5 ", "2001:db8::/32", "192.0.2.5", ""])}
    assert rules["allowed"] == ["10.0.0.0/8", "192.0.2.5/32", "2001:db8::/32"]
    for address, expected in {
        "10.9.9.9": True, "192.0.2.5": True, "192.0.2.6": False, "2001:db8::1": True, "::ffff:10.1.1.1": True,
        "127.0.0.1": True, "::1": True, "testclient": False, "": False,
    }.items():
        assert network.allowed(address, rules) is expected, address
    assert network.allowed("testclient", {"enabled": False, "allowed": []})
    with pytest.raises(ValueError, match="olmaz"):
        network.normalize(["olmaz"])


def test_the_restriction_covers_the_panel_but_not_the_agents(client, admin, viewer, agent, rules):
    assert client.get("/api/settings/network", headers=viewer).status_code == 403
    refused = client.put("/api/settings/network", json={"enabled": True, "allowed": ["10.0.0.0/8"]}, headers=admin)
    assert refused.status_code == 409, "an administrator cannot lock themselves out"
    assert client.put("/api/settings/network", json={"enabled": True, "allowed": []}, headers=admin).status_code == 422
    assert client.put("/api/settings/network", json={"enabled": False, "allowed": ["bozuk"]}, headers=admin).status_code == 422
    saved = client.put("/api/settings/network", json={"enabled": False, "allowed": ["10.1.2.3/8"]}, headers=admin).json()
    assert saved["allowed"] == ["10.0.0.0/8"]

    rules("network", enabled=True, allowed=["10.0.0.0/8"])
    assert client.get("/api/overview", headers=viewer).status_code == 403
    login = client.post("/api/auth/login", json={"username": "izleyici", "password": "yanlis"})
    assert login.status_code == 403, "not even a password is tried from outside"
    agent.ingest()
    token = viewer["Authorization"].removeprefix("Bearer ")
    with pytest.raises(WebSocketDisconnect) as closed, client.websocket_connect("/api/ws") as connection:
        connection.send_text(token)
        connection.receive_json()
    assert closed.value.code == 4403


def test_defaults_leave_everything_as_it_was():
    assert not Notifier(url="").secret and not alerting.quiet_now(policy.ALERTING_DEFAULTS, utcnow())
    assert MailNotifier(mail_settings()).people and not SyslogNotifier().people

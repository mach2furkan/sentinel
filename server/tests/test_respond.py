"""Alert ownership, bulk actions, accounts of the panel, maintenance, session and drift rules, agent inventory."""

import asyncio
import threading
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import update
from starlette.websockets import WebSocketDisconnect

from app import detection, respond
from app.db import SessionLocal
from app.hub import hub
from app.main import mark_offline_hosts
from app.models import Event, Host, User, utcnow
from app.security import create_access_token
from app.thresholds import DEFAULTS

from .conftest import AgentSession, live

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
MINER = [{"pid": 5, "name": "xmrig.exe", "exe": "C:\\Araclar\\xmrig.exe", "cpu": 1, "mem": 1}]


def active(client, headers, host_id: str) -> dict[str, dict]:
    page = client.get("/api/alerts", params={"status": "active", "host_id": host_id, "limit": 500}, headers=headers).json()
    return {alert["rule_key"]: alert for alert in page["items"]}


def audit_entries(client, admin, action: str) -> list[dict]:
    return client.get("/api/audit", params={"action": action, "limit": 500}, headers=admin).json()["items"]


def messages(client, headers, host_id: str, category: str) -> list[str]:
    page = client.get("/api/events", params={"host_id": host_id, "category": category, "limit": 200}, headers=headers).json()
    return [event["message"] for event in page["items"]]


def run(client, work):
    """Run a coroutine on the server's own event loop, where its database connections live."""
    return client.portal.call(work)


def usb_alerts(client, headers, agent, count: int) -> list[int]:
    agent.ingest(events=[
        {"category": "usb", "severity": "low", "message": "USB", "details": {"action": "connected", "device": f"D{index}"}}
        for index in range(count)
    ])
    alerts = active(client, headers, agent.host_id)
    return [alerts[f"evt.usb:D{index}"]["id"] for index in range(count)]


@pytest.fixture
def account(client, admin, request):
    """Creates panel accounts of the test's own, so that the shared sessions are never touched."""
    made: list[int] = []

    def create(suffix: str, role: str = "viewer", password: str = "ilk-parola-1") -> tuple[int, str, dict[str, str]]:
        username = f"{request.node.name[5:45]}.{suffix}"
        response = client.post("/api/users", json={"username": username, "password": password, "role": role}, headers=admin)
        assert response.status_code == 201, response.text
        made.append(response.json()["id"])
        return response.json()["id"], username, sign_in(client, username, password)

    yield create
    for user_id in made:
        client.delete(f"/api/users/{user_id}", headers=admin)


def sign_in(client, username: str, password: str) -> dict[str, str]:
    response = client.post("/api/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


def signed_in(client, headers) -> bool:
    return client.get("/api/auth/me", headers=headers).status_code == 200


# Ownership --------------------------------------------------------------------------


def test_alert_is_assigned_filtered_and_released(client, admin, viewer, agent, account):
    _, colleague, _ = account("yonetici", "admin")
    first, second = usb_alerts(client, admin, agent, 2)
    path = f"/api/alerts/{first}/assign"
    assert client.post(path, json={"username": "admin"}, headers=viewer).status_code == 403
    assert client.post(path, json={"username": "yok-boyle"}, headers=admin).status_code == 422
    assert client.post(path, json={"username": "izleyici"}, headers=admin).status_code == 422, "a viewer cannot act on it"
    assert client.post(path, json={}, headers=admin).status_code == 422
    assert client.post("/api/alerts/999999999/assign", json={"username": "admin"}, headers=admin).status_code == 404

    assert client.post(path, json={"username": colleague}, headers=admin).json()["assigned_to"] == colleague
    assert client.post(f"/api/alerts/{second}/assign", json={"username": "admin"}, headers=admin).json()["assigned_to"] == "admin"

    def listed(assignee: str) -> set[int]:
        params = {"host_id": agent.host_id, "assignee": assignee}
        return {item["id"] for item in client.get("/api/alerts", params=params, headers=admin).json()["items"]}

    assert listed("me") == {second} and listed(colleague) == {first} and listed("none") == set()
    assert client.post(path, json={"username": None}, headers=admin).json()["assigned_to"] is None
    assert listed("none") == {first}

    client.post(f"/api/alerts/{first}/resolve", headers=admin)
    assert client.post(path, json={"username": "admin"}, headers=admin).status_code == 409
    entries = [entry for entry in audit_entries(client, admin, "alert.assign") if entry["details"]["alert_id"] == first]
    assert [entry["details"]["assigned_to"] for entry in entries] == [None, colleague]
    assert any(text.startswith("Uyarı atandı") for text in messages(client, viewer, agent.host_id, "alert"))


def test_acknowledging_takes_an_alert_nobody_owns(client, admin, agent, account):
    _, colleague, _ = account("yonetici", "admin")
    first, second = usb_alerts(client, admin, agent, 2)
    assert client.post(f"/api/alerts/{first}/acknowledge", headers=admin).json()["assigned_to"] == "admin"
    client.post(f"/api/alerts/{second}/assign", json={"username": colleague}, headers=admin)
    assert client.post(f"/api/alerts/{second}/acknowledge", headers=admin).json()["assigned_to"] == colleague


# Bulk actions ---------------------------------------------------------------------------


def test_bulk_action_applies_where_it_can_and_names_the_rest(client, admin, viewer, agent):
    ids = usb_alerts(client, admin, agent, 4)
    client.post(f"/api/alerts/{ids[0]}/resolve", headers=admin)
    client.post(f"/api/alerts/{ids[1]}/acknowledge", headers=admin)
    before = client.get(f"/api/hosts/{agent.host_id}", headers=admin).json()["risk_score"]
    logged = len(audit_entries(client, admin, "alert.bulk_"))

    body = {"ids": [*ids, 999999999, ids[2]], "action": "acknowledge"}
    assert client.post("/api/alerts/bulk", json=body, headers=viewer).status_code == 403
    result = client.post("/api/alerts/bulk", json=body, headers=admin)
    assert result.status_code == 200, result.text
    assert result.json() == {"changed": ids[2:], "skipped": [
        {"id": ids[0], "reason": "resolved"}, {"id": ids[1], "reason": "unchanged"}, {"id": 999999999, "reason": "missing"},
    ]}

    taken = client.post("/api/alerts/bulk", json={"ids": ids[1:], "action": "assign", "username": None}, headers=admin).json()
    assert taken["changed"] == ids[1:], "clearing the owner"
    again = client.post("/api/alerts/bulk", json={"ids": ids[1:], "action": "assign", "username": None}, headers=admin).json()
    assert [item["reason"] for item in again["skipped"]] == ["unchanged"] * 3
    wrong = {"ids": ids[1:], "action": "assign", "username": "izleyici"}
    assert client.post("/api/alerts/bulk", json=wrong, headers=admin).status_code == 422

    assert client.post("/api/alerts/bulk", json={"ids": ids, "action": "resolve"}, headers=admin).json()["changed"] == ids[1:]
    after = client.get(f"/api/hosts/{agent.host_id}", headers=admin).json()["risk_score"]
    assert before == 12 and after == 0 and active(client, admin, agent.host_id) == {}

    entries = audit_entries(client, admin, "alert.bulk_")
    assert len(entries) == logged + 4, "one entry per accepted call"
    assert entries[0]["action"] == "alert.bulk_resolve" and entries[0]["details"] == {"changed": ids[1:], "skipped": 1}


def test_bulk_request_is_bounded(client, admin):
    for ids in ([], list(range(1, 202)), [0], [2**70]):
        assert client.post("/api/alerts/bulk", json={"ids": ids, "action": "resolve"}, headers=admin).status_code == 422
    assert client.post("/api/alerts/bulk", json={"ids": [1], "action": "sil"}, headers=admin).status_code == 422


def test_simultaneous_bulk_calls_and_reports_change_each_alert_once(client, admin, agent):
    ids = usb_alerts(client, admin, agent, 12)
    answers: list = []
    barrier = threading.Barrier(4)

    def resolve(selection: list[int]) -> None:
        barrier.wait()
        answers.append(client.post("/api/alerts/bulk", json={"ids": selection, "action": "resolve"}, headers=admin))

    def report() -> None:
        barrier.wait()
        for _ in range(5):
            agent.ingest(security={"firewall": {"enabled": False}})
            agent.ingest(security={"firewall": {"enabled": True}})

    threads = [threading.Thread(target=resolve, args=(selection,)) for selection in (ids[:8], ids[4:][::-1], ids)]
    threads.append(threading.Thread(target=report))
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert [answer.status_code for answer in answers] == [200] * 3
    changed = [alert_id for answer in answers for alert_id in answer.json()["changed"]]
    assert sorted(changed) == sorted(ids), "every alert is closed by exactly one of the calls"
    assert client.get(f"/api/hosts/{agent.host_id}", headers=admin).json()["risk_score"] == 0


# Panel accounts ---------------------------------------------------------------------------


def test_password_change_ends_the_other_sessions(client, account):
    _, username, old = account("a")
    other = sign_in(client, username, "ilk-parola-1")
    body = {"current_password": "ilk-parola-1", "new_password": "ikinci-parola-2"}
    response = client.post("/api/auth/password", json=body, headers=old)
    assert response.status_code == 200
    assert not signed_in(client, old) and not signed_in(client, other)
    assert client.get("/api/auth/me", headers=old).json()["detail"] == "Oturum sonlandırılmış"
    assert signed_in(client, {"Authorization": f"Bearer {response.json()['token']}"})
    assert signed_in(client, sign_in(client, username, "ikinci-parola-2"))


def test_administrator_resets_revokes_and_changes_roles(client, admin, viewer, account):
    user_id, username, session = account("a")
    path = f"/api/users/{user_id}"
    assert client.patch(path, json={"role": "admin"}, headers=viewer).status_code == 403
    assert client.post(f"{path}/revoke-sessions", headers=viewer).status_code == 403
    assert client.patch(path, json={"password": "kisa"}, headers=admin).status_code == 422
    assert client.patch(path, json={"role": "kral"}, headers=admin).status_code == 422
    assert client.patch("/api/users/999999", json={"role": "admin"}, headers=admin).status_code == 404
    assert client.post("/api/users/999999/revoke-sessions", headers=admin).status_code == 404

    assert client.get("/api/users", headers=session).status_code == 403
    assert client.patch(path, json={"role": "admin", "full_name": " Ayşe "}, headers=admin).json()["full_name"] == "Ayşe"
    assert client.get("/api/users", headers=session).status_code == 200, "the new role counts from the next request"
    client.patch(path, json={"role": "viewer"}, headers=admin)
    assert client.get("/api/users", headers=session).status_code == 403

    assert client.patch(path, json={"password": "yeni-parola-3"}, headers=admin).status_code == 200
    assert not signed_in(client, session)
    session = sign_in(client, username, "yeni-parola-3")
    assert client.post(f"{path}/revoke-sessions", headers=admin).status_code == 204
    assert not signed_in(client, session)
    assert signed_in(client, sign_in(client, username, "yeni-parola-3")), "the password itself stays valid"

    entries = [entry for entry in audit_entries(client, admin, "user.") if entry["target"] == username]
    assert {entry["action"] for entry in entries} == {"user.create", "user.update", "user.sessions_revoked"}
    assert any(entry["details"] == {"changed": ["password"]} for entry in entries)
    assert "yeni-parola-3" not in str(entries)


def test_last_administrator_and_own_role_are_protected(client, admin, account):
    me = client.get("/api/auth/me", headers=admin).json()
    assert client.patch(f"/api/users/{me['id']}", json={"role": "viewer"}, headers=admin).status_code == 400
    assert client.patch(f"/api/users/{me['id']}", json={"role": "admin"}, headers=admin).status_code == 200, "no change"

    # Two administrators who demote each other at the same moment must not both succeed.
    first, second = account("a", "admin"), account("b", "admin")
    barrier = threading.Barrier(2)
    codes: list[int] = []

    def demote(headers, target: int) -> None:
        barrier.wait()
        codes.append(client.patch(f"/api/users/{target}", json={"role": "viewer"}, headers=headers).status_code)

    threads = [threading.Thread(target=demote, args=(first[2], second[0])), threading.Thread(target=demote, args=(second[2], first[0]))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(codes) == [200, 403]


def test_session_check_for_the_live_channel(client, admin, account):
    from app.api.respond import session_is_current

    user_id, username, session = account("a")
    token = session["Authorization"].split()[1]

    def current(value: str) -> bool:
        return run(client, lambda: session_is_current(value))

    assert current(token) and not current("") and not current("bozuk")
    assert not current(create_access_token("yok-boyle", "admin"))
    # A session opened by an earlier version of the server names neither version nor account number.
    import jwt

    from app.config import get_settings

    claims = {"sub": username, "role": "viewer", "exp": utcnow() + timedelta(hours=1)}
    legacy = jwt.encode(claims, get_settings().secret_key, algorithm="HS256")
    assert current(legacy) and signed_in(client, {"Authorization": f"Bearer {legacy}"})
    client.post(f"/api/users/{user_id}/revoke-sessions", headers=admin)
    assert not current(token) and not current(legacy)


def test_token_of_a_deleted_account_does_not_open_a_new_one_of_that_name(client, admin, account):
    user_id, username, session = account("a")
    assert client.delete(f"/api/users/{user_id}", headers=admin).status_code == 204
    account("a")
    assert not signed_in(client, session)


# Maintenance --------------------------------------------------------------------------------


def set_host(client, host_id: str, **values) -> None:
    async def work() -> None:
        async with SessionLocal() as db:
            await db.execute(update(Host).where(Host.id == host_id).values(**values))
            await db.commit()

    run(client, work)


def test_host_in_maintenance_raises_no_alerts(client, admin, viewer, agent):
    path = f"/api/hosts/{agent.host_id}/maintenance"
    assert client.put(path, json={"hours": 2}, headers=viewer).status_code == 403
    assert client.delete(path, headers=viewer).status_code == 403
    for hours in (0, 169, -1):
        assert client.put(path, json={"hours": hours}, headers=admin).status_code == 422
    assert client.put("/api/hosts/yok/maintenance", json={"hours": 2}, headers=admin).status_code == 404
    assert client.delete(path, headers=admin).status_code == 404

    agent.ingest(security={"firewall": {"enabled": False}})
    assert "sec.firewall" in active(client, admin, agent.host_id)
    started = client.put(path, json={"hours": 1.5, "reason": " Disk değişimi "}, headers=admin)
    assert started.status_code == 200 and started.json()["reason"] == "Disk değişimi" and started.json()["by"] == "admin"

    agent.ingest(processes=MINER, security={"firewall": {"enabled": False}}, metrics={"cpu_percent": 5})
    assert active(client, admin, agent.host_id) == {}, "an open state alert closes as it does under a mute"
    detail = client.get(f"/api/hosts/{agent.host_id}", headers=viewer).json()
    assert detail["maintenance_until"] and detail["maintenance_reason"] == "Disk değişimi" and detail["cpu"] == 5
    listed = client.get("/api/fleet/maintenance", headers=viewer).json()["hosts"]
    assert any(item["host_id"] == agent.host_id and item["until"] for item in listed)

    set_host(client, agent.host_id, last_seen=utcnow() - timedelta(hours=1))
    run(client, mark_offline_hosts)
    assert active(client, admin, agent.host_id) == {}

    assert client.delete(path, headers=admin).status_code == 204
    agent.ingest(processes=MINER)
    assert "proc.suspicious:xmrig.exe" in active(client, admin, agent.host_id)
    assert client.get(f"/api/hosts/{agent.host_id}", headers=viewer).json()["maintenance_reason"] is None

    noted = messages(client, viewer, agent.host_id, "agent")
    assert "Bakım modu başlatıldı (1.5 saat)" in noted and "Bakım modu bitirildi" in noted
    mine = [entry["action"] for entry in audit_entries(client, admin, "maintenance.") if entry["details"]["host_id"] == agent.host_id]
    assert mine == ["maintenance.end", "maintenance.start"]


def test_expired_maintenance_ends_by_itself(client, admin, viewer, agent):
    from app import mutes

    path = f"/api/hosts/{agent.host_id}/maintenance"
    assert client.put(path, json={"hours": 1}, headers=admin).status_code == 200
    set_host(client, agent.host_id, maintenance_until=utcnow() - timedelta(minutes=1))
    mutes.invalidate()
    agent.ingest(processes=MINER)
    assert "proc.suspicious:xmrig.exe" in active(client, admin, agent.host_id)
    assert client.get(f"/api/hosts/{agent.host_id}", headers=viewer).json()["maintenance_until"] is None
    assert all(item["host_id"] != agent.host_id for item in client.get("/api/fleet/maintenance", headers=viewer).json()["hosts"])
    assert client.delete(path, headers=admin).status_code == 404


def test_state_read_while_a_change_is_stored_is_not_kept(client):
    from app import mutes

    async def scenario() -> bool:
        async with SessionLocal() as db:
            mutes.invalidate()

            class Slow:
                async def execute(self, statement):
                    rows = await db.execute(statement)
                    mutes.invalidate()
                    return rows

            await mutes.maintenance_hosts(Slow())  # type: ignore[arg-type]
            await mutes.active_mutes(Slow())  # type: ignore[arg-type]
            return mutes._maintenance is None and mutes._cache is None

    assert run(client, scenario)


# Session rules --------------------------------------------------------------------------------


def remote(user: str, origin: str = "10.0.0.8", terminal: str = "pts/0") -> dict:
    return {"user": user, "terminal": terminal, "origin": origin, "started": None}


def test_account_names_are_compared_without_their_domain():
    assert {detection.account_name(name) for name in ("KURUM\\Ayse", "ayse@kurum.local", " AYSE ")} == {"ayse"}
    assert detection.account_name(None) == ""


def test_sign_in_after_failures_counts_the_account_and_the_address():
    limit = DEFAULTS["success_after_failures"]
    by_user = [(NOW, "KURUM\\ayse", "10.9.9.9")] * limit
    found = detection.success_after_failures([remote("Ayse")], by_user, DEFAULTS)
    assert [finding.rule_key for finding in found] == ["evt.auth.success:ayse"]
    assert found[0].severity == "critical" and found[0].details["failures"] == limit
    assert detection.success_after_failures([remote("ayse")], by_user[1:], DEFAULTS) == []
    assert detection.success_after_failures([remote("mehmet")], by_user, DEFAULTS) == []

    by_address = [(NOW, f"u{index}", "10.0.0.8") for index in range(limit)]
    assert detection.success_after_failures([remote("mehmet")], by_address, DEFAULTS)
    local = [(NOW, None, "127.0.0.1")] * limit
    assert detection.success_after_failures([remote("mehmet", "127.0.0.1")], local, DEFAULTS) == []
    assert detection.success_after_failures([remote("", "")], [(NOW, None, None)] * limit, DEFAULTS) == []


def test_new_origin_is_reported_only_after_learning():
    learned = NOW - timedelta(hours=DEFAULTS["session_learning_hours"] + 1)
    opened = [remote("ayse"), remote("ayse", terminal="pts/1"), remote("ayse", "")]
    found = detection.new_origin_findings(opened, set(), learned, NOW, DEFAULTS)
    assert [finding.rule_key for finding in found] == ["evt.session.origin:ayse@10.0.0.8"]
    assert detection.new_origin_findings(opened, {("ayse", "10.0.0.8")}, learned, NOW, DEFAULTS) == []
    assert detection.new_origin_findings(opened, set(), NOW - timedelta(hours=1), NOW, DEFAULTS) == []
    assert detection.new_origin_findings(opened, set(), None, NOW, DEFAULTS) == []


def test_spread_counts_hosts_with_a_remote_session_of_the_same_account():
    others = [("PC-2", [remote("KURUM\\ayse")]), ("PC-3", [remote("ayse", "")]), ("PC-4", "bozuk")]
    assert detection.session_spread_findings("PC-1", [remote("ayse")], others, DEFAULTS) == []
    found = detection.session_spread_findings("PC-1", [remote("ayse")], [*others, ("PC-5", [remote("Ayse")])], DEFAULTS)
    assert [finding.rule_key for finding in found] == ["corr.session.spread:ayse"]
    assert found[0].details["names"] == ["PC-1", "PC-2", "PC-5"] and found[0].details["hosts"] == 3


def failure(user: str, address: str) -> dict:
    return {"category": "log", "severity": "medium", "message": "Başarısız oturum açma",
            "details": {"kind": "auth_failure", "user": user, "address": address}}


def test_guessed_password_opens_a_critical_alert(client, admin, agent):
    agent.ingest(sessions=[])
    agent.ingest(sessions=[remote("temiz", "10.20.0.1")])
    assert not any(key.startswith("evt.auth.success") for key in active(client, admin, agent.host_id))
    # The failures and the sign-in they led to arrive in the same report.
    agent.ingest(events=[failure("hedef", "10.20.0.9")] * 5, sessions=[remote("hedef", "10.20.0.9")])
    alert = active(client, admin, agent.host_id)["evt.auth.success:hedef"]
    assert alert["severity"] == "critical" and alert["details"]["failures"] == 5
    assert {item["id"] for item in alert["mitre"]} == {"T1110", "T1078"}


def test_new_origin_alert_after_the_learning_period(client, admin, agent):
    agent.ingest(sessions=[])
    agent.ingest(sessions=[remote("deniz", "10.30.0.1")])
    assert active(client, admin, agent.host_id) == {}, "the host is still learning"

    async def age() -> None:
        async with SessionLocal() as db:
            await db.execute(update(Event).where(Event.host_id == agent.host_id, Event.category == "session")
                             .values(ts=utcnow() - timedelta(hours=100)))
            await db.commit()

    run(client, age)
    agent.ingest(sessions=[])
    agent.ingest(sessions=[remote("deniz", "10.30.0.1")])
    assert active(client, admin, agent.host_id) == {}, "a source seen before"
    agent.ingest(sessions=[remote("deniz", "10.30.0.2")])
    key = "evt.session.origin:deniz@10.30.0.2"
    alert = active(client, admin, agent.host_id)[key]
    assert (alert["category"], alert["count"]) == ("session", 1)
    agent.ingest(sessions=[])
    agent.ingest(sessions=[remote("deniz", "10.30.0.2")])
    assert active(client, admin, agent.host_id)[key]["count"] == 1


def test_account_on_three_hosts_is_reported_until_it_leaves(client, admin):
    agents = [AgentSession(client, f"yayilma-{index}", f"PC-YAYILMA-{index}") for index in range(3)]
    key = "corr.session.spread:gezgin"
    for index, session in enumerate(agents):
        session.ingest(sessions=[remote("gezgin", "10.40.0.1")])
        assert (key in active(client, admin, session.host_id)) == (index == 2)
    agents[0].ingest(sessions=[])
    agents[2].ingest(metrics={"cpu_percent": 1})
    assert key in active(client, admin, agents[2].host_id), "a report without sessions decides nothing"
    agents[2].ingest(sessions=[remote("gezgin", "10.40.0.1")])
    assert key not in active(client, admin, agents[2].host_id)


# Baseline deviations ------------------------------------------------------------------------------


def test_drift_findings_are_bounded_and_leave_out_programs():
    assert detection.drift_findings(None, [{"protocol": "TCP", "ip": "", "port": 80}], None) == []
    listening = [{"protocol": "TCP", "ip": ip, "port": port} for port in range(1000, 1030) for ip in ("0.0.0.0", "::")]
    listening.append({"protocol": "UDP", "ip": "0.0.0.0", "port": 50000})
    found = detection.drift_findings({"programs": [], "listening": [], "startup": []}, listening, {"startup_items": [{"name": "x"}]})
    keys = [finding.rule_key for finding in found]
    assert len(keys) == detection.MAX_DRIFT_FINDINGS + 1 and len(set(keys)) == len(keys)
    assert keys[0] == "drift.listening:TCP/1000" and keys[-1] == "drift.startup:x"


def test_deviation_from_the_baseline_opens_and_closes_alerts(client, admin, agent):
    base = f"/api/hosts/{agent.host_id}/baseline"
    ssh = {"protocol": "TCP", "ip": "0.0.0.0", "port": 22, "process": "sshd"}
    web = {"protocol": "TCP", "ip": "0.0.0.0", "port": 8088, "process": "web"}
    short_lived = {"protocol": "UDP", "ip": "0.0.0.0", "port": 51000, "process": "dns"}
    item = {"name": "yedek", "command": "/usr/bin/yedek", "location": "cron"}

    def drift_alerts() -> set[str]:
        return {key for key in active(client, admin, agent.host_id) if key.startswith("drift.")}

    agent.ingest(connections=[], listening=[ssh], security={"startup_items": []})
    assert drift_alerts() == set(), "no baseline, no deviation"
    assert client.put(base, headers=admin).status_code == 200

    agent.ingest(connections=[], listening=[ssh, web, short_lived], security={"startup_items": [item]})
    assert drift_alerts() == {"drift.listening:TCP/8088", "drift.startup:yedek"}
    agent.ingest(metrics={"cpu_percent": 1})
    agent.ingest(security={"firewall": {"enabled": True}})
    assert drift_alerts() == {"drift.listening:TCP/8088", "drift.startup:yedek"}, "reports without the lists decide nothing"
    agent.ingest(connections=[], listening=[ssh])
    assert drift_alerts() == {"drift.startup:yedek"}

    agent.ingest(connections=[], listening=[ssh, web], security={"startup_items": [item]})
    assert client.put(base, headers=admin).status_code == 200
    agent.ingest(connections=[], listening=[ssh, web], security={"startup_items": [item]})
    assert drift_alerts() == set(), "accepted as normal"

    agent.ingest(connections=[], listening=[ssh, web, {**web, "port": 8089}])
    assert drift_alerts() == {"drift.listening:TCP/8089"}
    assert client.delete(base, headers=admin).status_code == 204
    agent.ingest(connections=[], listening=[ssh, web, {**web, "port": 8089}])
    assert drift_alerts() == set()


def test_muted_deviation_stays_silent(client, admin, agent):
    agent.ingest(connections=[], listening=[])
    client.put(f"/api/hosts/{agent.host_id}/baseline", headers=admin)
    mute = client.post("/api/mutes", json={"rule_prefix": "drift.listening", "host_id": agent.host_id, "hours": 1}, headers=admin)
    assert mute.status_code == 201
    agent.ingest(connections=[], listening=[{"protocol": "TCP", "ip": "0.0.0.0", "port": 9099}])
    assert not any(key.startswith("drift.") for key in active(client, admin, agent.host_id))
    client.delete(f"/api/mutes/{mute.json()['id']}", headers=admin)


# Local accounts ---------------------------------------------------------------------------------------


def person(name: str, admin: bool = False, **more) -> dict:
    return {"name": name, "uid": "1000", "admin": admin, "disabled": False, **more}


def test_reported_accounts_are_cleaned():
    cleaned = respond.clean_accounts([
        {"name": " ayse ", "uid": 1000, "admin": True, "disabled": False, "parola": "x"}, person("ayse"), {"uid": 5}, "bozuk",
        {"name": "b" * 300, "uid": "u" * 100, "admin": "evet", "disabled": "belki"},
    ])
    assert cleaned == [
        {"name": "ayse", "uid": "1000", "admin": True, "disabled": False},
        {"name": "b" * 128, "uid": "u" * 64, "admin": False, "disabled": None},
    ]
    assert len(respond.clean_accounts([person(f"k{index}") for index in range(900)])) == respond.ACCOUNT_LIMIT
    assert respond.clean_accounts("bozuk") == []


def test_cut_off_account_lists_report_only_new_administrators():
    before = [person(f"k{index}") for index in range(respond.ACCOUNT_LIMIT)]
    events, findings = respond.account_changes(before, [person("yeni", True), *before[:-1]])
    assert events == [] and [finding.rule_key for finding in findings] == ["evt.account.admin:yeni"]


def test_account_inventory_events_and_alert(client, admin, viewer, agent):
    path = f"/api/hosts/{agent.host_id}/accounts"
    assert client.get(path, headers=viewer).json() == {"ts": None, "accounts": None}
    assert client.get("/api/hosts/yok/accounts", headers=viewer).status_code == 404
    unique = "envanter-hesabi"
    agent.ingest(accounts=[person("root", True), person(unique), person("eski")])
    assert messages(client, viewer, agent.host_id, "account") == [] and active(client, admin, agent.host_id) == {}

    agent.ingest(accounts=[person("root", True), person(unique, True), person("sizan", True)])
    assert set(messages(client, viewer, agent.host_id, "account")) == {
        "Yerel hesap eklendi: sizan", "Yerel hesap kaldırıldı: eski", f"Hesap yönetici yetkisi aldı: {unique}",
    }
    alerts = active(client, admin, agent.host_id)
    assert set(alerts) == {"evt.account.admin:sizan", f"evt.account.admin:{unique}"}
    assert alerts["evt.account.admin:sizan"]["severity"] == "high"
    agent.ingest(accounts=[person("root", True), person(unique, True), person("sizan", True)])
    assert active(client, admin, agent.host_id)["evt.account.admin:sizan"]["count"] == 1

    body = client.get(path, headers=viewer).json()
    assert body["ts"] and [item["name"] for item in body["accounts"]] == ["root", unique, "sizan"]
    fleet = client.get("/api/fleet/accounts", headers=viewer).json()
    row = next(item for item in fleet["accounts"] if item["name"] == unique)
    assert row["admin_on"] == 1 and row["hosts"][0]["host_id"] == agent.host_id
    assert 1 <= fleet["reporting"] <= fleet["hosts_total"] and fleet["admins"] >= 3 and fleet["truncated"] is False


def test_account_overview_is_sorted_and_bounded():
    rows = [("h1", "PC-1", [person("Administrator", True), person("ayse")]), ("h2", "PC-2", [person("administrator", True)])]
    overview = respond.accounts_overview(rows, 5, limit=1)
    assert overview["truncated"] and overview["reporting"] == 2 and overview["hosts_total"] == 5 and overview["admins"] == 1
    assert overview["accounts"][0]["admin_on"] == 2 and len(overview["accounts"][0]["hosts"]) == 2


# Agent health --------------------------------------------------------------------------------------------


def collector(ok: bool, error: str | None = None) -> dict:
    return {"ok": ok, "error": error, "at": "2026-12-20T10:00:00+00:00"}


def test_agent_status_is_cleaned():
    cleaned = respond.clean_agent_status({
        "collectors": {"logs": collector(False, "x" * 900), "usb": {**collector(True, "eski"), "at": "dün"}, "": collector(True),
                       "bozuk": "x", "belirsiz": {"ok": "evet"}, "a" * 90: collector(True)},
        "queued_events": -4, "dropped_events": 1e30, "repeated_events": "çok", "log_collection": "açık", "fazla": 1,
    })
    assert cleaned["collectors"]["logs"] == {"ok": False, "error": "x" * 300, "at": "2026-12-20T10:00:00+00:00"}
    assert cleaned["collectors"]["usb"] == {"ok": True, "error": None, "at": None}
    assert set(cleaned["collectors"]) == {"logs", "usb", "a" * 32}
    assert (cleaned["queued_events"], cleaned["dropped_events"], cleaned["repeated_events"]) == (0, 2**31 - 1, 0)
    assert cleaned["log_collection"] is None and "fazla" not in cleaned
    many = {"collectors": {f"c{index}": collector(True) for index in range(50)}}
    assert len(respond.clean_agent_status(many)["collectors"]) == respond.COLLECTOR_LIMIT
    assert respond.clean_agent_status({"collectors": []})["collectors"] == {}


def test_failing_collector_opens_an_alert_that_closes(client, admin, viewer, agent):
    path = f"/api/hosts/{agent.host_id}/agent-status"
    assert client.get(path, headers=viewer).json() == {"ts": None, "status": None}
    status = {"collectors": {"logs": collector(False, "PermissionError: erişim yok"), "usb": collector(True)},
              "queued_events": 7, "dropped_events": 2, "repeated_events": 0, "log_collection": True}
    agent.ingest(agent_status=status)
    alert = active(client, admin, agent.host_id)["agent.collector:logs"]
    assert alert["severity"] == "medium" and "PermissionError" in alert["description"]
    agent.ingest(metrics={"cpu_percent": 1})
    assert "agent.collector:logs" in active(client, admin, agent.host_id)

    body = client.get(path, headers=viewer).json()
    assert body["ts"] and body["status"] == status
    fleet = client.get("/api/fleet/agent-status", headers=viewer).json()
    row = next(item for item in fleet["hosts"] if item["host_id"] == agent.host_id)
    assert row["failing"] == ["logs"] and (row["collectors"], row["queued_events"], row["dropped_events"]) == (2, 7, 2)
    assert fleet["reporting"] == len(fleet["hosts"]) <= fleet["hosts_total"]

    agent.ingest(agent_status={**status, "collectors": {"logs": collector(True), "usb": collector(True)}})
    assert active(client, admin, agent.host_id) == {}


def test_views_need_a_session(client):
    for path in ("fleet/maintenance", "fleet/accounts", "fleet/agent-status", "hosts/x/accounts", "hosts/x/agent-status"):
        assert client.get(f"/api/{path}").status_code == 401


# Existing databases -----------------------------------------------------------------------------------------


def test_columns_are_added_to_the_tables_of_an_earlier_version(client):
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine

    from app import schema

    from .conftest import TEST_DATABASE_URL

    added = {
        "users": ["token_version"],
        "hosts": ["maintenance_until", "maintenance_reason", "maintenance_by"],
        "alerts": ["assigned_to"],
    }

    async def scenario() -> dict:
        # A schema of its own: the tables the other tests use are left alone.
        engine = create_async_engine(TEST_DATABASE_URL, connect_args={"server_settings": {"search_path": "onceki_a"}})
        result: dict = {}
        try:
            async with engine.begin() as connection:
                await connection.execute(text("DROP SCHEMA IF EXISTS onceki_a CASCADE"))
                await connection.execute(text("CREATE SCHEMA onceki_a"))
                await connection.run_sync(schema.upgrade)
                for table, columns in added.items():
                    for column in columns:
                        await connection.execute(text(f"ALTER TABLE {table} DROP COLUMN {column}"))
                await connection.execute(text(
                    "INSERT INTO users (username, full_name, password_hash, role, created_at)"
                    " VALUES ('eski', 'Eski Hesap', 'x', 'admin', now())"
                ))
            async with engine.begin() as connection:
                result["first"] = await connection.run_sync(schema.upgrade)
                result["second"] = await connection.run_sync(schema.upgrade)
                result["row"] = (await connection.execute(text("SELECT username, token_version FROM users"))).one()
                await connection.execute(text("DROP SCHEMA onceki_a CASCADE"))
        finally:
            await engine.dispose()
        return result

    result = asyncio.run(scenario())
    expected = {f"{table}.{column} sütunu eklendi" for table, columns in added.items() for column in columns}
    assert set(result["first"]) == expected and result["second"] == []
    assert tuple(result["row"]) == ("eski", None)
    # An account from before the upgrade: no version is version 0, and its session goes on.
    assert User(username="eski").token_version is None


def test_ending_the_sessions_closes_the_live_channel(client, admin, account):
    user_id, _, session = account("a")
    _, _, other = account("b")
    with live(client, other) as untouched:
        with live(client, session) as socket:
            assert client.post(f"/api/users/{user_id}/revoke-sessions", headers=admin).status_code == 204
            with pytest.raises(WebSocketDisconnect) as closed:
                socket.receive_json()
            assert closed.value.code == 4401
        with pytest.raises(WebSocketDisconnect), live(client, session):
            pass
        # The other account still receives what is announced.
        run(client, lambda: hub.broadcast({"type": "alert"}))
        assert untouched.receive_json() == {"type": "alert"}


def test_alert_export_follows_the_owner_filter(client, admin, agent):
    agent.ingest(processes=[{"pid": 9, "name": "mimikatz.exe", "cpu": 1, "mem": 1}])
    params = {"host_id": agent.host_id, "status": "active"}

    def lines(**extra):
        response = client.get("/api/reports/alerts.csv", params={**params, **extra}, headers=admin)
        assert response.status_code == 200
        return len(response.content.decode("utf-8-sig").splitlines()) - 1

    total = lines()
    alert_id = client.get("/api/alerts", params=params, headers=admin).json()["items"][0]["id"]
    assert client.post(f"/api/alerts/{alert_id}/assign", json={"username": "admin"}, headers=admin).status_code == 200
    assert total >= 1 and lines(assignee="me") == 1 and lines(assignee="none") == total - 1

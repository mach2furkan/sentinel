"""Panel sessions, enrollment keys for a limited time, blocked agents and the state of the installation."""

from datetime import timedelta

import jwt
import pytest
from sqlalchemy import select, update
from starlette.websockets import WebSocketDisconnect

from app import duty, readiness
from app.config import get_settings
from app.models import Alert, Host, utcnow
from app.security import ALGORITHM, decode_access_token
from app.team_models import EnrollmentKey, PanelSession

from .conftest import ADMIN_PASSWORD, AgentSession, live
from .test_assurance import in_db
from .test_estate import alerts_of


def sign_in(client, username="admin", password=ADMIN_PASSWORD):
    answer = client.post("/api/auth/login", json={"username": username, "password": password}, headers={"User-Agent": "Deneme/1.0"})
    return {"Authorization": f"Bearer {answer.json()['token']}"}


def enroll(client, key, machine, hostname="PC-YENI"):
    return client.post("/api/agent/enroll", json={"enrollment_key": key, "machine_id": machine, "system": {"hostname": hostname}})


# Sessions ------------------------------------------------------------------------------------------------


def test_one_session_ends_without_the_others(client):
    here, there = sign_in(client), sign_in(client)
    listed = client.get("/api/auth/sessions", headers=here).json()
    assert listed[0]["current"] and listed[0]["client"] == "Deneme/1.0" and sum(item["current"] for item in listed) == 1
    other = client.get("/api/auth/sessions", headers=there).json()[0]["id"]
    assert client.delete(f"/api/auth/sessions/{other}", headers=here).status_code == 204
    assert client.get("/api/auth/me", headers=there).status_code == 401
    assert client.get("/api/auth/me", headers=here).status_code == 200
    assert client.delete(f"/api/auth/sessions/{other}", headers=here).status_code == 404


def test_signing_out_makes_the_token_worthless(client):
    headers = sign_in(client)
    assert client.post("/api/auth/logout", headers=headers).status_code == 204
    assert client.get("/api/auth/me", headers=headers).status_code == 401


def test_signing_out_closes_the_live_channel(client):
    headers = sign_in(client)
    with live(client, headers) as socket:
        assert client.post("/api/auth/logout", headers=headers).status_code == 204
        with pytest.raises(WebSocketDisconnect) as closed:
            socket.receive_json()
    assert closed.value.code == 4401


def test_the_live_channel_ends_with_the_session(client):
    token = sign_in(client)["Authorization"].split()[1]
    claims = {**decode_access_token(token), "exp": utcnow() + timedelta(seconds=2)}
    short = jwt.encode(claims, get_settings().secret_key, algorithm=ALGORITHM)
    with live(client, {"Authorization": f"Bearer {short}"}) as socket, pytest.raises(WebSocketDisconnect) as closed:
        socket.receive_json()
    assert closed.value.code == 4401


def test_nobody_sees_or_ends_the_session_of_another_account(client, admin, viewer):
    foreign = client.get("/api/auth/sessions", headers=admin).json()[0]["id"]
    assert foreign not in [item["id"] for item in client.get("/api/auth/sessions", headers=viewer).json()]
    assert client.delete(f"/api/auth/sessions/{foreign}", headers=viewer).status_code == 404
    assert client.get("/api/auth/me", headers=admin).status_code == 200


def test_a_new_password_ends_the_listed_sessions(client, admin):
    account = {"username": "oturum.kisi", "password": "oturum-kisi-parolasi"}
    user = client.post("/api/users", json={**account, "role": "viewer"}, headers=admin).json()
    first, second = sign_in(client, *account.values()), sign_in(client, *account.values())
    answer = client.post(
        "/api/auth/password", json={"current_password": account["password"], "new_password": "yepyeni-bir-parola"}, headers=first,
    ).json()
    fresh = {"Authorization": f"Bearer {answer['token']}"}
    assert client.get("/api/auth/me", headers=second).status_code == 401
    assert len(client.get("/api/auth/sessions", headers=fresh).json()) == 1
    client.post(f"/api/users/{user['id']}/revoke-sessions", headers=admin)
    assert client.get("/api/auth/me", headers=fresh).status_code == 401
    assert not in_db(client, lambda db: db.scalar(select(PanelSession.id).where(PanelSession.user_id == user["id"])))


# Enrollment keys --------------------------------------------------------------------------------------------


def test_a_key_admits_so_many_computers_and_tags_them(client, admin, viewer):
    body = {"name": "Laboratuvar", "tag": "Laboratuvar", "hours": 24, "max_uses": 1}
    assert client.post("/api/settings/enrollment/keys", json=body, headers=viewer).status_code == 403
    created = client.post("/api/settings/enrollment/keys", json=body, headers=admin).json()
    assert client.post("/api/settings/enrollment/keys", json=body, headers=admin).status_code == 409
    joined = enroll(client, created["key"], "machine-lab-1")
    assert joined.status_code == 200
    host = client.get(f"/api/hosts/{joined.json()['host_id']}", headers=admin).json()
    assert host["hostname"] == "PC-YENI"
    groups = client.get("/api/fleet/groups", headers=admin).json()["groups"]
    assert next(group for group in groups if group["tag"] == created["tag"])["hosts"] == 1

    assert enroll(client, created["key"], "machine-lab-2").status_code == 403, "the key is used up"
    assert enroll(client, created["key"], "machine-lab-1").status_code == 200, "a known computer comes back"
    listed = next(key for key in client.get("/api/settings/enrollment/keys", headers=admin).json() if key["id"] == created["id"])
    assert (listed["uses"], listed["state"]) == (1, "used") and "key" not in listed and listed["prefix"] == created["key"][:10]
    assert client.delete(f"/api/settings/enrollment/keys/{created['id']}", headers=admin).status_code == 204
    assert enroll(client, created["key"], "machine-lab-1").status_code == 403


def test_an_expired_key_admits_nobody(client, admin):
    created = client.post("/api/settings/enrollment/keys", json={"name": "Süreli", "hours": 1}, headers=admin).json()
    past = utcnow() - timedelta(minutes=1)
    in_db(client, lambda db: db.execute(update(EnrollmentKey).where(EnrollmentKey.id == created["id"]).values(expires_at=past)))
    answer = enroll(client, created["key"], "machine-gec")
    assert answer.status_code == 403 and "süresi" in answer.json()["detail"]
    client.delete(f"/api/settings/enrollment/keys/{created['id']}", headers=admin)


# Blocked agents ------------------------------------------------------------------------------------------------


def test_a_blocked_agent_stays_out_until_the_block_is_lifted(client, admin, viewer, agent):
    from .conftest import ENROLLMENT_KEY

    path = f"/api/hosts/{agent.host_id}/block"
    assert client.get("/api/agent/check", headers=agent.headers).json()["status"] == "ok"
    assert client.post(path, json={"reason": "x"}, headers=viewer).status_code == 403
    assert client.post(path, json={"reason": "Çalındı"}, headers=admin).status_code == 200
    assert client.post(path, json={}, headers=admin).status_code == 409
    assert client.post("/api/agent/ingest", json={}, headers=agent.headers).status_code == 401
    assert enroll(client, ENROLLMENT_KEY, agent.machine_id).status_code == 423
    listed = client.get("/api/settings/enrollment/blocked", headers=admin).json()
    entry = next(item for item in listed if item["host_id"] == agent.host_id)
    assert entry["reason"] == "Çalındı" and entry["blocked_by"] == "admin"

    body = {"machine_id": agent.machine_id}
    assert client.post("/api/settings/enrollment/unblock", json=body, headers=admin).status_code == 204
    assert client.post("/api/settings/enrollment/unblock", json=body, headers=admin).status_code == 404
    assert enroll(client, ENROLLMENT_KEY, agent.machine_id).json()["host_id"] == agent.host_id


def test_a_renewed_key_replaces_the_old_one(client, admin, agent):
    assert client.post(f"/api/hosts/{agent.host_id}/renew-key", headers=admin).status_code == 200
    assert client.post("/api/agent/ingest", json={}, headers=agent.headers).status_code == 401
    assert AgentSession(client, agent.machine_id, "PC-AYNI").host_id == agent.host_id


# New rules and outages ---------------------------------------------------------------------------------------------


def test_a_program_that_spreads_is_noticed_on_the_third_computer(client, admin):
    machines = [AgentSession(client, f"machine-dalga-{index}", f"PC-DALGA-{index}") for index in range(3)]
    for machine in machines:
        machine.ingest(software=[{"name": "Defter", "version": "1"}])
    for index, machine in enumerate(machines):
        machine.ingest(software=[{"name": "Defter", "version": "1"}, {"name": "Yayılan Araç", "version": str(index)}])
    assert "evt.software.wave:yayılan araç" not in alerts_of(client, admin, machines[1].host_id)
    alert = alerts_of(client, admin, machines[2].host_id)["evt.software.wave:yayılan araç"]
    assert alert["details"]["hosts"] == 3 and alert["mitre"][0]["id"] == "T1072"
    assert not any("defter" in key for key in alerts_of(client, admin, machines[2].host_id))


def test_the_same_new_administrator_on_three_computers(client, admin):
    machines = [AgentSession(client, f"machine-hesap-{index}", f"PC-HESAP-{index}") for index in range(3)]
    for machine in machines:
        machine.ingest(accounts=[{"name": "ali", "uid": "1", "admin": False}])
        machine.ingest(accounts=[{"name": "ali", "uid": "1", "admin": False}, {"name": "destek$", "uid": "2", "admin": True}])
    assert "evt.account.wave:destek$" not in alerts_of(client, admin, machines[1].host_id)
    alert = alerts_of(client, admin, machines[2].host_id)["evt.account.wave:destek$"]
    assert alert["severity"] == "critical" and alert["details"]["hosts"] == 3


def test_an_outage_is_one_message(client, admin, monkeypatch):
    from app import main

    assert duty.is_outage(3, 12) and not duty.is_outage(2, 4) and not duty.is_outage(3, 100)
    text = duty.outage_message([f"PC-{index:02}" for index in range(12)], 20)["text"]
    assert "20 bilgisayarın 12 tanesiyle" in text and "PC-09 ve 2 bilgisayar daha" in text

    single, together = [], []
    monkeypatch.setattr(main, "notify", single.append)
    monkeypatch.setattr(main, "notify_outage", lambda alerts, message: together.append((alerts, message)))
    monkeypatch.setattr(duty, "OUTAGE_SHARE", 0)
    machines = [AgentSession(client, f"machine-kesinti-{index}", f"PC-KESINTI-{index}") for index in range(4)]
    client.post(f"/api/hosts/{machines[3].host_id}/block", json={}, headers=admin)

    async def silence(db):
        ids = [machine.host_id for machine in machines]
        await db.execute(update(Host).where(Host.id.in_(ids)).values(last_seen=utcnow() - timedelta(hours=1)))

    in_db(client, silence)
    client.portal.call(main.mark_offline_hosts)
    names = {alert["hostname"] for alert in together[0][0]}
    assert not single and {"PC-KESINTI-0", "PC-KESINTI-1", "PC-KESINTI-2"} <= names and "PC-KESINTI-3" not in names
    offline = select(Alert.id).where(Alert.host_id == machines[0].host_id, Alert.rule_key == "agent.offline")
    opened = in_db(client, lambda db: db.scalar(offline))
    assert opened, "every computer still has its own alert"


# The state of the installation -------------------------------------------------------------------------------------------


def facts(**changes):
    now = utcnow().isoformat()
    channel = {"enabled": True, "last_error": None}
    return {
        "published_secrets": [], "https": True, "local": False, "admins": 2, "admins_2fa": 2, "network": True,
        "channels": {"webhook": channel, "mail": channel, "syslog": channel}, "webhook_signed": True, "syslog_protocol": "tls",
        "escalation": True, "last_backup": {"ok": True, "ts": now}, "last_seal": {"ok": True, "ts": now},
        "daily_backup": True, "daily_seal": True, "free_bytes": 10**12, "hosts": 3, "silent": 0, "outdated": 0, "assets": 3, **changes,
    }


def test_a_finished_installation_scores_everything():
    checks = readiness.evaluate(facts(), utcnow())
    assert readiness.score(checks) == 100 and all(check.state == "ok" and not check.advice for check in checks)


@pytest.mark.parametrize(("key", "state", "changes"), [
    ("secrets", "fail", {"published_secrets": ["SENTINEL_SECRET_KEY"]}),
    ("https", "fail", {"https": False}),
    ("two_factor", "warn", {"admins_2fa": 1}),
    ("second_admin", "warn", {"admins": 1, "admins_2fa": 1}),
    ("network", "warn", {"network": False}),
    ("channel", "fail", {"channels": {name: {"enabled": False, "last_error": None} for name in ("webhook", "mail", "syslog")}}),
    ("signature", "warn", {"webhook_signed": False}),
    ("syslog_tls", "warn", {"syslog_protocol": "udp"}),
    ("backup", "fail", {"last_backup": {"ok": True, "ts": "2026-01-01T00:00:00+00:00"}}),
    ("backup", "warn", {"daily_backup": False}),
    ("seal", "warn", {"last_seal": None}),
    ("disk", "fail", {"free_bytes": 1000}),
    ("agents", "fail", {"hosts": 0}),
    ("versions", "warn", {"outdated": 1}),
    ("assets", "warn", {"assets": 1}),
])
def test_each_open_point_is_named(key, state, changes):
    checks = {check.key: check for check in readiness.evaluate(facts(**changes), utcnow())}
    assert checks[key].state == state and checks[key].advice
    assert readiness.score(list(checks.values())) < 100


def test_the_support_file_names_nobody(client, admin, viewer, agent):
    assert client.get("/api/system/readiness", headers=viewer).status_code == 403
    state = client.get("/api/system/readiness", headers=admin).json()
    assert 0 < state["score"] < 100 and sum(state["counts"].values()) == len(state["checks"])
    answer = client.get("/api/system/support", headers=admin)
    document = answer.json()
    assert document["database"]["version"] and any(table["name"] == "alerts" for table in document["database"]["tables"])
    assert document["readiness"]["checks"]["backup"] == "fail"
    for private in ("PC-", '"admin"', "izleyici", "test-kayit-anahtari", "127.0.0.1", "testclient"):
        assert private not in answer.text, private

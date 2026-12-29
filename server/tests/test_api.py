"""End to end checks of the HTTP API: sign-in, agent protocol, alert lifecycle, exports."""

import re
from datetime import timedelta

from sqlalchemy import update

from app import __version__
from app.db import SessionLocal
from app.main import mark_offline_hosts
from app.models import Host, utcnow

from .conftest import live


def active_alerts(client, admin, host_id) -> dict[str, dict]:
    response = client.get("/api/alerts", params={"status": "active", "host_id": host_id, "limit": 200}, headers=admin)
    assert response.status_code == 200
    return {alert["rule_key"]: alert for alert in response.json()["items"]}


def auth_failure(user="Administrator", address="203.0.113.57") -> dict:
    return {
        "category": "log", "severity": "low", "message": f"Başarısız oturum açma denemesi: {user}",
        "details": {"source": "Security", "event_id": 4625, "kind": "auth_failure", "user": user, "address": address},
    }


# Authentication and authorization -------------------------------------------


def test_requests_without_a_session_are_rejected(client):
    assert client.get("/api/hosts").status_code == 401
    assert client.get("/api/hosts", headers={"Authorization": "Bearer gecersiz"}).status_code == 401


def test_wrong_password_is_rejected_and_repeated_failures_lock_the_account(client):
    for _ in range(5):
        response = client.post("/api/auth/login", json={"username": "olmayan", "password": "yanlis"})
        assert response.status_code == 401
    response = client.post("/api/auth/login", json={"username": "olmayan", "password": "yanlis"})
    assert response.status_code == 429


def test_viewer_can_read_but_cannot_change(client, admin, viewer, agent):
    assert client.get("/api/hosts", headers=viewer).status_code == 200
    assert client.get("/api/settings/thresholds", headers=viewer).status_code == 200

    assert client.get("/api/settings/enrollment", headers=viewer).status_code == 403
    assert client.get("/api/users", headers=viewer).status_code == 403
    assert client.put("/api/settings/thresholds", json={"cpu_percent": 50}, headers=viewer).status_code == 403
    assert client.patch(f"/api/hosts/{agent.host_id}", json={"display_name": "x"}, headers=viewer).status_code == 403
    assert client.delete(f"/api/hosts/{agent.host_id}", headers=viewer).status_code == 403


def test_live_channel_requires_a_valid_token(client, admin):
    import pytest
    from starlette.websockets import WebSocketDisconnect

    with pytest.raises(WebSocketDisconnect):
        with live(client, {"Authorization": "Bearer gecersiz"}):
            pass
    with live(client, admin) as socket:
        assert socket.accepted_subprotocol == "sentinel", "the token is never sent back"
    token = admin["Authorization"].split()[1]
    with pytest.raises(WebSocketDisconnect):
        # An address is written to access logs, so a token in it opens nothing.
        with client.websocket_connect(f"/api/ws?token={token}"):
            pass


def _operations(client):
    for path, methods in client.get("/api/openapi.json").json()["paths"].items():
        for method in methods:
            yield method.upper(), re.sub(r"\{[^}]+\}", "1", path)


def test_every_endpoint_asks_who_is_calling(client):
    """Covers endpoints added later as well: one without a check has to be listed here on purpose."""
    public = {("POST", "/api/auth/login"), ("POST", "/api/agent/enroll"), ("GET", "/api/health"), ("GET", "/api/ready")}
    operations = set(_operations(client))
    assert public < operations and len(operations) > 150
    assert not [item for item in operations - public if client.request(*item).status_code != 401]


def test_a_viewer_can_change_nothing(client, viewer):
    own = ("/api/auth/", "/api/agent/")
    writes = [item for item in _operations(client) if item[0] != "GET" and not item[1].startswith(own)]
    assert len(writes) > 50
    assert not [item for item in writes if client.request(*item, headers=viewer).status_code != 403]


# Agent protocol ---------------------------------------------------------------


def test_enrollment_requires_the_shared_key(client):
    body = {"enrollment_key": "yanlış-anahtar", "machine_id": "machine-x", "system": {"hostname": "X"}}
    assert client.post("/api/agent/enroll", json=body).status_code == 403


def test_ingest_requires_an_agent_token(client):
    assert client.post("/api/agent/ingest", json={"metrics": {}}).status_code == 401
    headers = {"Authorization": "Bearer bilinmeyen-anahtar"}
    assert client.post("/api/agent/ingest", json={"metrics": {}}, headers=headers).status_code == 401


def test_reenrollment_rotates_the_token_and_keeps_the_host(client, agent):
    from .conftest import AgentSession

    again = AgentSession(client, agent.machine_id, "PC-yeni")
    assert again.host_id == agent.host_id
    assert client.post("/api/agent/ingest", json={"metrics": {}}, headers=agent.headers).status_code == 401
    again.ingest(metrics={"cpu_percent": 5})


def test_reported_data_is_visible_through_the_host_endpoints(client, admin, agent):
    agent.ingest(
        metrics={"cpu_percent": 12.5, "mem_percent": 40, "disks": [{"mount": "C:\\", "percent": 55}], "process_count": 3},
        processes=[{"pid": 4, "name": "System", "exe": ""}],
        connections=[{"remote_ip": "142.250.187.110", "remote_port": 443, "process": "chrome.exe"}],
        listening=[{"ip": "0.0.0.0", "port": 445, "process": "System"}],
        security={"firewall": {"enabled": True}, "antivirus": {"enabled": True, "realtime": True}, "startup_items": []},
    )

    host = client.get(f"/api/hosts/{agent.host_id}", headers=admin).json()
    assert host["status"] == "online"
    assert (host["cpu"], host["mem"], host["disk"], host["risk_score"]) == (12.5, 40, 55, 0)

    points = client.get(f"/api/hosts/{agent.host_id}/metrics", headers=admin).json()["points"]
    assert len(points) == 1 and points[0]["cpu"] == 12.5
    assert client.get(f"/api/hosts/{agent.host_id}/processes", headers=admin).json()["data"][0]["name"] == "System"
    assert client.get(f"/api/hosts/{agent.host_id}/connections", headers=admin).json()["data"]["listening"][0]["port"] == 445
    assert client.get(f"/api/hosts/{agent.host_id}/security", headers=admin).json()["data"]["firewall"]["enabled"] is True
    assert client.get("/api/overview", headers=admin).status_code == 200
    assert client.get("/api/hosts/olmayan-kimlik", headers=admin).status_code == 404


# Alert lifecycle --------------------------------------------------------------


def test_state_alerts_open_and_close_with_the_condition(client, admin, agent):
    agent.ingest(security={"firewall": {"enabled": False}, "antivirus": {"enabled": False}})
    alerts = active_alerts(client, admin, agent.host_id)
    assert set(alerts) == {"sec.firewall", "sec.antivirus"}
    assert client.get(f"/api/hosts/{agent.host_id}", headers=admin).json()["risk_score"] == 65

    agent.ingest(security={"firewall": {"enabled": True}, "antivirus": {"enabled": False}})
    assert set(active_alerts(client, admin, agent.host_id)) == {"sec.antivirus"}
    assert client.get(f"/api/hosts/{agent.host_id}", headers=admin).json()["risk_score"] == 40

    # A payload without a security audit must leave security alerts untouched.
    agent.ingest(metrics={"cpu_percent": 5})
    assert set(active_alerts(client, admin, agent.host_id)) == {"sec.antivirus"}


def test_event_alerts_stay_open_until_an_operator_resolves_them(client, admin, viewer, agent):
    event = {
        "category": "integrity", "severity": "high", "message": "İzlenen dosya değiştirildi: /etc/hosts",
        "details": {"path": "/etc/hosts", "action": "modified"},
    }
    # The same file reported twice in one request must not open two alerts.
    agent.ingest(events=[event, event])
    agent.ingest(metrics={"cpu_percent": 5})
    alert = active_alerts(client, admin, agent.host_id)["evt.integrity:/etc/hosts"]
    assert (alert["count"], alert["status"]) == (2, "open")

    assert client.post(f"/api/alerts/{alert['id']}/resolve", headers=viewer).status_code == 403
    acknowledged = client.post(f"/api/alerts/{alert['id']}/acknowledge", headers=admin).json()
    assert (acknowledged["status"], acknowledged["acknowledged_by"]) == ("acknowledged", "admin")
    assert client.get(f"/api/hosts/{agent.host_id}", headers=admin).json()["risk_score"] == 25

    assert client.post(f"/api/alerts/{alert['id']}/resolve", headers=admin).json()["status"] == "resolved"
    assert client.post(f"/api/alerts/{alert['id']}/resolve", headers=admin).status_code == 409
    assert active_alerts(client, admin, agent.host_id) == {}
    assert client.get(f"/api/hosts/{agent.host_id}", headers=admin).json()["risk_score"] == 0


def test_oversized_names_from_an_agent_do_not_break_ingestion(client, admin, agent):
    path = "C:\\" + "a" * 600
    agent.ingest(events=[{
        "category": "integrity", "severity": "medium", "message": "İzlenen konumda yeni dosya",
        "details": {"path": path, "action": "created"},
    }])
    assert len(active_alerts(client, admin, agent.host_id)) == 1


def test_silent_agent_is_marked_offline_and_recovers(client, admin, agent):
    async def silence() -> None:
        async with SessionLocal() as db:
            await db.execute(update(Host).where(Host.id == agent.host_id).values(last_seen=utcnow() - timedelta(hours=1)))
            await db.commit()
        await mark_offline_hosts()

    client.portal.call(silence)
    assert client.get(f"/api/hosts/{agent.host_id}", headers=admin).json()["status"] == "offline"
    assert set(active_alerts(client, admin, agent.host_id)) == {"agent.offline"}

    agent.ingest(metrics={"cpu_percent": 5})
    host = client.get(f"/api/hosts/{agent.host_id}", headers=admin).json()
    assert (host["status"], host["risk_score"]) == ("online", 0)
    assert active_alerts(client, admin, agent.host_id) == {}


# Operating system logs ----------------------------------------------------------


def test_failed_sign_ins_raise_one_alert_once_the_threshold_is_reached(client, admin, agent):
    agent.ingest(events=[auth_failure() for _ in range(7)])
    assert active_alerts(client, admin, agent.host_id) == {}

    agent.ingest(events=[auth_failure(user="yedek")])
    alerts = active_alerts(client, admin, agent.host_id)
    assert set(alerts) == {"evt.auth.bruteforce"}
    assert alerts["evt.auth.bruteforce"]["severity"] == "high"
    assert alerts["evt.auth.bruteforce"]["details"]["count"] == 8
    assert alerts["evt.auth.bruteforce"]["details"]["pattern"] == "burst"
    assert alerts["evt.auth.bruteforce"]["details"]["user"] == "yedek"

    stored = client.get("/api/events", params={"host_id": agent.host_id, "category": "log"}, headers=admin).json()
    assert stored["total"] == 8


def test_spread_out_sign_in_failures_raise_the_same_alert(client, admin, agent):
    from datetime import timedelta as delta

    # Ten failures, six minutes apart: never more than two inside the ten minute burst window.
    now = utcnow()
    for index in range(9, 0, -1):
        event = {**auth_failure(), "ts": (now - delta(minutes=6 * index)).isoformat()}
        agent.ingest(events=[event])
    assert active_alerts(client, admin, agent.host_id) == {}

    agent.ingest(events=[auth_failure()])
    alert = active_alerts(client, admin, agent.host_id)["evt.auth.bruteforce"]
    assert alert["details"]["pattern"] == "slow"
    assert alert["details"]["count"] == 10


def test_notable_log_records_become_alerts(client, admin, agent):
    def record(kind: str, **details) -> dict:
        return {"category": "log", "severity": "medium", "message": kind, "details": {"kind": kind, **details}}

    agent.ingest(events=[
        record("audit_cleared"),
        record("service_installed", service="WinRing0"),
        record("account_created", user="destek"),
        record("group_changed", group="Administrators", member="destek"),
        {"category": "log", "severity": "low", "message": "Disk hatası", "details": {"source": "System", "level": "error"}},
    ])
    alerts = active_alerts(client, admin, agent.host_id)
    assert {key: alert["severity"] for key, alert in alerts.items()} == {
        "evt.log.audit_cleared": "critical",
        "evt.log.service:WinRing0": "medium",
        "evt.log.account:destek": "medium",
        "evt.log.group:Administrators:destek": "high",
    }


# Settings, search and exports -------------------------------------------------


def test_threshold_changes_apply_to_the_next_evaluation(client, admin, agent):
    defaults = client.get("/api/settings/thresholds", headers=admin).json()
    assert client.put("/api/settings/thresholds", json={"cpu_percent": "abc"}, headers=admin).status_code == 422
    try:
        saved = client.put("/api/settings/thresholds", json={"disk_percent": 50}, headers=admin).json()
        assert saved["disk_percent"] == 50 and saved["cpu_percent"] == defaults["cpu_percent"]
        agent.ingest(metrics={"disks": [{"mount": "D:\\", "percent": 60}]})
        assert set(active_alerts(client, admin, agent.host_id)) == {"perf.disk:D:\\"}
    finally:
        client.put("/api/settings/thresholds", json=defaults, headers=admin)


def test_event_search_treats_wildcards_literally(client, admin, agent):
    agent.ingest(events=[
        {"category": "agent", "severity": "info", "message": "disk %100 dolu"},
        {"category": "agent", "severity": "info", "message": "disk 1100 blok"},
    ])
    found = client.get("/api/events", params={"host_id": agent.host_id, "q": "%100"}, headers=admin).json()
    assert [item["message"] for item in found["items"]] == ["disk %100 dolu"]


def test_csv_exports_open_correctly_in_spreadsheets(client, admin, agent):
    agent.ingest(events=[{"category": "agent", "severity": "info", "message": "Türkçe karakter: ğüşiöç"}])
    response = client.get("/api/reports/events.csv", params={"host_id": agent.host_id}, headers=admin)
    assert response.status_code == 200
    assert response.content.startswith(b"\xef\xbb\xbf")
    text = response.content.decode("utf-8-sig")
    assert text.splitlines()[0] == "Zaman;Bilgisayar;Kategori;Önem;Mesaj"
    assert "Türkçe karakter: ğüşiöç" in text

    assert client.get("/api/reports/alerts.csv", headers=admin).status_code == 200
    summary = client.get("/api/reports/summary", params={"days": 7}, headers=admin).json()
    assert any(row["host_id"] == agent.host_id for row in summary["hosts"])


def test_user_management_protects_the_last_administrator(client, admin):
    body = {"username": "gecici", "password": "gecici-parola", "role": "viewer"}
    created = client.post("/api/users", json=body, headers=admin)
    assert created.status_code == 201
    assert client.post("/api/users", json=body, headers=admin).status_code == 409
    assert client.post("/api/users", json={**body, "username": "kisa", "password": "123"}, headers=admin).status_code == 422

    me = client.get("/api/auth/me", headers=admin).json()
    assert client.delete(f"/api/users/{me['id']}", headers=admin).status_code == 400
    assert client.delete(f"/api/users/{created.json()['id']}", headers=admin).status_code == 204


def test_deleting_a_host_removes_its_data(client, admin, agent):
    agent.ingest(metrics={"cpu_percent": 5}, events=[auth_failure()])
    assert client.delete(f"/api/hosts/{agent.host_id}", headers=admin).status_code == 204
    assert client.get(f"/api/hosts/{agent.host_id}", headers=admin).status_code == 404
    assert client.get("/api/events", params={"host_id": agent.host_id}, headers=admin).json()["total"] == 0
    assert client.post("/api/agent/ingest", json={"metrics": {}}, headers=agent.headers).status_code == 401


# Correlation across hosts, new ports, clock --------------------------------------


def test_one_address_failing_on_several_hosts_is_reported_as_distributed(client, admin):
    from .conftest import AgentSession

    address = "198.51.100.77"
    sessions = [AgentSession(client, f"machine-dagitik-{index}", f"PC-DAGITIK-{index}") for index in range(3)]
    for session in sessions[:2]:
        session.ingest(events=[auth_failure("dagitik", address), auth_failure("dagitik", address)])
        assert not any(key.startswith("evt.auth") for key in active_alerts(client, admin, session.host_id))

    sessions[2].ingest(events=[auth_failure("dagitik", address), auth_failure("dagitik", address)])
    alerts = active_alerts(client, admin, sessions[2].host_id)
    alert = alerts[f"evt.auth.distributed:{address}"]
    assert alert["severity"] == "critical"
    assert alert["details"]["hosts"] == 3 and alert["details"]["count"] == 6
    assert "evt.auth.bruteforce" not in alerts
    assert {item["id"] for item in alert["mitre"]} == {"T1110.003", "T1110.004"}


def test_port_opened_between_two_reports_raises_an_alert(client, admin, agent):
    sockets = [{"protocol": "TCP", "ip": "0.0.0.0", "port": 445, "process": "System"}]
    agent.ingest(connections=[], listening=sockets)
    assert active_alerts(client, admin, agent.host_id) == {}

    agent.ingest(connections=[], listening=sockets + [{"protocol": "TCP", "ip": "0.0.0.0", "port": 8443, "process": "srv.exe"}])
    assert set(active_alerts(client, admin, agent.host_id)) == {"evt.listen.new:8443"}


def test_wrong_agent_clock_opens_an_alert_that_closes_when_corrected(client, admin, agent):
    agent.ingest(sent_at=(utcnow() - timedelta(minutes=20)).isoformat())
    assert "agent.clock" in active_alerts(client, admin, agent.host_id)
    agent.ingest(sent_at=utcnow().isoformat())
    assert "agent.clock" not in active_alerts(client, admin, agent.host_id)


# Rules, mutes, risk, audit --------------------------------------------------------


def test_restart_and_rename_are_reported_once_each(client, admin, agent):
    agent.ingest(metrics={"cpu_percent": 5, "uptime_seconds": 500_000})
    assert active_alerts(client, admin, agent.host_id) == {}

    agent.ingest(metrics={"cpu_percent": 5, "uptime_seconds": 40}, system={"hostname": "YENI-AD", "agent_version": __version__})
    alerts = active_alerts(client, admin, agent.host_id)
    assert set(alerts) == {"evt.reboot", "evt.host.renamed"}
    assert alerts["evt.host.renamed"]["details"]["current"] == "YENI-AD"

    # The next reports carry the new name and a rising uptime: nothing is counted again.
    agent.ingest(metrics={"cpu_percent": 5, "uptime_seconds": 45}, system={"hostname": "YENI-AD", "agent_version": __version__})
    alerts = active_alerts(client, admin, agent.host_id)
    assert alerts["evt.reboot"]["count"] == 1 and alerts["evt.host.renamed"]["count"] == 1
    assert client.get(f"/api/hosts/{agent.host_id}", headers=admin).json()["hostname"] == "YENI-AD"


def test_hardware_state_alerts_close_when_the_reading_recovers(client, admin, agent):
    agent.ingest(metrics={
        "cpu_percent": 5, "mem_percent": 91, "swap_total": 2**30, "swap_percent": 95,
        "gpu": {"temperature_c": 95}, "battery": {"percent": 5, "plugged": False}, "uptime_seconds": 90 * 86400,
    })
    assert set(active_alerts(client, admin, agent.host_id)) == {"perf.swap", "perf.gpu_temperature", "perf.battery", "perf.uptime"}

    agent.ingest(metrics={
        "cpu_percent": 5, "mem_percent": 50, "swap_total": 2**30, "swap_percent": 95,
        "gpu": {"temperature_c": 55}, "battery": {"percent": 5, "plugged": True}, "uptime_seconds": 90 * 86400 + 5,
    })
    assert set(active_alerts(client, admin, agent.host_id)) == {"perf.uptime"}


def test_scanning_masquerading_and_shell_connections_raise_alerts(client, admin, agent):
    sweep = [{"process": "worm.exe", "remote_ip": f"10.1.0.{index}", "remote_port": 445} for index in range(1, 25)]
    probe = [{"process": "probe", "remote_ip": "203.0.113.9", "remote_port": port} for port in range(1000, 1016)]
    shell = [{"process": "bash", "remote_ip": "198.51.100.4", "remote_port": 4443}]
    agent.ingest(
        connections=sweep + probe + shell, listening=[],
        processes=[{"pid": 9, "name": "svchost.exe", "exe": "C:\\ProgramData\\svchost.exe"}],
        security={"uac_enabled": False, "startup_items": [{"name": "upd", "command": "C:\\Windows\\Temp\\upd.exe"}]},
    )
    assert set(active_alerts(client, admin, agent.host_id)) == {
        "net.scan:445:worm.exe", "net.sweep:203.0.113.9:probe", "net.shell:bash", "proc.masquerade:svchost.exe",
        "sec.uac", "sec.autorun:upd",
        # Discovery, execution, evasion and persistence on one host: the alerts above form a chain.
        "corr.chain",
    }

    agent.ingest(connections=[], listening=[], processes=[], security={"uac_enabled": True, "startup_items": []})
    assert active_alerts(client, admin, agent.host_id) == {}


def test_mass_file_change_and_privileged_commands_raise_alerts(client, admin, agent):
    def change(index):
        return {
            "id": f"toplu-{index}", "category": "integrity", "severity": "high", "message": "Dosya değiştirildi",
            "details": {"path": f"/srv/veri/{index}.db", "action": "modified"},
        }

    def sudo(command):
        details = {"kind": "privilege_use", "user": "ali", "command": command}
        return {"category": "log", "severity": "info", "message": "sudo", "details": details}

    deleted = {"kind": "account_deleted", "user": "eski"}
    logs = [
        sudo("/usr/sbin/visudo"), sudo("/usr/bin/ls"),
        {"category": "log", "severity": "medium", "message": "Hesap silindi", "details": deleted},
    ]
    agent.ingest(events=[change(index) for index in range(12)] + logs)
    alerts = active_alerts(client, admin, agent.host_id)
    assert {"evt.integrity.mass", "evt.log.privilege:ali", "evt.log.account_deleted:eski"} <= set(alerts)
    assert alerts["evt.integrity.mass"]["severity"] == "critical"
    assert alerts["evt.integrity.mass"]["details"]["count"] == 12
    assert alerts["evt.log.privilege:ali"]["count"] == 1

    # The same report delivered again holds only known events and counts nothing a second time.
    agent.ingest(events=[change(index) for index in range(12)])
    assert active_alerts(client, admin, agent.host_id)["evt.integrity.mass"]["count"] == 1


def test_attack_chain_opens_from_the_alerts_of_several_stages(client, admin, agent):
    agent.ingest(security={"antivirus": {"enabled": False}})
    agent.ingest(events=[auth_failure() for _ in range(8)])
    assert "corr.chain" not in active_alerts(client, admin, agent.host_id)

    # A third stage, impact, completes the chain in the report that brings it.
    changes = [
        {"category": "integrity", "severity": "high", "message": "değişti", "details": {"path": f"/srv/{index}"}}
        for index in range(10)
    ]
    agent.ingest(events=changes)
    alerts = active_alerts(client, admin, agent.host_id)
    assert alerts["corr.chain"]["severity"] == "critical"
    assert alerts["corr.chain"]["details"]["tactics"] == ["defense-evasion", "credential-access", "impact"]
    assert client.get(f"/api/hosts/{agent.host_id}", headers=admin).json()["risk_score"] == 100

    # With one stage gone the chain closes by itself.
    agent.ingest(security={"antivirus": {"enabled": True}})
    assert "corr.chain" not in active_alerts(client, admin, agent.host_id)


def test_malicious_process_on_three_hosts_is_reported_as_spreading(client, admin):
    from .conftest import AgentSession

    hosts = [AgentSession(client, f"machine-salgin-{index}", f"PC-SALGIN-{index}") for index in range(3)]
    miner = [{"pid": 4, "name": "xmrig-salgin.exe"}]
    for host in hosts:
        host.ingest(processes=miner, connections=[], listening=[])

    key = "corr.outbreak:proc.suspicious:xmrig-salgin.exe"
    assert key not in active_alerts(client, admin, hosts[0].host_id)
    assert active_alerts(client, admin, hosts[2].host_id)[key]["details"]["hosts"] == 3
    # The first hosts learn of it with their next report.
    hosts[0].ingest(processes=miner, connections=[], listening=[])
    assert key in active_alerts(client, admin, hosts[0].host_id)

    hosts[1].ingest(processes=[], connections=[], listening=[])
    hosts[0].ingest(processes=miner, connections=[], listening=[])
    assert key not in active_alerts(client, admin, hosts[0].host_id)


def test_process_lineage_and_internet_facing_rules_through_the_api(client, admin, agent):
    agent.ingest(metrics={"cpu_percent": 97})
    agent.ingest(
        processes=[
            {"pid": 10, "ppid": 1, "name": "EXCEL.EXE"}, {"pid": 11, "ppid": 10, "name": "cmd.exe"},
            {"pid": 12, "ppid": 1, "name": "a.exe", "exe": "C:\\Windows\\Temp\\a.exe"},
        ],
        connections=[
            {"pid": 12, "process": "a.exe", "remote_ip": "8.8.8.8", "remote_port": 3333, "local_port": 50000},
            {"pid": 4, "process": "System", "remote_ip": "1.1.1.1", "remote_port": 445, "local_port": 50001},
        ],
        listening=[{"process": "bash", "ip": "0.0.0.0", "port": 4777}],
    )
    assert {
        "proc.office_shell:excel.exe", "proc.tempdir:a.exe", "corr.dropper:a.exe", "net.mining:3333:a.exe",
        "net.smb:system", "net.bindshell:4777",
    } <= set(active_alerts(client, admin, agent.host_id))

    agent.ingest(processes=[], connections=[], listening=[])
    assert set(active_alerts(client, admin, agent.host_id)) <= {"evt.listen.new:4777", "corr.chain"}


def test_hardening_score_and_attack_matrix_endpoints(client, admin, viewer, agent):
    empty = client.get(f"/api/hosts/{agent.host_id}/posture", headers=viewer).json()
    assert empty["score"] is None and empty["unknown"] == len(empty["checks"])

    agent.ingest(
        metrics={"cpu_percent": 5, "disks": [{"mount": "/", "percent": 30}]},
        security={"firewall": {"enabled": True}, "antivirus": {"enabled": False}, "uac_enabled": True, "startup_items": []},
        connections=[], listening=[{"ip": "0.0.0.0", "port": 443}],
    )
    result = client.get(f"/api/hosts/{agent.host_id}/posture", headers=viewer).json()
    assert {check["key"]: check["status"] for check in result["checks"]}["antivirus"] == "fail"
    assert result["score"] == round(50 * 100 / 70) and result["grade"] == "C"
    assert client.get("/api/hosts/olmayan/posture", headers=admin).status_code == 404

    matrix = client.get("/api/mitre", headers=viewer).json()
    assert len(matrix["tactics"]) == 11 and matrix["rules_total"] >= matrix["rules_mapped"] > 30
    evasion = next(column for column in matrix["tactics"] if column["id"] == "defense-evasion")
    assert next(item for item in evasion["techniques"] if item["id"] == "T1562.001")["active"] >= 1
    assert client.get("/api/mitre").status_code == 401


def test_fleet_endpoints_answer_from_the_latest_reports(client, admin, viewer, agent):
    agent.ingest(
        metrics={"cpu_percent": 5, "disks": [{"mount": "/", "percent": 20}]},
        processes=[{"pid": 4242, "name": "filo-testi.exe", "exe": "C:\\Araclar\\filo-testi.exe", "user": "deneme"}],
        connections=[{"pid": 4242, "process": "filo-testi.exe", "remote_ip": "198.51.100.77", "remote_port": 8443}],
        listening=[{"protocol": "TCP", "ip": "0.0.0.0", "port": 48211, "process": "filo-testi.exe"}],
        security={"firewall": {"enabled": True}, "antivirus": {"enabled": True}, "startup_items": []},
    )
    found = client.get("/api/fleet/hunt", params={"q": "filo-testi"}, headers=viewer).json()
    assert found["counts"] == {"process": 1, "connection": 1, "listening": 1, "startup": 0}
    assert {item["host_id"] for item in found["items"]} == {agent.host_id}
    assert client.get("/api/fleet/hunt", params={"q": "x"}, headers=viewer).status_code == 422
    assert client.get("/api/fleet/hunt", params={"q": "filo"}).status_code == 401

    ports = client.get("/api/fleet/exposure", headers=viewer).json()["items"]
    assert next(item for item in ports if item["port"] == 48211)["hosts"][0]["host_id"] == agent.host_id
    programs = client.get("/api/fleet/processes", headers=viewer).json()["items"]
    assert next(item for item in programs if item["name"] == "filo-testi.exe")["host_count"] == 1
    endpoints = client.get("/api/fleet/network", headers=viewer).json()
    assert next(item for item in endpoints["items"] if item["address"] == "198.51.100.77")["ports"] == [8443]
    assert any(edge["address"] == "198.51.100.77" for edge in endpoints["graph"]["edges"])
    scores = client.get("/api/fleet/posture", headers=viewer).json()
    assert next(row for row in scores["items"] if row["host_id"] == agent.host_id)["score"] == 100

    # The next report replaces the snapshot, and the answers follow it.
    agent.ingest(processes=[], connections=[], listening=[])
    assert client.get("/api/fleet/hunt", params={"q": "filo-testi"}, headers=viewer).json()["total"] == 0


def test_risk_trend_and_response_times_follow_the_alerts(client, admin, agent):
    agent.ingest(security={"antivirus": {"enabled": False}})
    trend = client.get("/api/fleet/risk-trend", params={"hours": 1}, headers=admin).json()
    assert len(trend["points"]) == 96 and trend["points"][-1]["highest"] >= 40
    assert trend["points"][-1]["alerts"] >= 1 and trend["points"][-1]["serious"] >= 1

    alert = active_alerts(client, admin, agent.host_id)["sec.antivirus"]
    before = client.get("/api/fleet/response", headers=admin).json()
    acknowledged = client.post(f"/api/alerts/{alert['id']}/acknowledge", headers=admin).json()
    assert acknowledged["acknowledged_at"] is not None
    client.post(f"/api/alerts/{alert['id']}/resolve", headers=admin)
    after = client.get("/api/fleet/response", headers=admin).json()
    assert after["acknowledge"]["count"] == before["acknowledge"]["count"] + 1
    assert after["closed_by_operator"] == before["closed_by_operator"] + 1
    assert after["resolve"]["median_seconds"] is not None
    assert client.get("/api/fleet/risk-trend", params={"hours": 0}, headers=admin).status_code == 422


def test_rule_catalogue_lists_settings_and_counts(client, admin, viewer, agent):
    agent.ingest(security={"firewall": {"enabled": False}})
    response = client.get("/api/rules", headers=viewer)
    assert response.status_code == 200
    by_key = {item["key"]: item for item in response.json()}
    assert by_key["sec.firewall"]["active_alerts"] >= 1
    assert by_key["sec.firewall"]["mitre"][0]["id"] == "T1562.004"
    assert by_key["evt.auth.bruteforce"]["settings"]["failed_logins"] == 8


def test_muted_rule_raises_no_alert_until_the_mute_is_removed(client, admin, viewer, agent):
    body = {"rule_prefix": "sec.firewall", "host_id": agent.host_id, "hours": 2, "reason": "Planlı bakım"}
    assert client.post("/api/mutes", json=body, headers=viewer).status_code == 403
    assert client.post("/api/mutes", json={**body, "rule_prefix": "yok.boyle"}, headers=admin).status_code == 422
    created = client.post("/api/mutes", json=body, headers=admin)
    assert created.status_code == 201, created.text
    assert created.json()["hostname"].startswith("PC-")

    agent.ingest(security={"firewall": {"enabled": False}, "antivirus": {"enabled": False, "name": "Defender"}})
    assert set(active_alerts(client, admin, agent.host_id)) == {"sec.antivirus"}
    assert any(item["id"] == created.json()["id"] for item in client.get("/api/mutes", headers=viewer).json())

    assert client.delete(f"/api/mutes/{created.json()['id']}", headers=admin).status_code == 204
    agent.ingest(security={"firewall": {"enabled": False}, "antivirus": {"enabled": False, "name": "Defender"}})
    assert set(active_alerts(client, admin, agent.host_id)) == {"sec.antivirus", "sec.firewall"}


def test_risk_breakdown_explains_the_score(client, admin, agent):
    agent.ingest(security={"firewall": {"enabled": False}, "antivirus": {"enabled": False, "name": "Defender"}})
    risk = client.get(f"/api/hosts/{agent.host_id}/risk", headers=admin).json()
    assert risk["score"] == 65 and risk["uncapped"] == 65 and risk["capped"] is False
    assert [item["weight"] for item in risk["items"]] == [40, 25]
    assert client.get(f"/api/hosts/{agent.host_id}", headers=admin).json()["risk_score"] == 65


def test_operator_actions_are_written_to_the_audit_log(client, admin, viewer, agent):
    agent.ingest(events=[{"category": "usb", "severity": "low", "message": "USB", "details": {"action": "connected", "device": "D"}}])
    alert = active_alerts(client, admin, agent.host_id)["evt.usb:D"]
    assert client.post(f"/api/alerts/{alert['id']}/resolve", headers=admin).status_code == 200
    saved = client.put("/api/settings/thresholds", json={"cpu_percent": 91}, headers=admin)
    assert saved.status_code == 200
    client.put("/api/settings/thresholds", json={"cpu_percent": 90}, headers=admin)
    client.post("/api/auth/login", json={"username": "admin", "password": "yanlis-parola-denemesi"})

    assert client.get("/api/audit", headers=viewer).status_code == 403
    entries = client.get("/api/audit", params={"limit": 200}, headers=admin).json()["items"]
    actions = {entry["action"] for entry in entries}
    assert {"auth.login", "auth.login_failed", "alert.resolved", "settings.thresholds", "user.create"} <= actions
    change = next(entry for entry in entries if entry["action"] == "settings.thresholds" and entry["details"]["cpu_percent"]["new"] == 91)
    assert change["username"] == "admin" and change["details"]["cpu_percent"]["old"] == 90
    only = client.get("/api/audit", params={"action": "alert."}, headers=admin).json()["items"]
    assert only and all(entry["action"].startswith("alert.") for entry in only)


def test_report_summary_ranks_the_rules_that_fired_most(client, admin, agent):
    agent.ingest(security={"firewall": {"enabled": False}})
    top = client.get("/api/reports/summary", headers=admin).json()["top_rules"]
    assert top and all(item["alerts"] >= 1 and item["title"] for item in top)
    assert top == sorted(top, key=lambda item: item["alerts"], reverse=True)


# Metrics endpoint, headers, body limit ---------------------------------------------


def test_metrics_endpoint_requires_its_own_token(client, admin, agent):
    from .conftest import METRICS_TOKEN

    agent.ingest(metrics={"cpu_percent": 5, "mem_percent": 30})
    assert client.get("/api/metrics").status_code == 401
    assert client.get("/api/metrics", headers=admin).status_code == 401
    response = client.get("/api/metrics", headers={"Authorization": f"Bearer {METRICS_TOKEN}"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert 'sentinel_hosts{state="online"}' in response.text
    assert 'sentinel_http_requests_total{group="ingest",status="200"}' in response.text
    assert "sentinel_ingest_duration_seconds_count" in response.text


def test_responses_carry_security_headers(client):
    response = client.get("/api/health")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    assert response.headers["cache-control"] == "no-store"


def test_oversized_request_body_is_rejected_before_it_is_read(client, agent):
    response = client.post("/api/agent/ingest", content=b"x" * 1_000_001, headers={**agent.headers, "Content-Type": "application/json"})
    assert response.status_code == 413
    assert "boyut" in response.json()["detail"]
    agent.ingest(metrics={"cpu_percent": 5, "mem_percent": 30})


# Audit log hash chain -------------------------------------------------------------


def verify_chain(client, admin) -> dict:
    response = client.get("/api/audit/verify", headers=admin)
    assert response.status_code == 200, response.text
    return response.json()


def run_sql(client, statement: str, **parameters):
    from sqlalchemy import text

    async def execute():
        async with SessionLocal() as db:
            result = await db.execute(text(statement), parameters)
            rows = result.all() if result.returns_rows else None
            await db.commit()
            return rows

    return client.portal.call(execute)


def test_audit_entries_form_a_chain_that_verifies(client, admin, viewer):
    client.put("/api/settings/thresholds", json={"cpu_percent": 92.0, "zscore": 3.5}, headers=admin)
    client.put("/api/settings/thresholds", json={"cpu_percent": 90, "zscore": 3.0}, headers=admin)
    assert client.get("/api/audit/verify", headers=viewer).status_code == 403

    result = verify_chain(client, admin)
    assert result["valid"] and result["broken"] is None
    assert result["verified"] == result["entries"] >= 2 and result["unchained"] == 0
    rows = run_sql(client, "SELECT prev_hash, hash FROM audit_log ORDER BY id")
    assert rows[0][0] == "" and all(len(row[1]) == 64 for row in rows)
    assert [row[0] for row in rows[1:]] == [row[1] for row in rows[:-1]], "each entry names the one before it"
    assert result["head"] == rows[-1][1]


def test_changed_audit_entry_is_found(client, admin):
    client.put("/api/settings/thresholds", json={"cpu_percent": 93}, headers=admin)
    client.put("/api/settings/thresholds", json={"cpu_percent": 90}, headers=admin)
    target = run_sql(client, "SELECT id, username FROM audit_log WHERE action = 'settings.thresholds' ORDER BY id DESC OFFSET 1 LIMIT 1")[0]

    run_sql(client, "UPDATE audit_log SET username = 'baskasi' WHERE id = :id", id=target[0])
    try:
        result = verify_chain(client, admin)
        assert not result["valid"] and result["broken"] == {"id": target[0], "reason": "content"}
        assert result["verified"] < result["entries"]
    finally:
        run_sql(client, "UPDATE audit_log SET username = :name WHERE id = :id", id=target[0], name=target[1])
    assert verify_chain(client, admin)["valid"]


def test_changed_detail_of_an_audit_entry_is_found(client, admin):
    client.put("/api/settings/thresholds", json={"cpu_percent": 94}, headers=admin)
    client.put("/api/settings/thresholds", json={"cpu_percent": 90}, headers=admin)
    target = run_sql(client, "SELECT id, details::text FROM audit_log WHERE action = 'settings.thresholds' ORDER BY id DESC LIMIT 1")[0]

    run_sql(client, "UPDATE audit_log SET details = jsonb_set(details, '{cpu_percent,old}', '50') WHERE id = :id", id=target[0])
    try:
        assert verify_chain(client, admin)["broken"] == {"id": target[0], "reason": "content"}
    finally:
        run_sql(client, "UPDATE audit_log SET details = CAST(:details AS jsonb) WHERE id = :id", id=target[0], details=target[1])
    assert verify_chain(client, admin)["valid"]


def test_removed_audit_entry_breaks_the_link_of_the_next_one(client, admin):
    for value in (95, 96, 90):
        client.put("/api/settings/thresholds", json={"cpu_percent": value}, headers=admin)
    newest = [row[0] for row in run_sql(client, "SELECT id FROM audit_log ORDER BY id DESC LIMIT 2")]
    removed = run_sql(
        client,
        "SELECT ts, username, action, target, details::text, address, prev_hash, hash FROM audit_log WHERE id = :id",
        id=newest[1],
    )[0]

    run_sql(client, "DELETE FROM audit_log WHERE id = :id", id=newest[1])
    try:
        assert verify_chain(client, admin)["broken"] == {"id": newest[0], "reason": "link"}
    finally:
        run_sql(
            client,
            "INSERT INTO audit_log (id, ts, username, action, target, details, address, prev_hash, hash)"
            " VALUES (:id, :ts, :username, :action, :target, CAST(:details AS jsonb), :address, :prev_hash, :hash)",
            id=newest[1], ts=removed[0], username=removed[1], action=removed[2], target=removed[3], details=removed[4],
            address=removed[5], prev_hash=removed[6], hash=removed[7],
        )
    assert verify_chain(client, admin)["valid"]


def test_entries_written_before_the_chain_are_counted_and_an_unchained_one_later_is_a_break(client, admin):
    from app import audit
    from app.models import AuditEntry

    async def scenario() -> tuple[dict, dict]:
        # Its own transaction, rolled back at the end: the log the other tests see is not touched.
        async with SessionLocal() as db:
            await db.execute(update(AuditEntry).values(hash=None, prev_hash=None))
            legacy = await audit.verify(db)
            await audit.record(db, "admin", "user.create", "yeni", {"role": "viewer", "limit": 90.0})
            await audit.record(db, "admin", "user.delete", "yeni", None)
            started = await audit.verify(db)
            db.add(AuditEntry(username="x", action="elle.eklenen", target="", address=""))
            await db.flush()
            broken = await audit.verify(db)
            await db.rollback()
        return legacy, {"started": started, "broken": broken}

    legacy, later = client.portal.call(scenario)
    assert legacy["valid"] and legacy["verified"] == 0 and legacy["unchained"] == legacy["entries"] > 0
    assert later["started"]["valid"] and later["started"]["verified"] == 2
    assert later["started"]["unchained"] == legacy["entries"]
    assert not later["broken"]["valid"] and later["broken"]["broken"]["reason"] == "missing"


def test_simultaneous_operator_actions_keep_one_unbroken_chain(client, admin, agent):
    import asyncio

    import httpx

    async def together() -> list[int]:
        transport = httpx.ASGITransport(app=client.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as session:
            answers = await asyncio.gather(*(
                session.patch(f"/api/hosts/{agent.host_id}", json={"description": f"not {index}"}, headers=admin)
                for index in range(12)
            ))
        return [answer.status_code for answer in answers]

    assert client.portal.call(together) == [200] * 12
    result = verify_chain(client, admin)
    assert result["valid"] and result["verified"] == result["entries"]


def test_alert_evidence_shows_the_measurements_and_keeps_investigation_notes(client, admin, viewer, agent):
    agent.ingest(metrics={"cpu_percent": 20, "mem_percent": 30})
    # The rule waits for the load to last before it opens an alert.
    for _ in range(8):
        agent.ingest(metrics={"cpu_percent": 99, "mem_percent": 30}, security={"firewall": {"enabled": False}})
    alerts = active_alerts(client, admin, agent.host_id)
    cpu, firewall = alerts["perf.cpu"], alerts["sec.firewall"]

    evidence = client.get(f"/api/alerts/{cpu['id']}/evidence", headers=viewer).json()
    assert evidence["alert"]["id"] == cpu["id"] and evidence["rule"]["key"] == "perf.cpu"
    assert evidence["metric"]["column"] == "cpu" and evidence["metric"]["threshold"] == 90
    assert [point["value"] for point in evidence["metric"]["points"]][-1] == 99
    assert firewall["id"] in {item["id"] for item in evidence["related"]}
    assert evidence["notes"] == []
    # A rule that reads a reported state has no measurement to draw.
    assert client.get(f"/api/alerts/{firewall['id']}/evidence", headers=admin).json()["metric"] is None
    assert client.get("/api/alerts/999999999/evidence", headers=admin).status_code == 404

    notes = f"/api/alerts/{cpu['id']}/notes"
    assert client.post(notes, json={"text": "x"}, headers=viewer).status_code == 403
    assert client.post(notes, json={"text": "   "}, headers=admin).status_code == 422
    created = client.post(notes, json={"text": "  Yedekleme işi çalışıyordu.  "}, headers=admin)
    assert created.status_code == 201, created.text
    assert created.json()["text"] == "Yedekleme işi çalışıyordu."
    assert [note["text"] for note in client.get(notes, headers=viewer).json()] == ["Yedekleme işi çalışıyordu."]
    assert client.get(f"/api/alerts/{cpu['id']}/evidence", headers=admin).json()["notes"][0]["username"]
    audit = client.get("/api/audit", headers=admin).json()
    assert any(entry["action"] == "alert.note" for entry in audit["items"])

    timeline = client.get(f"/api/hosts/{agent.host_id}/timeline", params={"hours": 1}, headers=viewer).json()
    kinds = [item["type"] for item in timeline["items"]]
    assert kinds.count("alert_opened") >= 2 and "note" in kinds
    assert timeline["counts"]["note"] == 1 and sum(bucket["info"] for bucket in timeline["buckets"]) >= 1
    assert client.get(f"/api/hosts/{agent.host_id}/timeline", params={"hours": 0}, headers=admin).status_code == 422


def test_authentication_watch_and_rule_activity_read_what_was_reported(client, admin, agent):
    failures = [
        {"category": "log", "severity": "low", "message": f"Başarısız oturum açma denemesi: {user}",
         "details": {"kind": "auth_failure", "user": user, "address": "8.8.4.4"}}
        for user in ("ali", "ayse", "can", "eda", "efe")
    ]
    agent.ingest(events=failures, security={"firewall": {"enabled": False}})

    watch = client.get("/api/fleet/auth", params={"hours": 1}, headers=admin).json()
    address = next(item for item in watch["addresses"] if item["address"] == "8.8.4.4")
    assert address["users"] == 5 and address["scope"] == "public" and watch["failures"] >= 5
    assert any(item["address"] == "8.8.4.4" for item in watch["spray"])
    assert sum(point["failures"] for point in watch["points"]) == watch["failures"]
    assert any(item["host_id"] == agent.host_id for item in watch["hosts"])

    activity = client.get("/api/fleet/rule-activity", params={"days": 1}, headers=admin).json()
    firewall = next(item for item in activity["items"] if item["key"] == "sec.firewall")
    assert firewall["fired"] >= 1 and firewall["active"] >= 1 and firewall["title"]
    assert activity["rules_total"] == activity["rules_silent"] + len([item for item in activity["items"] if item["kind"]])
    assert client.get("/api/fleet/rule-activity", params={"days": 0}, headers=admin).status_code == 422


def test_system_health_reports_the_servers_own_measurements(client, admin, viewer, agent):
    agent.ingest(metrics={"cpu_percent": 5})
    assert client.get("/api/system/health").status_code == 401
    health = client.get("/api/system/health", headers=viewer).json()
    assert health["ingest"]["count_total"] >= 1 and health["ingest"]["p50_ms"] > 0
    assert health["ingest"]["p95_ms"] >= health["ingest"]["p50_ms"]
    assert health["database"]["size_bytes"] > 0 and health["database"]["rows"]["hosts"] >= 1
    assert {"ingest", "api"} <= {item["group"] for item in health["requests"]}
    mine = next(item for item in health["agents"] if item["host_id"] == agent.host_id)
    assert mine["status"] == "online" and mine["lag_seconds"] < 60 and mine["agent_version"] == "1.0.0"

"""Investigation workbench: tags, cases, traces, inventories, heat map, outages and shift handover."""

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select, update

from app import workbench
from app.db import SessionLocal
from app.main import mark_offline_hosts
from app.models import Alert, AuditEntry, Host, utcnow
from app.workbench_models import CaseAlert, HostTag

from .conftest import AgentSession

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def second(client, request) -> AgentSession:
    """Another fresh host of the same test."""
    name = request.node.name.replace("_", "-")[:40]
    return AgentSession(client, f"machine-2-{name}", f"PC2-{name}")


def usb_event(serial="", device="Kingston", size=1000, action="connected") -> dict:
    return {
        "category": "usb", "severity": "low", "message": f"Harici depolama aygıtı: {device}",
        "details": {"action": action, "device": device, "serial": serial, "size": size, "mount": ""},
    }


def file_event(path: str, action: str, new: str | None) -> dict:
    return {
        "category": "integrity", "severity": "high", "message": f"Dosya: {path}",
        "details": {"path": path, "action": action, "old_sha256": "a" * 64, "new_sha256": new},
    }


def failure(user: str, address: str) -> dict:
    return {
        "category": "log", "severity": "low", "message": f"Başarısız oturum açma denemesi: {user}",
        "details": {"kind": "auth_failure", "user": user, "address": address},
    }


def open_alert(client, headers, agent) -> dict:
    """One active critical alert on the host, opened through a real report."""
    agent.ingest(events=[{
        "category": "log", "severity": "high", "message": "Günlük temizlendi", "details": {"kind": "audit_cleared"},
    }])
    response = client.get("/api/alerts", params={"host_id": agent.host_id, "status": "active"}, headers=headers)
    return next(a for a in response.json()["items"] if a["rule_key"] == "evt.log.audit_cleared")


def audit_entries(client, action: str) -> list[dict]:
    async def load():
        async with SessionLocal() as db:
            rows = await db.scalars(select(AuditEntry).where(AuditEntry.action == action).order_by(AuditEntry.id))
            return [{"target": r.target, "details": r.details, "username": r.username} for r in rows]

    return client.portal.call(load)


def run(client, statement) -> None:
    async def execute():
        async with SessionLocal() as db:
            await db.execute(statement)
            await db.commit()

    client.portal.call(execute)


def count_rows(client, statement) -> int:
    async def load():
        async with SessionLocal() as db:
            return await db.scalar(statement)

    return client.portal.call(load)


# Pure functions -------------------------------------------------------------


def test_tags_are_normalized():
    assert workbench.normalize_tags(["  Sunucu ", "sunucu", "KRİTİK", "muhasebe-2.kat_a"]) == [
        "kritik", "muhasebe-2.kat_a", "sunucu",
    ]
    assert workbench.normalize_tags([]) == []
    for bad in ["", "   ", "iki kelime", "a" * 33, "x/y", "<b>"]:
        with pytest.raises(ValueError):
            workbench.normalize_tags([bad])
    assert len(workbench.normalize_tags([f"e{i}" for i in range(10)])) == 10
    with pytest.raises(ValueError, match="en fazla 10"):
        workbench.normalize_tags([f"e{i}" for i in range(11)])


def test_names_and_addresses_are_matched():
    assert workbench.name_matches("ACME\\Ayse", "ayse") and workbench.name_matches("ayse", "AYSE")
    assert not workbench.name_matches("ayseg", "ayse") and not workbench.name_matches(None, "ayse")
    assert not workbench.name_matches("x", "")
    assert workbench.normalize_address("::ffff:10.0.0.1") == "10.0.0.1"
    assert workbench.normalize_address("2001:DB8::1") == "2001:db8::1"
    assert workbench.normalize_address("sunucu") is None and workbench.normalize_address(None) is None


def test_trace_aggregation():
    snapshots = [("h1", "Bir", NOW, [{"user": "ACME\\ayse", "name": "a.exe"}, {"user": "ayse", "name": "a.exe"},
                                     {"user": "veli", "name": "b.exe"}]),
                 ("h2", "İki", NOW, [{"user": "veli", "name": "b.exe"}])]
    assert workbench.processes_of(snapshots, "ayse") == [
        {"host_id": "h1", "name": "Bir", "ts": NOW, "count": 2, "programs": ["a.exe"]}
    ]
    summary = workbench.auth_summary([
        ("h1", "Bir", "ayse", "10.0.0.1", 3, NOW - timedelta(minutes=5)),
        ("h2", "İki", "veli", "10.0.0.1", 5, NOW),
        ("h1", "Bir", "ayse", "", 1, NOW - timedelta(minutes=1)),
    ])
    assert summary["failures"] == 9 and summary["last"] == NOW
    assert [h["host_id"] for h in summary["by_host"]] == ["h2", "h1"]
    assert summary["by_address"] == [{"address": "10.0.0.1", "failures": 8}]
    assert summary["users"][0] == {"user": "veli", "failures": 5}
    assert workbench.auth_summary([])["last"] is None


def test_usb_devices_are_grouped_by_serial_or_by_name_and_size():
    def row(host, minutes, serial, device="Disk", size=10, action="connected"):
        return (host, host.upper(), NOW - timedelta(minutes=minutes),
                {"serial": serial, "device": device, "size": size, "action": action})

    result = workbench.usb_inventory([
        row("h1", 30, "S1"), row("h2", 20, "S1"), row("h2", 10, "S1", action="removed"),
        row("h1", 5, "", device="Bellek"), row("h1", 4, "", device="Bellek"), row("h1", 3, "", "Bellek", 99),
    ])
    shared, *others = result["devices"]
    assert (shared["serial"], shared["shared"], shared["connections"]) == ("S1", True, 2)
    assert (shared["first_seen"], shared["last_seen"]) == (NOW - timedelta(minutes=30), NOW - timedelta(minutes=10))
    assert [h["host_id"] for h in shared["hosts"]] == ["h2", "h1"]
    assert [(d["serial"], d["size"], d["connections"]) for d in others] == [(None, 99, 1), (None, 10, 2)]
    assert [(h["host_id"], h["devices"], h["connections"]) for h in result["hosts"]] == [("h1", 3, 4), ("h2", 1, 1)]
    assert workbench.usb_inventory([]) == {"devices": [], "hosts": []}


def test_integrity_changes_are_grouped_by_path_and_host():
    def row(host, minutes, path, action, new):
        return (host, host, NOW - timedelta(minutes=minutes), {"path": path, "action": action, "new_sha256": new})

    result = workbench.integrity_summary([
        row("h1", 9, "/a", "modified", "x"), row("h1", 5, "/a", "modified", "y"), row("h2", 3, "/a", "created", "y"),
        row("h1", 2, "/b", "modified", "p"), row("h2", 1, "/b", "modified", "q"), row("h1", 1, "/c", "deleted", None),
        ("h1", "h1", NOW, {"files": 3}),
    ])
    paths = {p["path"]: p for p in result["paths"]}
    assert set(paths) == {"/a", "/b", "/c"}
    assert paths["/a"]["same_content"] and paths["/a"]["shared"] and paths["/a"]["changes"] == 3
    assert paths["/a"]["actions"] == {"modified": 2, "created": 1, "deleted": 0}
    assert (paths["/a"]["last_action"], paths["/a"]["last_sha256"]) == ("created", "y")
    assert not paths["/b"]["same_content"]
    assert not paths["/c"]["same_content"] and not paths["/c"]["shared"]
    assert result["paths"][-1]["path"] == "/c", "paths on several hosts come first"
    assert [(h["host_id"], h["changes"], h["paths"]) for h in result["hosts"]] == [("h1", 4, 3), ("h2", 2, 2)]


def test_heatmap_builder():
    result = workbench.heatmap([(1, 9, 6), (1, 7, 1), (5, 18, 1), (6, 10, 2)])
    assert result["total"] == 10 and result["max"] == 6
    assert sum(sum(day) for day in result["cells"]) == 10
    assert result["by_day"] == [7, 0, 0, 0, 1, 2, 0] and result["by_hour"][9] == 6
    assert result["off_hours_share"] == 0.4
    empty = workbench.heatmap([])
    assert (empty["total"], empty["max"], empty["off_hours_share"]) == (0, 0, None)
    assert len(empty["cells"]) == 7 and all(len(day) == 24 for day in empty["cells"])


def test_outage_summary():
    silent = (NOW - timedelta(hours=3)).isoformat()
    result = workbench.outages([
        (1, "h1", "Bir", {"last_seen": silent}, NOW - timedelta(hours=2, minutes=59), NOW - timedelta(hours=2),
         "resolved"),
        # Closed by an operator while the host was still silent, then opened again: one outage.
        (2, "h1", "Bir", {"last_seen": silent}, NOW - timedelta(hours=1), None, "open"),
        (3, "h2", "İki", {"last_seen": "bozuk"}, NOW - timedelta(minutes=10), NOW - timedelta(minutes=5), "resolved"),
    ], NOW)
    assert (result["total"], result["ongoing"]) == (2, 1)
    latest, long = result["outages"]
    assert (latest["start"], latest["seconds"]) == (NOW - timedelta(minutes=10), 300), "falls back to first_seen"
    assert long["ongoing"] and long["end"] is None and long["seconds"] == 3 * 3600
    assert long["detected"] == NOW - timedelta(hours=2, minutes=59)
    assert [(h["host_id"], h["count"], h["longest_seconds"]) for h in result["hosts"]] == [
        ("h1", 1, 3 * 3600), ("h2", 1, 300),
    ]


def test_operator_activity():
    assert workbench.operator_activity({"a": 1}, {"b": 3}, {"a": 1}) == [
        {"username": "b", "acknowledged": 0, "resolved": 3, "notes": 0},
        {"username": "a", "acknowledged": 1, "resolved": 0, "notes": 1},
    ]


# Tags ------------------------------------------------------------------------


def test_tags_are_replaced_audited_and_removed_with_the_host(client, admin, viewer, agent):
    url = f"/api/hosts/{agent.host_id}/tags"
    assert client.put(url, json={"tags": ["x"]}, headers=viewer).status_code == 403
    assert client.put(url, json={"tags": [" Sunucu ", "KRİTİK", "sunucu"]}, headers=admin).json() == [
        "kritik", "sunucu",
    ]
    assert client.put(url, json={"tags": ["sunucu", "birim"]}, headers=admin).json() == ["birim", "sunucu"]
    listing = client.get("/api/workbench/tags", headers=viewer).json()
    assert listing["hosts"][agent.host_id] == ["birim", "sunucu"]
    assert {"tag": "birim", "hosts": 1} in listing["tags"]
    assert audit_entries(client, "host.tags")[-1]["details"] == {"added": ["birim"], "removed": ["kritik"]}

    assert client.put(url, json={"tags": [f"e{i}" for i in range(11)]}, headers=admin).status_code == 422
    assert client.put(url, json={"tags": ["iki kelime"]}, headers=admin).status_code == 422
    assert client.put("/api/hosts/yok/tags", json={"tags": []}, headers=admin).status_code == 404
    assert client.get("/api/workbench/tags").status_code == 401

    assert client.delete(f"/api/hosts/{agent.host_id}", headers=admin).status_code == 204
    assert count_rows(client, select(func.count()).select_from(HostTag).where(HostTag.host_id == agent.host_id)) == 0


# Cases -----------------------------------------------------------------------


def test_case_lifecycle(client, admin, viewer, agent):
    alert = open_alert(client, admin, agent)
    body = {"title": "  Günlük temizleme  ", "severity": "high", "alert_ids": [alert["id"], alert["id"]]}
    assert client.post("/api/cases", json=body, headers=viewer).status_code == 403
    created = client.post("/api/cases", json=body, headers=admin)
    assert created.status_code == 201
    case = created.json()
    url = f"/api/cases/{case['id']}"
    assert (case["title"], case["status"], case["alert_count"], case["active_alerts"]) == (
        "Günlük temizleme", "open", 1, 1,
    )
    assert case["alerts"][0]["hostname"] and case["hosts"][0]["host_id"] == agent.host_id
    assert case["first_seen"] == alert["first_seen"]

    assert client.patch(url, json={"status": "closed"}, headers=admin).status_code == 422
    assert client.patch(url, json={"status": "closed", "resolution": "  "}, headers=admin).status_code == 422
    assert client.patch(url, json={"owner": "olmayan"}, headers=admin).status_code == 422
    assert client.patch(url, json={"title": None}, headers=admin).status_code == 422
    assert client.patch(url, json={"status": "closed", "resolution": "x"}, headers=viewer).status_code == 403

    updated = client.patch(url, json={"status": "investigating", "owner": "admin"}, headers=admin).json()
    assert (updated["status"], updated["owner"], updated["closed_at"]) == ("investigating", "admin", None)
    assert audit_entries(client, "case.update")[-1]["details"]["fields"] == ["owner", "status"]

    closed = client.patch(url, json={"status": "closed", "resolution": "Planlı bakım"}, headers=admin).json()
    assert (closed["status"], closed["closed_by"], closed["resolution"]) == ("closed", "admin", "Planlı bakım")
    assert closed["closed_at"] and closed["active_alerts"] == 1, "closing a case leaves its alerts open"
    assert client.patch(url, json={"resolution": ""}, headers=admin).status_code == 422

    reopened = client.patch(url, json={"status": "open", "owner": None}, headers=admin).json()
    assert (reopened["closed_at"], reopened["closed_by"], reopened["owner"]) == (None, None, None)
    assert client.patch(url, json={"status": "closed"}, headers=admin).status_code == 422, "a new statement is needed"

    assert client.post(f"{url}/notes", json={"text": "  "}, headers=admin).status_code == 422
    assert client.post(f"{url}/notes", json={"text": "not"}, headers=viewer).status_code == 403
    assert client.post(f"{url}/notes", json={"text": " İnceleniyor "}, headers=admin).status_code == 201
    assert client.get(url, headers=viewer).json()["notes"][0]["text"] == "İnceleniyor"
    for action in ("case.create", "case.note"):
        assert audit_entries(client, action), action


def test_case_alerts_are_added_once_and_removed(client, admin, viewer, agent, second):
    first, other = open_alert(client, admin, agent), open_alert(client, admin, second)
    case = client.post("/api/cases", json={"title": "Boş vaka", "severity": "low"}, headers=admin).json()
    url = f"/api/cases/{case['id']}"
    assert (case["alert_count"], case["first_seen"], case["alerts"]) == (0, None, [])

    for _ in range(2):
        detail = client.post(f"{url}/alerts", json={"alert_ids": [first["id"], other["id"]]}, headers=admin).json()
        assert (detail["alert_count"], detail["host_count"]) == (2, 2)
    assert audit_entries(client, "case.alert_add")[-1]["details"]["alert_ids"] == []

    assert client.post(f"{url}/alerts", json={"alert_ids": [999999]}, headers=admin).status_code == 404
    assert client.post(f"{url}/alerts", json={"alert_ids": []}, headers=admin).status_code == 422
    assert client.post(f"{url}/alerts", json={"alert_ids": [first["id"]]}, headers=viewer).status_code == 403
    assert client.delete(f"{url}/alerts/{first['id']}", headers=viewer).status_code == 403
    assert client.delete(f"{url}/alerts/{first['id']}", headers=admin).status_code == 204
    assert client.delete(f"{url}/alerts/{first['id']}", headers=admin).status_code == 404
    assert audit_entries(client, "case.alert_remove")

    # Deleting a host takes its alerts out of the case; the case itself stays.
    assert client.delete(f"/api/hosts/{second.host_id}", headers=admin).status_code == 204
    remaining = client.get(url, headers=viewer).json()
    assert (remaining["alert_count"], remaining["hosts"]) == (0, [])
    assert count_rows(client, select(func.count()).select_from(CaseAlert).where(CaseAlert.case_id == case["id"])) == 0


def test_case_list_is_filtered_and_bounded(client, admin, viewer):
    body = {"title": "Listelenecek", "severity": "medium"}
    assert client.post("/api/cases", json={**body, "alert_ids": [999999]}, headers=admin).status_code == 404
    assert client.post("/api/cases", json={**body, "title": "ab"}, headers=admin).status_code == 422
    assert client.post("/api/cases", json={**body, "severity": "info"}, headers=admin).status_code == 422
    one = client.post("/api/cases", json=body, headers=admin).json()
    two = client.post("/api/cases", json=body, headers=admin).json()
    client.patch(f"/api/cases/{one['id']}", json={"status": "investigating"}, headers=admin)

    page = client.get("/api/cases", params={"limit": 1}, headers=viewer).json()
    assert page["total"] >= 2 and page["items"][0]["id"] == one["id"], "the last touched case comes first"
    assert page["items"][0]["alert_count"] == 0
    investigating = client.get("/api/cases", params={"status": "investigating"}, headers=viewer).json()
    assert one["id"] in {c["id"] for c in investigating["items"]}
    assert two["id"] not in {c["id"] for c in investigating["items"]}
    for params in ({"limit": 0}, {"limit": 201}, {"offset": -1}, {"status": "bitti"}):
        assert client.get("/api/cases", params=params, headers=viewer).status_code == 422
    assert client.get("/api/cases/999999", headers=viewer).status_code == 404
    assert client.get("/api/cases").status_code == 401


# Trace -----------------------------------------------------------------------


def test_trace_of_a_user_across_hosts(client, viewer, agent, second):
    session = {"user": "ACME\\izsurer", "terminal": "rdp", "origin": "198.51.100.7", "started": 1.0}
    process = {"pid": 1, "name": "editor.exe", "user": "izsurer"}
    old = (utcnow() - timedelta(hours=30)).isoformat()
    agent.ingest(sessions=[session], processes=[process], events=[failure("izsurer", "198.51.100.7")] * 2)
    agent.ingest(events=[
        {**failure("IzSurer", "198.51.100.8"), "ts": old},
        {"category": "log", "severity": "info", "message": "Gruba eklendi",
         "details": {"kind": "group_changed", "member": "ACME\\izsurer", "group": "yerel"}},
        {"category": "log", "severity": "info", "message": "Başka", "details": {"user": "izsurer2"}},
    ])
    second.ingest(processes=[process, {"pid": 2, "name": "x", "user": "baska"}],
                  events=[failure("izsurer", "198.51.100.7")])

    result = client.get("/api/workbench/trace/user", params={"name": "izsurer"}, headers=viewer).json()
    assert [(s["host_id"], s["remote"]) for s in result["sessions_now"]] == [(agent.host_id, True)]
    assert {p["host_id"]: p["count"] for p in result["processes_now"]} == {agent.host_id: 1, second.host_id: 1}
    assert result["auth"]["failures"] == 3 and result["auth"]["last"]
    assert result["auth"]["by_address"] == [{"address": "198.51.100.7", "failures": 3}]
    messages = {e["message"] for e in result["events"]}
    assert {"Başarısız oturum açma denemesi: izsurer", "Gruba eklendi"} <= messages
    assert "Başka" not in messages, "another account with a longer name is not a match"
    assert {h["host_id"] for h in result["hosts"]} == {agent.host_id, second.host_id}
    wider = client.get("/api/workbench/trace/user", params={"name": "izsurer", "hours": 48}, headers=viewer).json()
    assert wider["auth"]["failures"] == 4, "the older failure is inside the wider window"

    nobody = client.get("/api/workbench/trace/user", params={"name": "%"}, headers=viewer).json()
    assert nobody["events"] == [] and nobody["hosts"] == [] and nobody["auth"]["failures"] == 0
    assert client.get("/api/workbench/trace/user", params={"name": "a", "hours": 337}, headers=viewer).status_code == 422
    assert client.get("/api/workbench/trace/user", params={"name": "a"}).status_code == 401


def test_trace_of_an_address(client, admin, viewer, agent):
    address = "203.0.113.99"
    agent.ingest(
        connections=[{"protocol": "TCP", "remote_ip": address, "remote_port": 443, "local_port": 5000,
                      "process": "curl"}, {"remote_ip": "203.0.113.1", "remote_port": 80}],
        sessions=[{"user": "kim", "terminal": "pts/0", "origin": address, "started": 1.0}],
        events=[failure("kim", address)] * 9,
    )
    result = client.get("/api/workbench/trace/address", params={"ip": f"::ffff:{address}"}, headers=viewer).json()
    assert result["ip"] == address and result["blocked"] is False
    assert [(c["host_id"], c["process"], c["remote_port"]) for c in result["connections_now"]] == [
        (agent.host_id, "curl", 443)
    ]
    assert result["sessions_now"][0]["user"] == "kim"
    plain = client.get("/api/workbench/trace/address", params={"ip": address}, headers=viewer).json()
    assert plain["auth"]["failures"] == 9 and plain["auth"]["users"] == [{"user": "kim", "failures": 9}]
    assert len(plain["events"]) >= 9
    assert plain["alerts"] and all(a["host_id"] == agent.host_id for a in plain["alerts"])

    for bad in ("sunucu", "999.1.1.1"):
        assert client.get("/api/workbench/trace/address", params={"ip": bad}, headers=viewer).status_code == 422
    private = client.get("/api/workbench/trace/address", params={"ip": "10.9.9.9"}, headers=viewer).json()
    assert private["internal"] is True and private["hosts_with_address"] == [] and private["events"] == []


# Inventories -----------------------------------------------------------------


def test_usb_inventory_from_reports(client, viewer, agent, second):
    agent.ingest(events=[usb_event("SERIAL-77")])
    second.ingest(events=[usb_event("SERIAL-77"), usb_event("SERIAL-77", action="removed")])
    result = client.get("/api/workbench/usb", headers=viewer).json()
    device = next(d for d in result["devices"] if d["serial"] == "SERIAL-77")
    assert device["shared"] and device["connections"] == 2 and len(device["hosts"]) == 2
    assert result["events"] >= 3 and result["truncated"] is False and result["retention_days"] > 0
    for days in (0, 91):
        assert client.get("/api/workbench/usb", params={"days": days}, headers=viewer).status_code == 422
    assert client.get("/api/workbench/usb").status_code == 401


def test_integrity_summary_from_reports(client, viewer, agent, second):
    agent.ingest(events=[file_event("/etc/ozet", "modified", "b" * 64)])
    second.ingest(events=[file_event("/etc/ozet", "modified", "b" * 64), file_event("/etc/silinen", "deleted", None)])
    result = client.get("/api/workbench/integrity", headers=viewer).json()
    paths = {p["path"]: p for p in result["paths"]}
    assert paths["/etc/ozet"]["shared"] and paths["/etc/ozet"]["same_content"]
    assert paths["/etc/silinen"]["actions"]["deleted"] == 1
    assert client.get("/api/workbench/integrity", params={"days": 91}, headers=viewer).status_code == 422


# Heat map and outages ----------------------------------------------------------


def test_heatmap_shifts_events_to_the_time_of_the_viewer(client, viewer, agent):
    stamp = (utcnow() - timedelta(days=2)).replace(hour=23, minute=30, second=0, microsecond=0)
    agent.ingest(events=[
        {"category": "system", "severity": "info", "message": "gece", "ts": stamp.isoformat()},
        {"category": "usb", "severity": "low", "message": "diğer", "ts": stamp.isoformat()},
    ])

    def load(**params):
        response = client.get(
            "/api/workbench/heatmap", params={"host_id": agent.host_id, "category": "system", **params}, headers=viewer
        )
        assert response.status_code == 200, response.text
        return response.json()

    utc, shifted = load(), load(tz_offset=60)
    assert utc["total"] == 1 and utc["cells"][stamp.weekday()][23] == 1
    assert shifted["cells"][(stamp.weekday() + 1) % 7][0] == 1
    assert load(category="", severity="low")["total"] == 1
    assert load(severity="critical")["off_hours_share"] is None
    for params in ({"days": 31}, {"tz_offset": 841}, {"tz_offset": -841}, {"severity": "x"}):
        assert client.get("/api/workbench/heatmap", params=params, headers=viewer).status_code == 422
    assert client.get("/api/workbench/heatmap", params={"host_id": "yok"}, headers=viewer).status_code == 404


def test_outage_is_logged_and_ends_when_the_agent_returns(client, viewer, agent):
    silent = utcnow() - timedelta(hours=1)

    async def silence() -> None:
        async with SessionLocal() as db:
            await db.execute(update(Host).where(Host.id == agent.host_id).values(last_seen=silent))
            await db.commit()
        await mark_offline_hosts()

    client.portal.call(silence)
    url, params = "/api/workbench/outages", {"host_id": agent.host_id}
    outage = client.get(url, params=params, headers=viewer).json()["outages"][0]
    assert outage["ongoing"] and outage["end"] is None and outage["seconds"] >= 3600
    assert datetime.fromisoformat(outage["start"]) == silent

    agent.ingest(metrics={"cpu_percent": 5})
    result = client.get(url, params=params, headers=viewer).json()
    assert (result["total"], result["ongoing"]) == (1, 0)
    assert result["outages"][0]["end"] and result["hosts"][0]["count"] == 1
    assert client.get(url, params={"days": 366}, headers=viewer).status_code == 422
    assert client.get(url, params={"host_id": "yok"}, headers=viewer).status_code == 404


# Shift handover ----------------------------------------------------------------


def test_handover_counts_the_shift(client, admin, viewer, agent, second):
    def load():
        return client.get("/api/workbench/handover", headers=viewer).json()

    before = load()
    acknowledged = open_alert(client, admin, agent)
    client.post(f"/api/alerts/{acknowledged['id']}/acknowledge", headers=admin)
    client.post(f"/api/alerts/{acknowledged['id']}/notes", json={"text": "Devir notu"}, headers=admin)
    second.ingest(security={"firewall": {"enabled": False}})
    second.ingest(security={"firewall": {"enabled": True}})
    old = open_alert(client, admin, second)
    run(client, update(Alert).where(Alert.id == old["id"]).values(first_seen=utcnow() - timedelta(hours=100)))
    after = load()

    def delta(key):
        return after["alerts"][key] - before["alerts"][key]

    assert (delta("opened"), delta("acknowledged"), delta("resolved_by_system"), delta("resolved_by_operator")) == (
        2, 1, 1, 0,
    )
    assert delta("open_total") == 2
    assert {acknowledged["id"], old["id"]} <= {a["id"] for a in after["alerts"]["still_open"]}
    assert after["notes"][0]["text"] == "Devir notu" and after["notes"][0]["title"] == acknowledged["title"]
    mine = next(o for o in after["operators"] if o["username"] == "admin")
    assert mine["acknowledged"] >= 1 and mine["notes"] >= 1
    assert all(o["username"] != "sistem" for o in after["operators"])
    assert {agent.host_id, second.host_id} <= {h["host_id"] for h in after["hosts"]["new"]}
    assert after["events"]["total"] > before["events"]["total"]

    for hours in (0, 73):
        assert client.get("/api/workbench/handover", params={"hours": hours}, headers=viewer).status_code == 422
    assert client.get("/api/workbench/handover").status_code == 401

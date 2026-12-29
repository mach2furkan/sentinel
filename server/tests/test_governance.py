"""Response targets, rule quality, response guides, case tasks, compliance, summaries, software and storage."""

import asyncio
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select, update

from app import governance, playbooks, policy, software
from app.api.governance import purge_closed_alerts, send_due_digest
from app.api.reports import _cell
from app.db import SessionLocal
from app.governance import AlertRow
from app.models import Alert, utcnow
from app.notifier import Notifier, notifier
from app.rules import RULES

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)


def row(minutes_ago: float, *, severity="high", ack=None, closed=None, by="ayse", resolution=None, number=1) -> AlertRow:
    """An alert opened some minutes ago; ack and closed are minutes after it was opened."""
    opened = NOW - timedelta(minutes=minutes_ago)
    return AlertRow(
        number, "h1", "PC-1", "perf.cpu", "Başlık", severity, "resolved" if closed is not None else "acknowledged" if ack else "open",
        opened, opened + timedelta(minutes=ack) if ack is not None else None,
        opened + timedelta(minutes=closed) if closed is not None else None, by if closed is not None else None, None, resolution,
    )


def open_alert(client, headers, agent) -> dict:
    agent.ingest(events=[{"category": "log", "severity": "high", "message": "Günlük temizlendi", "details": {"kind": "audit_cleared"}}])
    items = client.get("/api/alerts", params={"host_id": agent.host_id, "status": "active"}, headers=headers).json()["items"]
    return next(item for item in items if item["rule_key"] == "evt.log.audit_cleared")


def in_db(client, work):
    async def execute():
        async with SessionLocal() as db:
            result = await work(db)
            await db.commit()
            return result

    return client.portal.call(execute)


# Pure functions -----------------------------------------------------------------------


def test_sla_counts_what_people_did_in_time():
    targets = {severity: {"ack": 60, "resolve": 120} for severity in governance.SEVERITIES}
    report = governance.sla_report([
        row(500, ack=10, closed=100), row(500, ack=90, closed=200), row(30), row(90, number=7), row(500, ack=5, number=8),
        row(500, closed=20), row(500, closed=30, by="sistem"), row(500, closed=300, by="sistem"),
    ], targets, NOW)
    high = next(item for item in report["severities"] if item["severity"] == "high")
    assert high["ack"] == {"met": 3, "missed": 3, "waiting": 1}, "closing at once is a reaction; the system's own closing is not"
    assert high["resolve"] == {"met": 3, "missed": 3, "waiting": 2}
    assert [(item["alert_id"], item["stage"], item["overdue_seconds"]) for item in report["breaches"]] == [
        (8, "resolve", 380 * 60), (7, "ack", 30 * 60),
    ]
    assert report["totals"]["ack"]["share"] == 50.0
    assert governance.sla_report([], targets, NOW)["totals"]["ack"]["share"] is None


def test_rule_quality_names_noisy_rules():
    result = governance.rule_quality([
        ("perf.cpu", "false_positive", 3), ("perf.cpu", "true_positive", 1), ("perf.cpu", None, 2), ("evt.usb", "test", 5),
        ("net.scan", "expected", 2),
    ], {"perf.cpu": "Yüksek işlemci"})
    cpu, *others = result
    assert (cpu["title"], cpu["judged"], cpu["precision"], cpu["noisy"], cpu["unjudged"]) == ("Yüksek işlemci", 4, 25.0, True, 2)
    by_key = {item["rule_key"]: item for item in others}
    assert not by_key["net.scan"]["noisy"], "two alerts are too few to judge a rule"
    assert by_key["evt.usb"]["precision"] is None, "tests say nothing about a rule"


def test_every_rule_has_a_response_guide():
    for rule in RULES:
        guide = playbooks.find(rule.key)
        assert guide, rule.key
        assert {phase for phase, _ in guide.steps} <= set(playbooks.PHASES) and len(guide.steps) >= 4
    assert playbooks.find("perf.disk:/").key == "disk" and playbooks.find("perf.cpu").key == "resource"
    assert playbooks.find("ioc.process:x").key == "process" and playbooks.find("yok") is None
    assert len({book.key for book in playbooks.PLAYBOOKS}) == len(playbooks.PLAYBOOKS)


def test_compliance_leaves_out_what_is_unknown():
    result = governance.compliance(
        [("a", "A"), ("b", "B"), ("c", "C")],
        {"a": {"firewall": "pass", "uac": "unknown"}, "b": {"firewall": "fail"}}, {"admin": True, "yedek": False}, 14,
    )
    controls = {item["key"]: item for item in result["controls"]}
    assert (controls["firewall"]["passed"], controls["firewall"]["failed"], controls["firewall"]["unknown"]) == (1, 1, 1)
    assert controls["firewall"]["share"] == 50.0 and controls["firewall"]["failing"] == [{"name": "B", "host_id": "b"}]
    assert controls["uac"]["share"] is None
    assert controls["mfa"]["share"] == 50.0 and controls["log_retention"]["share"] == 0.0
    assert result["score"] == 33 and result["assessed"] == 3
    assert governance.compliance([], {}, {"a": True}, 90)["score"] == 100


def test_period_figures_and_sentences():
    rows = [row(60, ack=10, closed=30, resolution="true_positive"), row(2000, closed=1990, by="sistem"), row(5, severity="critical")]
    figures = governance.period_figures(rows, NOW - timedelta(days=1), NOW)
    assert (figures["opened"], figures["closed"], figures["closed_by_people"], figures["true_positives"]) == (2, 2, 1, 1)
    assert (figures["ack_minutes"], figures["resolve_minutes"]) == (10.0, 30.0)
    assert governance.change(15, 10) == 50 and governance.change(5, 0) is None and governance.change(None, 3) is None
    facts = {"current": figures, "previous": {"opened": 1}, "comparable": True, "breaches": 0, "offline": 0, "hosts": 1,
             "open_critical": 1, "sla_share": 95.0, "posture": 60}
    texts = governance.highlights(facts)
    assert texts[0]["tone"] == "critical" and any("%100 arttı" in item["text"] for item in texts)
    assert not any("döneme" in item["text"] for item in governance.highlights({**facts, "comparable": False}))


def test_the_digest_is_due_once_a_day():
    settings = {"enabled": True, "minute": 540, "utc_offset": 180}
    morning = datetime(2026, 12, 28, 6, 0, tzinfo=timezone.utc)
    assert governance.digest_due(settings, None, morning) == "2026-12-28"
    assert governance.digest_due(settings, None, morning - timedelta(minutes=1)) is None
    assert governance.digest_due(settings, "2026-12-28", morning + timedelta(hours=3)) is None
    assert governance.digest_due({**settings, "enabled": False}, None, morning) is None


def test_software_changes_and_inventory():
    old = [{"name": "Git", "version": "2.1"}, {"name": "Eski", "version": "1"}]
    new = software.clean([
        {"name": "git", "version": "2.2", "vendor": "x"}, {"name": "Yeni\x00", "version": None}, {"version": "1"}, "bozuk",
    ])
    assert [item["name"] for item in new] == ["git", "Yeni"]
    found = {event["details"]["name"]: event for event in software.changes(old, new)}
    assert {name: event["details"]["action"] for name, event in found.items()} == {"git": "updated", "Eski": "removed", "Yeni": "installed"}
    assert "2.1 → 2.2" in found["git"]["message"] and software.changes(new, new) == []
    many = software.changes([], [{"name": f"p{i}", "version": "", "vendor": ""} for i in range(150)])
    assert len(many) == software.CHANGES_PER_REPORT + 1 and many[-1]["details"]["count"] == 50

    fleet = software.inventory([
        ("h1", "Bir", [{"name": "Git", "version": "1"}]), ("h2", "İki", [{"name": "git", "version": "2"}, {"name": "Tek"}]),
    ])
    assert (fleet["reporting"], fleet["total"], fleet["mixed"], fleet["single"]) == (2, 2, 1, 1)
    assert fleet["programs"][0]["host_count"] == 2 and len(fleet["programs"][0]["versions"]) == 2
    assert software.inventory([("h1", "Bir", [{"name": "Git"}])], "zip")["total"] == 0


def test_a_spreadsheet_does_not_run_reported_text():
    assert _cell("=HYPERLINK(1)") == "'=HYPERLINK(1)" and _cell(" @SUM(1)") == "' @SUM(1)"
    assert _cell("PC-1") == "PC-1" and _cell(-5) == -5


# Alerts and cases --------------------------------------------------------------------------


def test_closing_an_alert_records_what_it_was(client, admin, agent):
    alert = open_alert(client, admin, agent)
    assert client.post(f"/api/alerts/{alert['id']}/resolve", json={"resolution": "olmaz"}, headers=admin).status_code == 422
    closed = client.post(f"/api/alerts/{alert['id']}/resolve", json={"resolution": "false_positive"}, headers=admin).json()
    assert closed["resolution"] == "false_positive"
    second = open_alert(client, admin, agent)
    bulk = {"ids": [second["id"]], "action": "resolve", "resolution": "expected"}
    assert client.post("/api/alerts/bulk", json=bulk, headers=admin).json()["changed"] == [second["id"]]
    third = open_alert(client, admin, agent)
    assert client.post(f"/api/alerts/{third['id']}/resolve", headers=admin).json()["resolution"] is None
    quality = client.get("/api/rules/quality", headers=admin).json()
    entry = next(item for item in quality["rules"] if item["rule_key"] == "evt.log.audit_cleared")
    assert entry["false_positive"] >= 1 and entry["expected"] >= 1 and entry["unjudged"] >= 1 and entry["title"]


def test_the_evidence_carries_the_guide(client, admin, viewer, agent):
    alert = open_alert(client, admin, agent)
    guide = client.get(f"/api/alerts/{alert['id']}/evidence", headers=viewer).json()["playbook"]
    assert guide["key"] == "log-tampering" and guide["steps"][0]["phase_label"] == "Doğrula"
    books = client.get("/api/playbooks", headers=viewer).json()
    assert sum(len(book["rules"]) for book in books) == len(RULES)


def test_a_case_has_tasks(client, admin, viewer, agent):
    alert = open_alert(client, admin, agent)
    case = client.post("/api/cases", json={"title": "Görevli vaka", "severity": "high"}, headers=admin).json()
    url = f"/api/cases/{case['id']}/tasks"
    assert case["tasks"] == [] and client.post(f"{url}/from-playbook", headers=admin).status_code == 409
    client.post(f"/api/cases/{case['id']}/alerts", json={"alert_ids": [alert["id"]]}, headers=admin)
    assert client.post(url, json={"text": "Müdüre haber ver"}, headers=viewer).status_code == 403
    client.post(url, json={"text": " Müdüre haber ver "}, headers=admin)
    assert client.post(url, json={"text": "Müdüre haber ver"}, headers=admin).status_code == 409
    tasks = client.post(f"{url}/from-playbook", headers=admin).json()["tasks"]
    steps = len(playbooks.find("evt.log.audit_cleared").steps)
    assert [task["text"] for task in tasks][0] == "Müdüre haber ver" and len(tasks) == 1 + steps
    assert len(client.post(f"{url}/from-playbook", headers=admin).json()["tasks"]) == 1 + steps, "no step is added twice"
    done = client.patch(f"{url}/{tasks[0]['id']}", json={"done": True}, headers=admin).json()["tasks"][0]
    assert done["done"] and done["done_by"] == "admin" and done["done_at"]
    assert client.patch(f"{url}/{tasks[0]['id']}", json={"done": False}, headers=admin).json()["tasks"][0]["done_by"] is None
    assert len(client.delete(f"{url}/{tasks[0]['id']}", headers=admin).json()["tasks"]) == steps
    assert client.delete(f"{url}/{tasks[0]['id']}", headers=admin).status_code == 404
    other = client.post("/api/cases", json={"title": "Başka vaka", "severity": "low"}, headers=admin).json()
    assert client.patch(f"/api/cases/{other['id']}/tasks/{tasks[1]['id']}", json={"done": True}, headers=admin).status_code == 404


# Reports and settings ---------------------------------------------------------------------------


def test_sla_targets_are_set_by_administrators(client, admin, viewer, agent):
    open_alert(client, admin, agent)
    body = {severity: {"ack": 5, "resolve": 50} for severity in governance.SEVERITIES}
    assert client.put("/api/settings/sla", json=body, headers=viewer).status_code == 403
    assert client.put("/api/settings/sla", json={**body, "low": {"ack": 50, "resolve": 5}}, headers=admin).status_code == 422
    try:
        assert client.put("/api/settings/sla", json=body, headers=admin).json() == body
        report = client.get("/api/sla", params={"days": 7}, headers=viewer).json()
        critical = next(item for item in report["severities"] if item["severity"] == "critical")
        assert critical["target"] == {"ack": 5, "resolve": 50} and critical["alerts"] >= 1
    finally:
        client.put("/api/settings/sla", json=policy.SLA_DEFAULTS, headers=admin)


def test_compliance_and_the_management_summary(client, viewer, agent):
    agent.ingest(
        security={"firewall": {"enabled": False}, "antivirus": {"enabled": True}}, software=[{"name": "Git", "version": "2"}],
        agent_status={"collectors": {}, "log_collection": True}, connections=[], listening=[],
        metrics={"cpu_percent": 1, "mem_percent": 1, "disks": []},
    )
    result = client.get("/api/compliance", headers=viewer).json()
    controls = {item["key"]: item for item in result["controls"]}
    assert agent.host_id in {item["host_id"] for item in controls["firewall"]["failing"]}
    assert controls["inventory"]["passed"] >= 1 and controls["logging"]["passed"] >= 1 and controls["clock"]["passed"] >= 1
    assert controls["mfa"]["scope"] == "account" and result["score"] is not None

    summary = client.get("/api/reports/executive", params={"days": 7}, headers=viewer).json()
    assert summary["current"]["opened"] >= 1 and summary["highlights"] and summary["top_hosts"] and summary["top_rules"]
    assert summary["comparable"] is False and summary["changes"]["opened"] is None
    assert client.get("/api/reports/executive", params={"days": 0}, headers=viewer).status_code == 422


def test_software_reports_become_events_and_an_inventory(client, viewer, agent):
    agent.ingest(software=[{"name": "Envanter Aracı", "version": "1", "vendor": "Biz"}])
    url = f"/api/hosts/{agent.host_id}/software"
    assert client.get(url, headers=viewer).json()["programs"][0]["name"] == "Envanter Aracı"
    params = {"host_id": agent.host_id, "category": "software"}
    assert client.get("/api/events", params=params, headers=viewer).json()["total"] == 0, "the first list is the reference"
    agent.ingest(software=[{"name": "Envanter Aracı", "version": "2"}, {"name": "Başka", "version": "1"}])
    messages = {event["message"] for event in client.get("/api/events", params=params, headers=viewer).json()["items"]}
    assert messages == {"Yazılım güncellendi: Envanter Aracı (1 → 2)", "Yazılım kuruldu: Başka (1)"}
    fleet = client.get("/api/fleet/software", params={"q": "envanter ara"}, headers=viewer).json()
    assert fleet["total"] == 1 and fleet["programs"][0]["hosts"][0]["host_id"] == agent.host_id
    assert client.get("/api/hosts/yok/software", headers=viewer).status_code == 404


def test_storage_periods_are_used_by_the_cleanup(client, admin, viewer, agent):
    before = policy.current("retention")
    body = {"metrics_days": 30, "events_days": 90, "alerts_days": 10}
    assert client.put("/api/settings/retention", json=body, headers=viewer).status_code == 403
    assert client.put("/api/settings/retention", json={**body, "events_days": 0}, headers=admin).status_code == 422
    try:
        client.put("/api/settings/retention", json=body, headers=admin)
        result = client.get("/api/system/storage", headers=viewer).json()
        assert result["retention"] == body and result["total_bytes"] > 0
        assert {"events", "metric_samples"} <= {item["name"] for item in result["tables"]}
        assert client.get("/api/system", headers=viewer).json()["retention_days"] == 90
    finally:
        client.put("/api/settings/retention", json=before, headers=admin)

    kept, gone = open_alert(client, admin, agent), None
    client.post(f"/api/alerts/{kept['id']}/resolve", headers=admin)
    gone = open_alert(client, admin, agent)
    client.post(f"/api/alerts/{gone['id']}/resolve", headers=admin)
    client.post("/api/cases", json={"title": "Saklanan", "severity": "low", "alert_ids": [kept["id"]]}, headers=admin)
    ids = [kept["id"], gone["id"]]
    in_db(client, lambda db: db.execute(update(Alert).where(Alert.id.in_(ids)).values(resolved_at=utcnow() - timedelta(days=20))))
    assert in_db(client, lambda db: purge_closed_alerts(db, 0)) == 0
    in_db(client, lambda db: purge_closed_alerts(db, 10))
    left = in_db(client, lambda db: db.scalars(select(Alert.id).where(Alert.id.in_(ids))))
    assert list(left) == [kept["id"]], "an alert of a case stays with it"


# Notifications -------------------------------------------------------------------------------------


@pytest.fixture
def receiver(client):
    """A webhook address that answers from memory, with the status the test sets."""
    received: list[dict] = []
    answer = {"status": 200}

    def handle(request: httpx.Request) -> httpx.Response:
        import json

        received.append(json.loads(request.content))
        return httpx.Response(answer["status"])

    before = notifier.url, notifier.transport
    notifier.url, notifier.transport = "https://alici.example/gizli-anahtar", httpx.MockTransport(handle)
    notifier.deliveries.clear()
    yield received, answer
    notifier.url, notifier.transport = before
    notifier.queue.clear()


def test_a_test_message_answers_with_the_outcome(client, admin, viewer, receiver):
    received, answer = receiver
    assert client.post("/api/notifications/test", headers=viewer).status_code == 403
    assert client.post("/api/notifications/test", headers=admin).json()["ok"] is True
    answer["status"] = 500
    failed = client.post("/api/notifications/test", headers=admin).json()
    assert failed["ok"] is False and "500" in failed["error"]
    listed = client.get("/api/notifications", headers=viewer).json()
    assert [item["ok"] for item in listed["deliveries"]] == [False, True] and "gizli-anahtar" not in str(listed)
    assert received[0]["type"] == "test"


def test_a_real_alert_reaches_the_receiver(client, admin, agent, receiver):
    """The document of an alert holds times; a message that cannot be written as JSON would never leave."""
    received, _ = receiver
    alert = open_alert(client, admin, agent)
    assert notifier.queue, "a high alert is queued"

    async def flush():
        async with httpx.AsyncClient(transport=notifier.transport) as sender:
            await notifier.flush(sender)

    client.portal.call(flush)
    message = next(item for item in received if item["alert"]["id"] == alert["id"])
    assert message["alert"]["first_seen"][:19] == alert["first_seen"][:19] and "temizlendi" in message["text"]
    assert notifier.deliveries[0]["ok"] and notifier.last_error is None


def test_no_address_no_test(client, admin):
    assert client.post("/api/notifications/test", headers=admin).status_code == 409


def test_the_daily_summary_is_queued_once(client, admin, receiver):
    assert "günlük özeti" in client.get("/api/notifications/digest", headers=admin).json()["text"]
    try:
        client.put("/api/settings/digest", json={"enabled": True, "minute": 0, "utc_offset": 180}, headers=admin)
        assert in_db(client, send_due_digest) is True
        assert in_db(client, send_due_digest) is False, "the day was noted"
        assert [message["type"] for message, _ in notifier.queue] == ["digest"]
    finally:
        client.put("/api/settings/digest", json=policy.DIGEST_DEFAULTS, headers=admin)


def test_a_connection_error_does_not_reveal_the_address():
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("https://alici.example/gizli ulaşılamıyor")

    sender = Notifier("https://alici.example/gizli", "low", httpx.MockTransport(refuse))
    outcome = asyncio.run(sender.deliver_now({"text": "x"}))
    assert outcome["ok"] is False and "gizli" not in outcome["error"]


def test_readiness_asks_the_database(client, monkeypatch):
    assert client.get("/api/ready").json()["status"] == "ready"

    class Broken:
        async def __aenter__(self):
            raise OSError("gizli bağlantı bilgisi")

        async def __aexit__(self, *_):
            return None

    monkeypatch.setattr("app.main.SessionLocal", Broken)
    response = client.get("/api/ready")
    assert response.status_code == 503 and "gizli" not in response.text

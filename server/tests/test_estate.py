"""Asset register, groups, silent computers, earlier alerts, response trend, threshold suggestions and case evidence."""

from datetime import timedelta

import pytest
from sqlalchemy import update

from app import __version__, detection, estate, exports
from app.models import Alert, Host, MetricSample, utcnow

from .conftest import AgentSession
from .test_assurance import in_db

CLEARED = {"category": "log", "severity": "high", "message": "Günlük temizlendi", "details": {"kind": "audit_cleared"}}
DIGEST = "ab" * 32


def alerts_of(client, headers, host_id, status="active"):
    found = client.get("/api/alerts", params={"status": status, "host_id": host_id, "limit": 200}, headers=headers).json()["items"]
    return {alert["rule_key"]: alert for alert in found}


# Asset register -----------------------------------------------------------------------------------------


def test_the_priority_weighs_risk_with_what_depends_on_it():
    assert estate.priority(40, "normal") == 40 and estate.priority(40, "low") == 20 and estate.priority(40, "high") == 60
    assert estate.priority(80, "critical") == 100 and estate.priority(0, "critical") == 0


def test_asset_record_from_the_form_to_the_list(client, admin, viewer, agent):
    path = f"/api/hosts/{agent.host_id}/asset"
    assert client.get(path, headers=viewer).json()["criticality"] == "normal"
    body = {"criticality": "critical", "owner": " Muhasebe ", "location": "Kat 2", "asset_no": "D-17", "note": "=1+1"}
    assert client.put(path, json=body, headers=viewer).status_code == 403
    assert client.put(path, json={**body, "criticality": "çok"}, headers=admin).status_code == 422
    assert client.put("/api/hosts/yok/asset", json=body, headers=admin).status_code == 404
    in_db(client, lambda db: db.execute(update(Host).where(Host.id == agent.host_id).values(risk_score=30)))
    saved = client.put(path, json=body, headers=admin).json()
    assert saved["owner"] == "Muhasebe" and saved["priority"] == 60 and saved["updated_by"] == "admin"

    row = next(item for item in client.get("/api/fleet/assets", headers=viewer).json() if item["host_id"] == agent.host_id)
    assert (row["priority"], row["risk_score"], row["recorded"], row["asset_no"]) == (60, 30, True, "D-17")
    lines = client.get("/api/fleet/assets.csv", headers=viewer).content.decode("utf-8-sig").splitlines()
    assert any("Muhasebe" in line and "Kritik" in line and "'=1+1" in line for line in lines), "a formula stays text"


# Groups and silent computers ---------------------------------------------------------------------------


def test_groups_count_computers_and_their_alerts(client, admin, viewer):
    first, second = (AgentSession(client, f"machine-grup-{index}", f"PC-GRUP-{index}") for index in range(2))
    for session in (first, second):
        client.put(f"/api/hosts/{session.host_id}/tags", json={"tags": ["grup-deneme"]}, headers=admin)
    first.ingest(events=[CLEARED])
    found = client.get("/api/fleet/groups", headers=viewer).json()
    group = next(item for item in found["groups"] if item["tag"] == "grup-deneme")
    severity = next(iter(alerts_of(client, admin, first.host_id).values()))["severity"]
    assert group["hosts"] == 2 and group["alerts"][severity] == 1 and group["online"] >= 1
    assert found["untagged"] is None or found["untagged"]["tag"] is None


def test_only_silent_computers_are_removed(client, admin, viewer):
    silent, reporting = (AgentSession(client, f"machine-sessiz-{index}", f"PC-SESSIZ-{index}") for index in range(2))
    reporting.ingest()
    old = utcnow() - timedelta(days=45)
    in_db(client, lambda db: db.execute(update(Host).where(Host.id == silent.host_id).values(last_seen=old, enrolled_at=old)))
    listed = [item["host_id"] for item in client.get("/api/fleet/stale", params={"days": 30}, headers=viewer).json()]
    assert silent.host_id in listed and reporting.host_id not in listed

    body = {"days": 30, "host_ids": [silent.host_id, reporting.host_id]}
    assert client.post("/api/fleet/stale/remove", json=body, headers=viewer).status_code == 403
    assert client.post("/api/fleet/stale/remove", json=body, headers=admin).json() == {"removed": 1, "kept": 1}
    assert client.get(f"/api/hosts/{silent.host_id}", headers=admin).status_code == 404
    assert client.get(f"/api/hosts/{reporting.host_id}", headers=admin).status_code == 200
    entry = client.get("/api/audit", headers=admin).json()["items"][0]
    assert entry["action"] == "host.remove_stale" and entry["details"]["hosts"] == ["PC-SESSIZ-0"]


# Earlier alerts ------------------------------------------------------------------------------------------


def test_an_alert_shows_how_earlier_ones_ended(client, admin, viewer):
    here, there = (AgentSession(client, f"machine-gecmis-{index}", f"PC-GECMIS-{index}") for index in range(2))
    key = "evt.log.audit_cleared"
    for session, resolution in ((there, "true_positive"), (here, "false_positive")):
        session.ingest(events=[CLEARED])
        alert = next(iter(alerts_of(client, admin, session.host_id).values()))
        key = alert["rule_key"]
        assert client.post(f"/api/alerts/{alert['id']}/resolve", json={"resolution": resolution}, headers=admin).status_code == 200
    here.ingest(events=[CLEARED])
    current = alerts_of(client, admin, here.host_id)[key]
    found = client.get(f"/api/alerts/{current['id']}/history", headers=viewer).json()
    assert found["total"] >= 2 and found["same_host"] == 1 and found["median_minutes"] is not None
    assert found["recent"][0]["host_id"] == here.host_id and found["recent"][0]["resolution"] == "false_positive"
    assert found["outcomes"]["false_positive"] >= 1 and found["outcomes"]["true_positive"] >= 1
    assert client.get("/api/alerts/999999999/history", headers=viewer).status_code == 404


# Response trend and threshold suggestions -------------------------------------------------------------------


def test_the_trend_puts_alerts_into_their_week():
    now = utcnow()
    minutes = lambda moment, count: moment + timedelta(minutes=count)  # noqa: E731
    recent, before = now - timedelta(days=1), now - timedelta(days=8)
    weeks = estate.response_trend([
        (recent, minutes(recent, 10), minutes(recent, 60), "ayse", "false_positive"),
        (recent, minutes(recent, 30), minutes(recent, 5), "sistem", None),
        (before, None, minutes(before, 20), "ayse", "true_positive"),
        (now - timedelta(days=60), None, None, None, None),
    ], now, 2)
    assert [week["opened"] for week in weeks] == [1, 2]
    assert weeks[1]["ack_minutes"] == 20 and weeks[1]["resolve_minutes"] == 60, "an alert that closed by itself is not a person's speed"
    assert weeks[0]["false_share"] == 0 and weeks[1]["false_share"] == 100 and weeks[0]["ack_minutes"] is None


@pytest.mark.parametrize(("arguments", "action", "value"), [
    ((85, None, 0, 0, 0, 0, 98), "none", None),
    ((85, 91.2, 9000, 6, 4, 3, 98), "raise", 94),
    ((85, 99.9, 9000, 6, 4, 4, 98), "raise", 98),
    ((85, 40.0, 9000, 6, 4, 4, 98), "profile", None),
    ((85, 40.0, 9000, 0, 0, 0, 98), "lower", 63),
    ((85, 40.0, 100, 0, 0, 0, 98), "keep", None),
    ((85, 91.0, 9000, 6, 2, 2, 98), "keep", None),
    ((85, 80.0, 9000, 2, 5, 0, 98), "keep", None),
])
def test_suggestions_follow_judgement_and_measurement(arguments, action, value):
    found = estate.suggest(*arguments)
    assert (found["action"], found["value"]) == (action, value) and found["reason"]


def test_suggestions_and_trend_from_the_database(client, viewer, agent):
    async def measure(db):
        db.add_all(MetricSample(host_id=agent.host_id, ts=utcnow() - timedelta(minutes=index), cpu=90 + index % 5, mem=-1, disk=10)
                   for index in range(50))

    in_db(client, measure)
    found = client.get("/api/thresholds/suggestions", headers=viewer).json()
    processor = next(item for item in found["items"] if item["key"] == "cpu_percent")
    assert processor["p99"] >= 90 and processor["samples"] >= 50 and processor["over"] >= 1
    assert len(found["items"]) == len(estate.TUNABLE)
    trend = client.get("/api/reports/response-trend", params={"weeks": 4}, headers=viewer).json()
    assert len(trend) == 4 and trend[-1]["opened"] >= 0
    assert client.get("/api/reports/response-trend", params={"weeks": 1}, headers=viewer).status_code == 422


# New rules ---------------------------------------------------------------------------------------------------


def test_one_account_tried_from_changing_addresses(client, admin):
    sessions = [AgentSession(client, f"machine-hedef-{index}", f"PC-HEDEF-{index}") for index in range(3)]
    for index, session in enumerate(sessions):
        session.ingest(events=[{
            "category": "log", "severity": "low", "message": "Başarısız oturum",
            "details": {"kind": "auth_failure", "user": name, "address": f"203.0.113.{100 + index * 2 + turn}"},
        } for turn, name in enumerate(("mudur", "MUDUR"))])
    assert not any(key.startswith("evt.auth") for key in alerts_of(client, admin, sessions[1].host_id))
    alert = alerts_of(client, admin, sessions[2].host_id)["evt.auth.targeted:mudur"]
    assert (alert["details"]["hosts"], alert["details"]["count"], alert["details"]["addresses"]) == (3, 6, 6)


def test_an_old_agent_is_reported_until_it_is_updated(client, admin, agent):
    assert detection.agent_version_finding("1.3.9", "1.3.0") is None and detection.agent_version_finding("2.0", "1.3.0") is None
    assert detection.agent_version_finding("", "1.3.0") is None and detection.agent_version_finding("1.2.9", "1.3.0")
    agent.ingest(system={"hostname": f"PC-{agent.machine_id}"[:20], "agent_version": "1.0.0"})
    assert "agent.outdated" in alerts_of(client, admin, agent.host_id)
    agent.ingest(system={"hostname": f"PC-{agent.machine_id}"[:20], "agent_version": __version__})
    assert "agent.outdated" not in alerts_of(client, admin, agent.host_id)


def test_two_computers_with_one_identity_are_told_apart_from_a_restart(client, admin, agent):
    uptime = lambda seconds: agent.ingest(metrics={"cpu_percent": 5, "uptime_seconds": seconds})  # noqa: E731
    uptime(500_000)
    uptime(300)
    uptime(305)
    assert "evt.agent.duplicate" not in alerts_of(client, admin, agent.host_id), "one restart is only a restart"
    uptime(500_003)
    alert = alerts_of(client, admin, agent.host_id)["evt.agent.duplicate"]
    assert alert["severity"] == "high" and alert["details"]["other_uptime_seconds"] == 500_000


# Evidence and export of a case ----------------------------------------------------------------------------------


def test_evidence_is_kept_as_it_was_recorded(client, admin, viewer, agent):
    agent.ingest(events=[CLEARED])
    alert = next(iter(alerts_of(client, admin, agent.host_id).values()))
    case = client.post("/api/cases", json={"title": "Delilli | vaka <b>", "severity": "high"}, headers=admin).json()
    path = f"/api/cases/{case['id']}"
    client.post(f"{path}/alerts", json={"alert_ids": [alert["id"]]}, headers=admin)
    client.post(f"{path}/notes", json={"text": "İlk bakış\n# başlık değil"}, headers=admin)
    body = {"name": "bellek.raw", "size": 4096, "sha256": DIGEST, "note": "Bellek görüntüsü"}
    assert client.post(f"{path}/evidence", json=body, headers=viewer).status_code == 403
    assert client.post(f"{path}/evidence", json={**body, "sha256": "kısa"}, headers=admin).status_code == 422
    detail = client.post(f"{path}/evidence", json=body, headers=admin)
    assert detail.status_code == 201 and detail.json()["evidence"][0]["sha256"] == DIGEST
    assert client.post(f"{path}/evidence", json=body, headers=admin).status_code == 409
    entry = client.get("/api/audit", headers=admin).json()["items"][0]
    assert entry["action"] == "case.evidence" and entry["details"]["sha256"] == DIGEST

    document = client.get(f"{path}/export", headers=viewer)
    assert document.headers["content-disposition"].endswith(f'sentinel-vaka-{case["id"]}.md"')
    assert r"Delilli \| vaka \<b\>" in document.text and DIGEST in document.text
    assert "\n# başlık" not in document.text and "Delil kaydedildi" in document.text
    whole = client.get(f"{path}/export", params={"format": "json"}, headers=viewer).json()
    assert whole["case"]["alerts"][0]["id"] == alert["id"] and whole["case"]["evidence"][0]["name"] == "bellek.raw"
    assert client.get("/api/cases/999999/export", headers=viewer).status_code == 404


def test_a_closed_case_ends_its_document_with_the_result():
    now = utcnow()
    case = {
        "id": 1, "title": "t", "description": "d", "severity": "low", "status": "closed", "owner": None, "resolution": "Temiz",
        "created_by": "a", "created_at": now, "closed_by": "a", "closed_at": now + timedelta(hours=1), "hosts": [], "first_seen": None,
        "last_seen": None, "alerts": [], "alert_count": 0, "truncated": False, "notes": [], "evidence": [],
        "tasks": [{"text": "adım", "done": True, "done_at": now, "done_by": "a"}],
    }
    text = exports.case_markdown(case, now)
    assert "## Sonuç\n\nTemiz" in text and "- [x] adım" in text and "Vaka kapatıldı" in text and "## Deliller" not in text


def test_alert_columns_reach_the_panel(client, admin, agent):
    agent.ingest(events=[CLEARED])
    alert = next(iter(alerts_of(client, admin, agent.host_id).values()))
    assert alert["escalated_at"] is None and Alert.escalated_at.nullable

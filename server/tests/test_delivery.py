"""Reports that arrive twice or at the same time must leave the same state as one report.

An agent sends a report again when it did not see the answer, and the earlier attempt may still be
running on the server or may already have been stored.
"""

import asyncio

import httpx

SECURITY_OFF = {"firewall": {"enabled": False}, "antivirus": {"enabled": False}}


def send_together(client, agent, body: dict, copies: int) -> list[int]:
    """Deliver the same report several times at once, on the event loop the application runs on.

    The test client handles one request at a time, which would hide exactly the interleaving this
    file is about.
    """
    async def deliver() -> list[int]:
        transport = httpx.ASGITransport(app=client.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as session:
            answers = await asyncio.gather(*(
                session.post("/api/agent/ingest", json=body, headers=agent.headers) for _ in range(copies)
            ))
        return [answer.status_code for answer in answers]

    return client.portal.call(deliver)


def active_alerts(client, admin, host_id: str) -> list[dict]:
    response = client.get("/api/alerts", params={"host_id": host_id, "status": "active", "limit": 200}, headers=admin)
    assert response.status_code == 200, response.text
    return response.json()["items"]


def stored_events(client, admin, host_id: str, **filters) -> list[dict]:
    response = client.get("/api/events", params={"host_id": host_id, "limit": 200, **filters}, headers=admin)
    assert response.status_code == 200, response.text
    return response.json()["items"]


def usb_event(uid: str | None, name: str = "Kingston DataTraveler") -> dict:
    event = {
        "category": "usb", "severity": "medium", "message": f"USB depolama aygıtı takıldı: {name}",
        "details": {"action": "connected", "device": name},
    }
    if uid:
        event["id"] = uid
    return event


def test_simultaneous_reports_open_each_alert_once(client, admin, agent):
    assert send_together(client, agent, {"security": SECURITY_OFF}, 24) == [200] * 24

    keys = [alert["rule_key"] for alert in active_alerts(client, admin, agent.host_id)]
    assert keys and len(keys) == len(set(keys))


def test_repeated_event_is_stored_and_counted_once(client, admin, agent):
    first = agent.ingest(events=[usb_event("a" * 32)])
    second = agent.ingest(events=[usb_event("a" * 32)])

    assert first["duplicates"] == 0 and second["duplicates"] == 1
    assert len(stored_events(client, admin, agent.host_id, category="usb")) == 1
    alerts = [alert for alert in active_alerts(client, admin, agent.host_id) if alert["category"] == "usb"]
    assert len(alerts) == 1 and alerts[0]["count"] == 1


def test_repeat_inside_one_report_is_stored_once(client, admin, agent):
    answer = agent.ingest(events=[usb_event("b" * 32), usb_event("b" * 32), usb_event("c" * 32)])

    assert answer["duplicates"] == 1
    assert len(stored_events(client, admin, agent.host_id, category="usb")) == 2


def test_resent_report_adds_only_the_new_events(client, admin, agent):
    agent.ingest(events=[usb_event("d" * 32), usb_event("e" * 32)])
    answer = agent.ingest(events=[usb_event("d" * 32), usb_event("e" * 32), usb_event("f" * 32)])

    assert answer["duplicates"] == 2
    assert len(stored_events(client, admin, agent.host_id, category="usb")) == 3


def test_events_without_an_identifier_are_all_stored(client, admin, agent):
    answer = agent.ingest(events=[usb_event(None), usb_event(None)])

    assert answer["duplicates"] == 0
    assert len(stored_events(client, admin, agent.host_id, category="usb")) == 2


def test_same_identifier_on_two_hosts_is_not_a_repeat(client, admin, agent):
    from .conftest import AgentSession

    other = AgentSession(client, "machine-delivery-other", "PC-delivery-other")
    agent.ingest(events=[usb_event("9" * 32)])

    assert other.ingest(events=[usb_event("9" * 32)])["duplicates"] == 0
    assert len(stored_events(client, admin, other.host_id, category="usb")) == 1


def test_simultaneous_copies_of_one_report_store_its_events_once(client, admin, agent):
    events = [usb_event(f"{index:032x}", f"Aygıt {index}") for index in range(20)]

    assert send_together(client, agent, {"events": events}, 8) == [200] * 8
    assert len(stored_events(client, admin, agent.host_id, category="usb")) == 20


def test_overlong_identifier_is_shortened_not_refused(client, admin, agent):
    answer = agent.ingest(events=[usb_event("x" * 500), usb_event("x" * 500)])

    assert answer["duplicates"] == 1


def test_host_that_reports_while_being_checked_is_not_marked_offline(client, admin, agent):
    from datetime import timedelta

    from sqlalchemy import update

    from app.db import SessionLocal
    from app.main import mark_offline_hosts
    from app.models import Host, utcnow

    async def scenario() -> bool:
        async with SessionLocal() as db:
            await db.execute(update(Host).where(Host.id == agent.host_id).values(last_seen=utcnow() - timedelta(hours=1)))
            await db.commit()
        # A report in progress: the host row is written, the transaction not yet committed.
        async with SessionLocal() as report:
            await report.execute(update(Host).where(Host.id == agent.host_id).values(last_seen=utcnow()))
            check = asyncio.create_task(mark_offline_hosts())
            await asyncio.sleep(0.4)
            waited = not check.done()
            await report.commit()
        await check
        return waited

    assert client.portal.call(scenario), "the check must wait for the report instead of deciding on what it read before"
    assert active_alerts(client, admin, agent.host_id) == []


def test_database_of_an_earlier_version_is_brought_up_to_date(client):
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine

    from app import schema

    from .conftest import TEST_DATABASE_URL

    async def scenario() -> dict:
        # A schema of its own: the tables the other tests use are left alone.
        engine = create_async_engine(TEST_DATABASE_URL, connect_args={"server_settings": {"search_path": "onceki"}})
        result: dict = {}
        try:
            async with engine.begin() as connection:
                await connection.execute(text("DROP SCHEMA IF EXISTS onceki CASCADE"))
                await connection.execute(text("CREATE SCHEMA onceki"))
                result["fresh"] = await connection.run_sync(schema.upgrade)
                # Back to the shape the tables had before the identifiers and the unique indexes existed.
                await connection.execute(text("DROP INDEX uq_alerts_active_rule"))
                await connection.execute(text("ALTER TABLE events DROP COLUMN uid"))
                await connection.execute(text(
                    "INSERT INTO hosts (id, machine_id, hostname, display_name, description, os_name, os_version, arch,"
                    " ip_address, cpu_model, cpu_cores, memory_total, agent_version, token_hash, enrolled_at, risk_score)"
                    " VALUES ('h1', 'm-1', 'PC-1', '', '', '', '', '', '', '', 0, 0, '', 'x', now(), 0)"
                ))
                for rule, state in (("sec.firewall", "open"), ("sec.firewall", "acknowledged"), ("sec.firewall", "open"),
                                    ("sec.firewall", "resolved"), ("sec.antivirus", "open")):
                    await connection.execute(text(
                        "INSERT INTO alerts (host_id, rule_key, category, severity, title, description, status, count,"
                        " first_seen, last_seen) VALUES ('h1', :rule, 'security', 'high', 'Başlık', '', :state, 1, now(), now())"
                    ), {"rule": rule, "state": state})
                await connection.execute(text(
                    "INSERT INTO events (host_id, ts, category, severity, message) VALUES ('h1', now(), 'usb', 'low', 'eski olay')"
                ))
            async with engine.begin() as connection:
                result["first"] = await connection.run_sync(schema.upgrade)
                result["second"] = await connection.run_sync(schema.upgrade)
                result["alerts"] = (await connection.execute(text(
                    "SELECT rule_key, status, count(*), max(id) FROM alerts GROUP BY rule_key, status ORDER BY 1, 2"
                ))).all()
                result["newest_active"] = await connection.scalar(text(
                    "SELECT id = (SELECT max(id) FROM alerts WHERE rule_key = 'sec.firewall' AND status <> 'resolved')"
                    " FROM alerts WHERE rule_key = 'sec.firewall' AND status = 'open'"
                ))
                result["events"] = (await connection.execute(text("SELECT message, uid FROM events"))).all()

                # The column exists but the index does not, and two events share an identifier.
                await connection.execute(text("DROP INDEX uq_events_host_uid"))
                for message in ("ilk", "kopya"):
                    await connection.execute(text(
                        "INSERT INTO events (host_id, ts, category, severity, message, uid)"
                        " VALUES ('h1', now(), 'usb', 'low', :message, 'ayni')"
                    ), {"message": message})
                result["third"] = await connection.run_sync(schema.upgrade)
                result["identifiers"] = (await connection.execute(text(
                    "SELECT message, uid FROM events WHERE message IN ('ilk', 'kopya') ORDER BY id"
                ))).all()
                await connection.execute(text("DROP SCHEMA onceki CASCADE"))
        finally:
            await engine.dispose()
        return result

    result = asyncio.run(scenario())
    assert result["fresh"] == [], "a new database is created complete and needs no change"
    assert result["first"] == [
        "uq_alerts_active_rule dizini oluşturuldu", "events.uid sütunu eklendi", "uq_events_host_uid dizini oluşturuldu",
    ]
    assert result["second"] == [], "running it again changes nothing"
    states = {(rule, state): count for rule, state, count, _ in result["alerts"]}
    assert states == {("sec.antivirus", "open"): 1, ("sec.firewall", "open"): 1, ("sec.firewall", "resolved"): 3}
    assert result["newest_active"] is True, "of the duplicates the newest one stays active"
    assert [tuple(row) for row in result["events"]] == [("eski olay", None)]
    assert result["third"] == ["uq_events_host_uid dizini oluşturuldu"]
    assert [tuple(row) for row in result["identifiers"]] == [("ilk", "ayni"), ("kopya", None)]

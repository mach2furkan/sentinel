"""Integration checks against the isolated API test database."""

from datetime import timedelta

from sqlalchemy import update

from app.db import SessionLocal
from app.models import MetricSample, utcnow


def test_pulse_permissions_and_window(client, viewer):
    assert client.get("/api/pulse").status_code == 401
    for hours in (0, 25):
        assert client.get(f"/api/pulse?hours={hours}", headers=viewer).status_code == 422


def test_pulse_statistics(client, viewer, agent):
    def read(hours=1):
        response = client.get(f"/api/pulse?hours={hours}", headers=viewer)
        assert response.status_code == 200, response.text
        return next(row for row in response.json()["hosts"] if row["host_id"] == agent.host_id)

    empty = read()
    assert empty["samples"] == 0 and empty["last_ts"] is None
    assert empty["cpu_p95"] is None and empty["read_peak"] is None
    agent.ingest(metrics={"cpu_percent": 10, "mem_percent": 60, "disk_read_rate": 500, "net_sent_rate": 100})
    assert read()["max_gap_s"] is None

    async def age_sample():
        async with SessionLocal.begin() as db:
            await db.execute(update(MetricSample).where(MetricSample.host_id == agent.host_id)
                             .values(ts=utcnow() - timedelta(minutes=90)))

    client.portal.call(age_sample)
    agent.ingest(metrics={"cpu_percent": 30, "mem_percent": 40, "disk_write_rate": 300, "net_recv_rate": 200})
    assert read()["samples"] == 1
    row = read(2)
    assert row["samples"] == 2 and row["gaps"] == 1 and row["max_gap_s"] >= 5400
    assert (row["cpu_p95"], row["mem_p95"]) == (29, 59)
    assert (row["read_peak"], row["write_peak"]) == (500, 300)
    assert (row["sent_peak"], row["recv_peak"]) == (100, 200)


def test_pulse_missing_readings_are_distinct_from_zero(client, viewer, agent):
    def read():
        data = client.get("/api/pulse", headers=viewer).json()
        return next(row for row in data["hosts"] if row["host_id"] == agent.host_id)

    agent.ingest(metrics={"cpu_percent": 0, "mem_percent": 50})
    row = read()
    assert row["cpu_p95"] == 0 and row["mem_p95"] == 50
    assert row["sent_peak"] is None and row["read_peak"] is None
    agent.ingest(metrics={"net_sent_rate": 0})
    row = read()
    assert row["sent_peak"] == 0 and row["mem_p95"] == 50

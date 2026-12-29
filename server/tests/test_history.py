"""The in-memory history of a host must always equal what the database holds for it."""

from datetime import timedelta

from sqlalchemy import delete, select

from app import telemetry
from app.db import SessionLocal
from app.history import HistoryCache, history_cache, load_samples
from app.models import MetricSample, utcnow
from app.series import ListSeries, SlidingWindow


def stored(client, host_id: str) -> list[tuple]:
    """(cpu, ts) of the host's samples in the database, oldest first."""
    async def read() -> list[tuple]:
        async with SessionLocal() as db:
            rows = await db.execute(
                select(MetricSample.cpu, MetricSample.ts).where(MetricSample.host_id == host_id).order_by(MetricSample.ts)
            )
            return [tuple(row) for row in rows]

    return client.portal.call(read)


def cached(host_id: str) -> list[float]:
    window = history_cache.windows[host_id]
    return list(window.columns["cpu"][window.start:])


def insert(client, host_id: str, cpu: float, age_seconds: float) -> None:
    """A sample written by another server process: it reaches the database but not this process' memory."""
    async def write() -> None:
        async with SessionLocal() as db:
            db.add(MetricSample(host_id=host_id, ts=utcnow() - timedelta(seconds=age_seconds), cpu=cpu))
            await db.commit()

    client.portal.call(write)


def test_window_follows_the_reports_of_a_host(client, agent):
    misses, hits = telemetry.history_cache["miss"], telemetry.history_cache["hit"]
    for value in (11, 12, 13, 14):
        agent.ingest(metrics={"cpu_percent": value})

    assert cached(agent.host_id) == [11.0, 12.0, 13.0, 14.0] == [cpu for cpu, _ in stored(client, agent.host_id)]
    assert history_cache.windows[agent.host_id].last_ts == stored(client, agent.host_id)[-1][1]
    assert telemetry.history_cache["miss"] == misses + 1, "only the first report reads the whole history"
    assert telemetry.history_cache["hit"] == hits + 3


def test_report_without_measurements_leaves_the_window_alone(client, agent):
    agent.ingest(metrics={"cpu_percent": 21})
    agent.ingest(events=[{"category": "agent", "severity": "info", "message": "yalnızca olay"}])
    assert cached(agent.host_id) == [21.0]


def test_samples_stored_by_another_process_are_picked_up(client, agent):
    agent.ingest(metrics={"cpu_percent": 31})
    insert(client, agent.host_id, 32.0, age_seconds=-0.2)
    insert(client, agent.host_id, 33.0, age_seconds=-0.4)
    import time

    time.sleep(0.6)
    agent.ingest(metrics={"cpu_percent": 34})

    assert cached(agent.host_id) == [31.0, 32.0, 33.0, 34.0]


def test_window_is_rebuilt_from_the_database_after_it_was_dropped(client, agent):
    for value in (41, 42, 43):
        agent.ingest(metrics={"cpu_percent": value})
    history_cache.discard(agent.host_id)
    assert agent.host_id not in history_cache.windows

    agent.ingest(metrics={"cpu_percent": 44})
    assert cached(agent.host_id) == [41.0, 42.0, 43.0, 44.0]


def test_refused_report_adds_nothing_to_the_window(client, agent):
    agent.ingest(metrics={"cpu_percent": 51})
    response = client.post("/api/agent/ingest", json={"metrics": {"cpu_percent": 52}, "events": "liste değil"}, headers=agent.headers)
    assert response.status_code == 422
    assert cached(agent.host_id) == [51.0] == [cpu for cpu, _ in stored(client, agent.host_id)]


def test_deleting_a_host_releases_its_window(client, admin, agent):
    agent.ingest(metrics={"cpu_percent": 61})
    assert agent.host_id in history_cache.windows
    assert client.delete(f"/api/hosts/{agent.host_id}", headers=admin).status_code == 204
    assert agent.host_id not in history_cache.windows


def test_cache_keeps_the_most_recently_reporting_hosts(client, agent):
    from .conftest import AgentSession

    others = [AgentSession(client, f"machine-history-{index}", f"PC-history-{index}") for index in range(3)]
    for session in (agent, *others):
        session.ingest(metrics={"cpu_percent": 71})

    async def scenario() -> tuple[list[str], int, bool]:
        cache = HistoryCache(capacity=2)
        async with SessionLocal() as db:
            for session in (agent, others[0], agent, others[1]):
                await cache.series(db, session.host_id, utcnow())
            kept = list(cache.windows)
            # The evicted host gets its window back, complete, from the database.
            restored = await cache.series(db, others[0].host_id, utcnow())
            disabled = await HistoryCache(capacity=0).series(db, agent.host_id, utcnow())
        return kept, len(restored), isinstance(disabled, ListSeries) and len(disabled) == 1

    kept, restored, disabled = client.portal.call(scenario)
    assert kept == [agent.host_id, others[1].host_id]
    assert restored == 1 and disabled


def test_window_and_database_agree_after_old_samples_are_purged(client, agent):
    insert(client, agent.host_id, 81.0, age_seconds=3 * 3600)
    insert(client, agent.host_id, 82.0, age_seconds=600)
    agent.ingest(metrics={"cpu_percent": 83})
    assert cached(agent.host_id) == [82.0, 83.0], "a sample older than the window is never loaded"

    async def purge_and_compare() -> tuple[list[float], list[float]]:
        async with SessionLocal() as db:
            await db.execute(delete(MetricSample).where(MetricSample.host_id == agent.host_id, MetricSample.cpu == 81.0))
            await db.commit()
            now = utcnow()
            window = await history_cache.series(db, agent.host_id, now)
            rows = await load_samples(db, agent.host_id, now - timedelta(minutes=120))
        assert isinstance(window, SlidingWindow)
        return list(window.columns["cpu"][window.start:]), [row.cpu for row in reversed(rows)]

    memory, database = client.portal.call(purge_and_compare)
    assert memory == database == [82.0, 83.0]


def test_cache_figures_are_published(client):
    text = telemetry.render([])
    assert 'sentinel_history_cache_total{outcome="hit"}' in text and 'sentinel_history_cache_total{outcome="miss"}' in text

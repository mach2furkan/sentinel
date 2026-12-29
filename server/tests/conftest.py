"""Fixtures for the API tests, which run against a real PostgreSQL database.

The database is named by SENTINEL_TEST_DATABASE_URL and is created when it is
missing. Its tables are dropped and rebuilt at the start of every run, so it
must never point at a database that holds real data. Without the variable the local
PostgreSQL service is used, otherwise the embedded one of run.py. The API tests are
skipped when none of them can be reached.
"""

import asyncio
import os

import pytest

from run import tool_database

TEST_DATABASE_URL = tool_database("SENTINEL_TEST_DATABASE_URL", "sentinel_test")
ENROLLMENT_KEY = "test-kayit-anahtari"
ADMIN_PASSWORD = "test-yonetici-parolasi"
METRICS_TOKEN = "test-olcum-anahtari"

# The application reads its settings on import, so they are set before any app module loads.
os.environ.update(
    SENTINEL_DATABASE_URL=TEST_DATABASE_URL,
    SENTINEL_ENROLLMENT_KEY=ENROLLMENT_KEY,
    SENTINEL_ADMIN_USERNAME="admin",
    SENTINEL_ADMIN_PASSWORD=ADMIN_PASSWORD,
    SENTINEL_SECRET_KEY="test-icin-yeterince-uzun-bir-imza-anahtari",
    SENTINEL_ELASTICSEARCH_URL="",
    SENTINEL_METRICS_TOKEN=METRICS_TOKEN,
    SENTINEL_WEBHOOK_URL="",
    SENTINEL_MAX_BODY_BYTES="1000000",
)


async def _prepare_database() -> None:
    import asyncpg
    from sqlalchemy.engine import make_url

    url = make_url(TEST_DATABASE_URL)
    options = {"host": url.host, "port": url.port, "user": url.username, "password": url.password}
    options = {key: value for key, value in options.items() if value is not None}

    admin = await asyncpg.connect(database="postgres", **options)
    try:
        if not await admin.fetchval("SELECT 1 FROM pg_database WHERE datname = $1", url.database):
            await admin.execute(f'CREATE DATABASE "{url.database}"')
    finally:
        await admin.close()

    connection = await asyncpg.connect(database=url.database, **options)
    try:
        await connection.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
    finally:
        await connection.close()


@pytest.fixture(scope="session")
def client():
    try:
        asyncio.run(_prepare_database())
    except Exception as exc:  # noqa: BLE001 - any connection problem means the API tests cannot run
        pytest.skip(f"PostgreSQL test veritabanına ulaşılamıyor: {exc}")

    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture(scope="session")
def admin(client) -> dict[str, str]:
    response = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


@pytest.fixture(scope="session")
def viewer(client, admin) -> dict[str, str]:
    body = {"username": "izleyici", "full_name": "Test İzleyici", "password": "izleyici-parolasi", "role": "viewer"}
    assert client.post("/api/users", json=body, headers=admin).status_code == 201
    response = client.post("/api/auth/login", json={"username": "izleyici", "password": "izleyici-parolasi"})
    return {"Authorization": f"Bearer {response.json()['token']}"}


def live(client, headers):
    """The live channel, opened the way the panel opens it."""
    return client.websocket_connect("/api/ws", subprotocols=["sentinel", headers["Authorization"].split()[1]])


class AgentSession:
    """A registered agent: wraps the host id and token returned by enrollment."""

    def __init__(self, client, machine_id: str, hostname: str) -> None:
        self.client = client
        self.machine_id = machine_id
        response = client.post("/api/agent/enroll", json={
            "enrollment_key": ENROLLMENT_KEY,
            "machine_id": machine_id,
            "system": {"hostname": hostname, "os_name": "Windows", "agent_version": "1.0.0"},
        })
        assert response.status_code == 200, response.text
        self.host_id = response.json()["host_id"]
        self.headers = {"Authorization": f"Bearer {response.json()['token']}"}

    def ingest(self, **payload):
        response = self.client.post("/api/agent/ingest", json=payload, headers=self.headers)
        assert response.status_code == 200, response.text
        return response.json()


@pytest.fixture
def agent(client, request) -> AgentSession:
    """A fresh host per test, so alerts and events never leak between tests."""
    name = request.node.name.replace("_", "-")[:40]
    return AgentSession(client, f"machine-{name}", f"PC-{name}")

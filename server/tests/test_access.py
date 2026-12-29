"""The second factor of the sign-in, the own sign-in history and read-only API keys."""

import base64
import time
from datetime import timedelta

import pytest
from sqlalchemy import update

from app import twofactor
from app.api.auth import _failures
from app.automation_models import ApiKey
from app.db import SessionLocal
from app.models import utcnow

PASSWORD = "cok-gizli-parola"


@pytest.fixture
def account(client, admin, request):
    """A fresh administrator: name, id and the headers of a session."""
    name = request.node.name.removeprefix("test_")[:40]
    created = client.post("/api/users", json={"username": name, "password": PASSWORD, "role": "admin"}, headers=admin).json()
    token = client.post("/api/auth/login", json={"username": name, "password": PASSWORD}).json()["token"]
    yield name, created["id"], {"Authorization": f"Bearer {token}"}
    client.delete(f"/api/users/{created['id']}", headers=admin)


def secret_of(text: str) -> bytes:
    return base64.b32decode(text + "=" * (-len(text) % 8))


def code(secret: bytes, ahead: int = 0) -> str:
    return twofactor.code_at(secret, int(time.time() // twofactor.STEP_SECONDS) + ahead)


def turn_on(client, headers) -> tuple[bytes, list[str]]:
    secret = secret_of(client.post("/api/auth/2fa/setup", headers=headers).json()["secret"])
    answer = client.post("/api/auth/2fa/enable", json={"code": code(secret, -1)}, headers=headers)
    assert answer.status_code == 200, answer.text
    return secret, answer.json()["recovery_codes"]


def sign_in(client, name, value=None):
    return client.post("/api/auth/login", json={"username": name, "password": PASSWORD, "code": value})


def test_codes_follow_the_standard():
    # Test vectors of RFC 6238, appendix B, shortened to six digits.
    secret = b"12345678901234567890"
    for moment, expected in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (20000000000, "353130")):
        assert twofactor.code_at(secret, moment // 30) == expected
    assert twofactor.matching_step(secret, "287 082", 0, now=59) == 1
    assert twofactor.matching_step(secret, "287082", 0, now=59 + 30) == 1, "one step late"
    assert twofactor.matching_step(secret, "287082", 0, now=59 + 90) is None
    assert twofactor.matching_step(secret, "287082", 1, now=59) is None, "a used code"
    assert twofactor.matching_step(secret, "çöp", 0, now=59) is None


def test_the_secret_is_not_stored_in_the_clear():
    secret = twofactor.new_secret()
    first, second = twofactor.seal(secret), twofactor.seal(secret)
    assert twofactor.unseal(first) == twofactor.unseal(second) == secret
    assert first != second and secret.hex() not in first
    codes = twofactor.new_recovery_codes()
    assert len(set(codes)) == twofactor.RECOVERY_CODES
    assert twofactor.recovery_digest(codes[0].upper().replace("-", " ")) == twofactor.recovery_digest(codes[0])


def test_the_sign_in_asks_for_a_code(client, account):
    name, _, headers = account
    client.post("/api/auth/2fa/setup", headers=headers)
    assert "token" in sign_in(client, name).json(), "an unfinished setup locks nobody out"
    secret, recovery = turn_on(client, headers)
    assert client.post("/api/auth/2fa/setup", headers=headers).status_code == 409

    asked = sign_in(client, name)
    assert asked.status_code == 200 and asked.json() == {"mfa_required": True}
    assert sign_in(client, name, "000000").status_code == 401
    current = code(secret)
    assert "token" in sign_in(client, name, current).json()
    assert sign_in(client, name, current).status_code == 401, "a code works once"
    assert "token" in sign_in(client, name, recovery[0].upper()).json()
    assert sign_in(client, name, recovery[0]).status_code == 401
    status = client.get("/api/auth/2fa", headers=headers).json()
    assert status["enabled"] and status["recovery_left"] == twofactor.RECOVERY_CODES - 1


def test_wrong_codes_lock_the_sign_in(client, account):
    name, _, headers = account
    _, recovery = turn_on(client, headers)
    for _ in range(5):
        assert sign_in(client, name, "000000").status_code == 401
        assert sign_in(client, name).status_code in (200, 429), "asking again does not forgive the wrong codes"
    assert sign_in(client, name, recovery[0]).status_code == 429
    _failures.clear()


def test_the_password_alone_is_checked_first(client, account):
    name, _, headers = account
    turn_on(client, headers)
    wrong = client.post("/api/auth/login", json={"username": name, "password": "yanlis"})
    assert wrong.status_code == 401 and "mfa_required" not in wrong.json()
    _failures.clear()


def test_the_factor_is_turned_off_with_the_password_or_by_an_administrator(client, admin, viewer, account):
    name, user_id, headers = account
    turn_on(client, headers)
    assert client.post("/api/auth/2fa/disable", json={"password": "yanlis"}, headers=headers).status_code == 400
    assert client.post("/api/auth/2fa/disable", json={"password": PASSWORD}, headers=headers).status_code == 204
    assert "token" in sign_in(client, name).json()
    turn_on(client, headers)
    assert client.delete(f"/api/users/{user_id}/2fa", headers=viewer).status_code == 403
    assert client.delete(f"/api/users/{user_id}/2fa", headers=headers).status_code == 400, "not the own one"
    assert client.delete(f"/api/users/{user_id}/2fa", headers=admin).status_code == 204
    assert client.delete(f"/api/users/{user_id}/2fa", headers=admin).status_code == 404
    assert "token" in sign_in(client, name).json()


def test_everyone_sees_the_own_history_only(client, account):
    name, _, headers = account
    client.post("/api/auth/login", json={"username": name, "password": "yanlis"})
    result = client.get("/api/auth/history", headers=headers).json()
    assert result["failed_7d"] == 1 and [item["action"] for item in result["items"]] == ["auth.login_failed", "auth.login"]
    assert {item["username"] for item in result["items"]} == {name}
    _failures.clear()


def test_a_key_reads_and_never_writes(client, admin, viewer):
    assert client.post("/api/api-keys", json={"name": "Pano"}, headers=viewer).status_code == 403
    created = client.post("/api/api-keys", json={"name": "Pano", "days": 1}, headers=admin).json()
    assert client.post("/api/api-keys", json={"name": "Pano"}, headers=admin).status_code == 409
    key = {"Authorization": f"Bearer {created['key']}"}
    assert client.get("/api/hosts", headers=key).status_code == 200
    assert client.get("/api/users", headers=key).status_code == 403, "it sees what a viewer sees"
    for method, path in (("post", "/api/automation/rules"), ("put", "/api/settings/sla"), ("delete", "/api/hosts/x"),
                         ("post", "/api/auth/password"), ("post", "/api/auth/2fa/setup")):
        assert client.request(method, path, headers=key, json={}).status_code in (403, 422), path
    assert client.post("/api/auth/2fa/setup", headers=key).status_code == 403
    assert client.get("/api/auth/history", headers=key).status_code == 403
    listed = next(item for item in client.get("/api/api-keys", headers=admin).json() if item["name"] == "Pano")
    assert listed["last_used"] and "key" not in listed and created["key"] not in str(listed)

    async def expire():
        async with SessionLocal() as db:
            await db.execute(update(ApiKey).where(ApiKey.id == created["id"]).values(expires_at=utcnow() - timedelta(minutes=1)))
            await db.commit()

    client.portal.call(expire)
    assert client.get("/api/hosts", headers=key).status_code == 401
    assert client.delete(f"/api/api-keys/{created['id']}", headers=admin).status_code == 204
    assert client.get("/api/hosts", headers={"Authorization": "Bearer snt_yok"}).status_code == 401

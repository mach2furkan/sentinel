import hashlib
import secrets
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt

from .config import get_settings

ALGORITHM = "HS256"


BCRYPT_MAX_BYTES = 72


def _password_bytes(password: str) -> bytes:
    """bcrypt reads at most 72 bytes. A longer password is first reduced to its SHA-256 digest, so every
    character of it still counts; shorter ones are passed unchanged."""
    raw = password.encode()
    return raw if len(raw) <= BCRYPT_MAX_BYTES else hashlib.sha256(raw).hexdigest().encode()


def hash_password(password: str) -> str:
    return bcrypt.hashpw(_password_bytes(password), bcrypt.gensalt()).decode()


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(_password_bytes(password), password_hash.encode())
    except ValueError:
        return False


def create_access_token(
    username: str, role: str, version: int | None = None, user_id: int | None = None, session_id: str | None = None,
) -> str:
    settings = get_settings()
    expires = datetime.now(timezone.utc) + timedelta(minutes=settings.access_token_minutes)
    claims = {"sub": username, "role": role, "ver": version or 0, "exp": expires}
    if user_id is not None:
        claims["uid"] = user_id
    if session_id is not None:
        claims["sid"] = session_id
    return jwt.encode(claims, settings.secret_key, algorithm=ALGORITHM)


def decode_access_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, get_settings().secret_key, algorithms=[ALGORITHM])
    except jwt.PyJWTError:
        return None


def session_matches(claims: dict, user_id: int, version: int | None) -> bool:
    """Whether a decoded token still stands for the account as it is now.

    The version ends the sessions opened before a password change or a revocation. The account number
    keeps the token of a deleted account from opening a new account of the same name. Tokens issued
    before these claims existed carry neither and count as version 0.
    """
    return claims.get("ver", 0) == (version or 0) and claims.get("uid", user_id) == user_id


def new_agent_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()

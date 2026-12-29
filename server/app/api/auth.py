import secrets
import time
from collections import defaultdict
from datetime import timedelta
from functools import lru_cache

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, passwords, policy
from ..config import get_settings
from ..db import get_db
from ..deps import check_network, factor_enabled, factor_missing, get_current_user
from ..hub import hub
from ..models import User, utcnow
from ..schemas import LoginRequest, PasswordChange
from ..security import create_access_token, decode_access_token, hash_password, verify_password
from ..serializers import user_out
from ..team_models import PanelSession
from .access import accept_code

router = APIRouter(prefix="/api/auth", tags=["auth"])

MAX_FAILURES = 5
LOCKOUT_SECONDS = 300
# Entries are created for names that do not exist as well, so the table is swept when it grows.
MAX_TRACKED = 10_000
# Failed sign-in timestamps per client address and username. Kept in memory: a restart clears it.
_failures: dict[tuple[str, str], list[float]] = defaultdict(list)


@lru_cache(maxsize=1)
def _decoy_hash() -> str:
    """A hash no password matches. Checking it for unknown names costs the time a real check costs,
    so the response time does not reveal which usernames exist."""
    return hash_password(secrets.token_urlsafe(32))


def _note_failure(key: tuple[str, str]) -> None:
    if len(_failures) >= MAX_TRACKED:
        cutoff = time.monotonic() - LOCKOUT_SECONDS
        for stale in [item for item, stamps in _failures.items() if not stamps or stamps[-1] <= cutoff]:
            del _failures[stale]
        if len(_failures) >= MAX_TRACKED:
            # Still full of live entries: an attack that rotates names. The oldest half is forgotten.
            for stale in sorted(_failures, key=lambda item: _failures[item][-1])[: MAX_TRACKED // 2]:
                del _failures[stale]
    _failures[key].append(time.monotonic())


def _recent_failures(key: tuple[str, str]) -> list[float]:
    cutoff = time.monotonic() - LOCKOUT_SECONDS
    recent = [stamp for stamp in _failures[key] if stamp > cutoff]
    if recent:
        _failures[key] = recent
    else:
        _failures.pop(key, None)
    return recent


async def open_session(db: AsyncSession, user: User, request: Request) -> str:
    """Write the session in the transaction of the caller and return the token that opens it."""
    now = utcnow()
    session = PanelSession(
        user_id=user.id, created_at=now, last_used=now, expires_at=now + timedelta(minutes=get_settings().access_token_minutes),
        address=audit.client_address(request)[:64], client=request.headers.get("user-agent", "")[:200].replace("\x00", ""),
    )
    db.add(session)
    await db.flush()
    return create_access_token(user.username, user.role, user.token_version, user.id, session.id)


def session_id(authorization: str | None) -> str | None:
    """The session of the caller. The token was checked before."""
    claims = decode_access_token((authorization or "")[7:].strip()) or {}
    return claims.get("sid")


@router.post("/login")
async def login(body: LoginRequest, request: Request, db: AsyncSession = Depends(get_db)) -> dict:
    check_network(request)
    username = body.username.strip()
    key = (request.client.host if request.client else "", username.lower())
    if len(_recent_failures(key)) >= MAX_FAILURES:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Çok fazla hatalı giriş denemesi yapıldı. Birkaç dakika sonra yeniden deneyin.",
        )
    user = await db.scalar(select(User).where(User.username == username))
    if not verify_password(body.password, user.password_hash if user else _decoy_hash()) or not user:
        _note_failure(key)
        await audit.record(db, username or "-", "auth.login_failed", "", None, request)
        await db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Kullanıcı adı veya parola hatalı")
    details = None
    if await factor_enabled(db, user.id):
        if not (body.code or "").strip():
            # The password was right; the panel now asks for the code. No session is opened yet.
            return {"mfa_required": True}
        used = await accept_code(db, user.id, body.code or "")
        if used is None:
            _note_failure(key)
            await audit.record(db, user.username, "auth.login_failed", "", {"stage": "code"}, request)
            await db.commit()
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Doğrulama kodu hatalı veya daha önce kullanılmış")
        details = {"second_factor": used}
    _failures.pop(key, None)
    user.last_login = utcnow()
    await audit.record(db, user.username, "auth.login", "", details, request)
    token = await open_session(db, user, request)
    await db.commit()
    return {"token": token, "user": await _own(db, user)}


async def _own(db: AsyncSession, user: User) -> dict:
    """The own account, with the one thing the panel must ask of it before anything else."""
    return {**user_out(user), "must_enable_2fa": await factor_missing(db, user)}


@router.get("/me")
async def me(user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)) -> dict:
    return await _own(db, user)


@router.post("/password")
async def change_password(
    body: PasswordChange,
    request: Request,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    # Read again under a lock: a reset by an administrator in the meantime must not be overwritten.
    locked = await db.scalar(
        select(User).where(User.id == user.id).with_for_update().execution_options(populate_existing=True)
    )
    if locked is None or not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Mevcut parola hatalı")
    reason = passwords.problem(body.new_password, user.username, policy.current("access"))
    if reason:
        raise HTTPException(422, reason)
    if body.new_password == body.current_password:
        raise HTTPException(422, "Yeni parola mevcut parolayla aynı olamaz")
    user.password_hash = hash_password(body.new_password)
    # Ends every session opened with the old password; the caller continues with the new token.
    user.token_version = (user.token_version or 0) + 1
    await db.execute(delete(PanelSession).where(PanelSession.user_id == user.id))
    await audit.record(db, user.username, "auth.password_change", user.username, None, request)
    token = await open_session(db, user, request)
    await db.commit()
    await hub.end_sessions(user.username)
    return {"status": "ok", "token": token}


# Open sessions --------------------------------------------------------------------------------------


@router.get("/sessions")
async def list_sessions(request: Request, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)) -> list[dict]:
    """Where the own account is signed in, the session that asks first."""
    own = session_id(request.headers.get("authorization"))
    rows = await db.scalars(
        select(PanelSession).where(PanelSession.user_id == user.id, PanelSession.expires_at > utcnow())
        .order_by(PanelSession.last_used.desc()).limit(200)
    )
    found = [{
        "id": row.id, "created_at": row.created_at, "last_used": row.last_used, "expires_at": row.expires_at,
        "address": row.address, "client": row.client, "current": row.id == own,
    } for row in rows]
    return sorted(found, key=lambda item: not item["current"])


@router.delete("/sessions/{item_id}", status_code=status.HTTP_204_NO_CONTENT)
async def end_session(
    item_id: str, request: Request, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)
) -> None:
    """End one session of the own account."""
    ended = await db.scalar(
        delete(PanelSession).where(PanelSession.id == item_id, PanelSession.user_id == user.id).returning(PanelSession.address)
    )
    if ended is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Oturum bulunamadı")
    await audit.record(db, user.username, "auth.session_end", user.username, {"address": ended}, request)
    await db.commit()
    # The live connections are not told apart; the ones whose session is still open connect again at once.
    await hub.end_sessions(user.username)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(request: Request, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)) -> None:
    """End the session on the server too, so that a copied token is worth nothing afterwards."""
    own = session_id(request.headers.get("authorization"))
    if own is not None:
        await db.execute(delete(PanelSession).where(PanelSession.id == own))
        await audit.record(db, user.username, "auth.logout", "", None, request)
        await db.commit()
        # A live connection opened with the token ends too; other sessions of the account connect again at once.
        await hub.end_sessions(user.username)

from datetime import timedelta

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from . import network, policy
from .automation_models import ApiKey, SecondFactor
from .db import get_db
from .models import Host, User, utcnow
from .security import decode_access_token, hash_token, session_matches
from .team_models import PanelSession


def _bearer(authorization: str | None) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Kimlik doğrulama gerekli")
    return authorization[7:].strip()


API_KEY_PREFIX = "snt_"
KEY_USE_INTERVAL = timedelta(minutes=1)


async def session_owner(db: AsyncSession, claims: dict) -> User | None:
    """The account a decoded token still opens a session for, or None. Notes that the session was used."""
    user = await db.scalar(select(User).where(User.username == claims.get("sub")))
    if user is None or not session_matches(claims, user.id, user.token_version):
        return None
    # Tokens issued before sessions were listed carry no id; they end with their own expiry.
    if claims.get("sid") is not None:
        now = utcnow()
        session = await db.scalar(
            select(PanelSession).where(PanelSession.id == str(claims["sid"]), PanelSession.user_id == user.id)
        )
        if session is None:
            return None
        if now - session.last_used >= KEY_USE_INTERVAL:
            await db.execute(update(PanelSession).where(PanelSession.id == session.id).values(last_used=now))
            await db.commit()
    return user


async def _key_reader(db: AsyncSession, token: str, method: str) -> User:
    """The reader an API key stands for: it sees what a viewer sees and can change nothing."""
    now = utcnow()
    key = await db.scalar(select(ApiKey).where(ApiKey.key_hash == hash_token(token)))
    if key is None or (key.expires_at is not None and key.expires_at <= now):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "API anahtarı geçersiz veya süresi dolmuş")
    if method not in ("GET", "HEAD"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "API anahtarları yalnızca okuma yapabilir")
    if key.last_used is None or now - key.last_used >= KEY_USE_INTERVAL:
        await db.execute(update(ApiKey).where(ApiKey.id == key.id).values(last_used=now))
        await db.commit()
    # Never added to the session. A username cannot hold a colon, so no account can be mistaken for it.
    return User(username=f"api:{key.name}"[:64], full_name=key.name, role="viewer")


def check_network(request: Request) -> None:
    """Refuse a person or a key outside the networks the panel is open to."""
    if not network.allowed(request.client.host if request.client else "", policy.current("network")):
        raise HTTPException(status.HTTP_403_FORBIDDEN, network.REFUSED)


async def get_current_user(
    request: Request,
    authorization: str | None = Header(default=None),
    db: AsyncSession = Depends(get_db),
) -> User:
    token = _bearer(authorization)
    check_network(request)
    if token.startswith(API_KEY_PREFIX):
        return await _key_reader(db, token, request.method)
    claims = decode_access_token(token)
    if not claims:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Oturum geçersiz veya süresi dolmuş")
    user = await session_owner(db, claims)
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Oturum sonlandırılmış")
    return user


async def factor_enabled(db: AsyncSession, user_id: int) -> bool:
    return bool(await db.scalar(
        select(SecondFactor.user_id).where(SecondFactor.user_id == user_id, SecondFactor.confirmed_at.is_not(None))
    ))


async def factor_missing(db: AsyncSession, user: User) -> bool:
    """Whether the policy asks for a second factor this administrator has not set up yet."""
    return user.role == "admin" and policy.current("access")["admin_2fa"] and not await factor_enabled(db, user.id)


async def require_admin(user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)) -> User:
    if user.role != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Bu işlem için yönetici yetkisi gerekli")
    if await factor_missing(db, user):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Yönetici işlemleri için iki adımlı doğrulama zorunlu. Ayarlar sayfasının Hesabım sekmesinden açın.",
        )
    return user


async def get_agent_host(
    authorization: str | None = Header(default=None),
    db: AsyncSession = Depends(get_db),
) -> Host:
    host = await db.scalar(select(Host).where(Host.token_hash == hash_token(_bearer(authorization))))
    if not host:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Ajan anahtarı geçersiz")
    return host

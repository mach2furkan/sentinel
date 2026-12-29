"""Access to the panel and the API: the second factor, the own sign-in history and read-only API keys."""

import secrets
from datetime import timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Path, Request, status
from pydantic import Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, policy, twofactor
from ..automation_models import ApiKey, SecondFactor
from ..db import get_db
from ..deps import API_KEY_PREFIX, get_current_user, require_admin
from ..models import AuditEntry, User, utcnow
from ..schemas import ApiModel
from ..security import hash_token, verify_password
from ..serializers import audit_out

router = APIRouter(prefix="/api", tags=["access"])

HISTORY_ROWS = 30


class CodeBody(ApiModel):
    code: str = Field(min_length=6, max_length=32)


class PasswordBody(ApiModel):
    password: str = Field(max_length=1024)


class KeyBody(ApiModel):
    name: str = Field(min_length=3, max_length=64)
    days: int | None = Field(default=90, ge=1, le=3650)

    @field_validator("name", mode="before")
    @classmethod
    def _strip(cls, value: Any) -> Any:
        return value.strip() if isinstance(value, str) else value


async def signed_in(user: User = Depends(get_current_user)) -> User:
    """The signed-in person. An API key stands for no account and has no second factor or history."""
    if user.id is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Bu işlem bir kullanıcı oturumu gerektirir")
    return user


async def _factor(db: AsyncSession, user_id: int) -> SecondFactor | None:
    return await db.scalar(
        select(SecondFactor).where(SecondFactor.user_id == user_id).with_for_update().execution_options(populate_existing=True)
    )


async def accept_code(db: AsyncSession, user_id: int, code: str) -> str | None:
    """Use up a one-time or recovery code. Returns which of the two it was, None when it is wrong."""
    factor = await _factor(db, user_id)
    if factor is None:
        return None
    step = twofactor.matching_step(twofactor.unseal(factor.secret), code, factor.last_step)
    if step is not None:
        factor.last_step = step
        return "code"
    digest = twofactor.recovery_digest(code)
    if digest in factor.recovery:
        factor.recovery = [item for item in factor.recovery if item != digest]
        return "recovery"
    return None


# Second factor ----------------------------------------------------------------------


@router.get("/auth/2fa")
async def factor_status(user: User = Depends(signed_in), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    factor = await db.get(SecondFactor, user.id)
    enabled = factor is not None and factor.confirmed_at is not None
    return {
        "enabled": enabled, "since": factor.confirmed_at if factor else None,
        "recovery_left": len(factor.recovery) if factor and enabled else 0,
    }


@router.post("/auth/2fa/setup")
async def factor_setup(user: User = Depends(signed_in), db: AsyncSession = Depends(get_db)) -> dict[str, str]:
    """Issue a new secret. The sign-in does not ask for codes until one of them has been confirmed."""
    factor = await _factor(db, user.id)
    if factor and factor.confirmed_at:
        raise HTTPException(status.HTTP_409_CONFLICT, "İki adımlı doğrulama zaten açık")
    secret = twofactor.new_secret()
    if factor is None:
        factor = SecondFactor(user_id=user.id, recovery=[])
        db.add(factor)
    factor.secret, factor.last_step = twofactor.seal(secret), 0
    await db.commit()
    return {"secret": twofactor.encoded(secret), "uri": twofactor.provisioning_uri(secret, user.username)}


@router.post("/auth/2fa/enable")
async def factor_enable(
    body: CodeBody, request: Request, user: User = Depends(signed_in), db: AsyncSession = Depends(get_db)
) -> dict[str, list[str]]:
    factor = await _factor(db, user.id)
    if factor is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Önce kurulumu başlatın")
    if factor.confirmed_at:
        raise HTTPException(status.HTTP_409_CONFLICT, "İki adımlı doğrulama zaten açık")
    step = twofactor.matching_step(twofactor.unseal(factor.secret), body.code, factor.last_step)
    if step is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Kod hatalı. Telefonunuzun saatini kontrol edip yeni kodu girin.")
    codes = twofactor.new_recovery_codes()
    factor.last_step, factor.confirmed_at = step, utcnow()
    factor.recovery = [twofactor.recovery_digest(code) for code in codes]
    await audit.record(db, user.username, "auth.2fa_enable", user.username, None, request)
    await db.commit()
    return {"recovery_codes": codes}


@router.post("/auth/2fa/disable", status_code=status.HTTP_204_NO_CONTENT)
async def factor_disable(
    body: PasswordBody, request: Request, user: User = Depends(signed_in), db: AsyncSession = Depends(get_db)
) -> None:
    if not verify_password(body.password, user.password_hash):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Parola hatalı")
    if user.role == "admin" and policy.current("access")["admin_2fa"]:
        raise HTTPException(status.HTTP_409_CONFLICT, "Yönetici hesaplarında iki adımlı doğrulama zorunlu; kapatılamaz")
    factor = await _factor(db, user.id)
    if factor is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "İki adımlı doğrulama açık değil")
    await db.delete(factor)
    await audit.record(db, user.username, "auth.2fa_disable", user.username, None, request)
    await db.commit()


@router.delete("/users/{user_id}/2fa", status_code=status.HTTP_204_NO_CONTENT)
async def factor_reset(
    user_id: Annotated[int, Path(ge=1, le=2**31 - 1)], request: Request, db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
) -> None:
    """For a person who lost the phone and the recovery codes. The own factor is turned off with the password."""
    if user_id == admin.id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Kendi doğrulamanızı Hesabım sekmesinden kapatın")
    user = await db.get(User, user_id)
    factor = await _factor(db, user_id)
    if user is None or factor is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Bu hesapta iki adımlı doğrulama yok")
    await db.delete(factor)
    await audit.record(db, admin.username, "user.2fa_reset", user.username, None, request)
    await db.commit()


@router.get("/auth/history")
async def history(user: User = Depends(signed_in), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """The latest sign-ins and account changes of the own account, failed attempts included."""
    entries = list(await db.scalars(
        select(AuditEntry).where(func.lower(AuditEntry.username) == user.username.lower(), AuditEntry.action.startswith("auth."))
        .order_by(AuditEntry.id.desc()).limit(HISTORY_ROWS)
    ))
    failed = await db.scalar(select(func.count()).select_from(AuditEntry).where(
        func.lower(AuditEntry.username) == user.username.lower(), AuditEntry.action == "auth.login_failed",
        AuditEntry.ts >= utcnow() - timedelta(days=7),
    ))
    return {"failed_7d": failed or 0, "items": [audit_out(entry) for entry in entries]}


# API keys ---------------------------------------------------------------------------------


def _key_out(key: ApiKey) -> dict[str, Any]:
    return {
        "id": key.id, "name": key.name, "prefix": key.prefix, "expires_at": key.expires_at,
        "expired": key.expires_at is not None and key.expires_at <= utcnow(), "last_used": key.last_used,
        "created_by": key.created_by, "created_at": key.created_at,
    }


@router.get("/api-keys")
async def list_keys(db: AsyncSession = Depends(get_db), _: User = Depends(require_admin)) -> list[dict[str, Any]]:
    return [_key_out(key) for key in await db.scalars(select(ApiKey).order_by(func.lower(ApiKey.name)))]


@router.post("/api-keys", status_code=status.HTTP_201_CREATED)
async def create_key(
    body: KeyBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    """The key itself is part of this answer only; the server keeps nothing it could be read from."""
    token = API_KEY_PREFIX + secrets.token_urlsafe(32)
    key = ApiKey(
        name=body.name, prefix=token[:12], key_hash=hash_token(token), created_by=user.username,
        expires_at=utcnow() + timedelta(days=body.days) if body.days else None,
    )
    db.add(key)
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Bu adda bir anahtar zaten var") from exc
    await audit.record(db, user.username, "apikey.create", key.name, {"days": body.days}, request)
    await db.commit()
    return {**_key_out(key), "key": token}


@router.delete("/api-keys/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_key(
    key_id: Annotated[int, Path(ge=1, le=2**31 - 1)], request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> None:
    key = await db.get(ApiKey, key_id)
    if not key:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Anahtar bulunamadı")
    await audit.record(db, user.username, "apikey.delete", key.name, None, request)
    await db.delete(key)
    await db.commit()

"""Which agents may join: enrollment keys for a limited time, blocked computers and new access keys."""

import secrets
from datetime import timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Path, Request, status
from pydantic import Field, field_validator
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, workbench
from ..db import get_db
from ..deps import get_agent_host, require_admin
from ..models import Event, Host, User, utcnow
from ..schemas import ApiModel
from ..security import hash_token, new_agent_token
from ..team_models import BlockedAgent, EnrollmentKey

router = APIRouter(prefix="/api", tags=["trust"])

KEY_PREFIX = "enr_"
MAX_KEYS = 200


class EnrollmentKeyBody(ApiModel):
    name: str = Field(min_length=3, max_length=64)
    tag: str = Field(default="", max_length=64)
    hours: int = Field(ge=1, le=24 * 90)
    max_uses: int | None = Field(default=None, ge=1, le=10_000)

    @field_validator("name")
    @classmethod
    def _named(cls, value: str) -> str:
        if len(value.strip()) < 3:
            raise ValueError("Ad en az 3 karakter olmalı")
        return value.strip()

    @field_validator("tag")
    @classmethod
    def _tag(cls, value: str) -> str:
        return workbench.normalize_tags([value])[0] if value.strip() else ""


def _key_out(key: EnrollmentKey) -> dict[str, Any]:
    now = utcnow()
    state = "expired" if key.expires_at <= now else "used" if key.max_uses is not None and key.uses >= key.max_uses else "active"
    return {
        "id": key.id, "name": key.name, "prefix": key.prefix, "tag": key.tag, "expires_at": key.expires_at,
        "max_uses": key.max_uses, "uses": key.uses, "created_by": key.created_by, "created_at": key.created_at, "state": state,
    }


@router.get("/settings/enrollment/keys")
async def list_keys(db: AsyncSession = Depends(get_db), _: User = Depends(require_admin)) -> list[dict[str, Any]]:
    return [_key_out(key) for key in await db.scalars(select(EnrollmentKey).order_by(EnrollmentKey.id.desc()))]


@router.post("/settings/enrollment/keys", status_code=status.HTTP_201_CREATED)
async def create_key(
    body: EnrollmentKeyBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    """The key itself is in this answer only; afterwards the server knows its digest."""
    if await db.scalar(select(EnrollmentKey.id).where(EnrollmentKey.name == body.name)):
        raise HTTPException(status.HTTP_409_CONFLICT, "Bu ad zaten kullanılıyor")
    if (await db.scalar(select(func.count()).select_from(EnrollmentKey)) or 0) >= MAX_KEYS:
        raise HTTPException(status.HTTP_409_CONFLICT, f"En fazla {MAX_KEYS} kayıt anahtarı olabilir")
    secret = KEY_PREFIX + secrets.token_urlsafe(24)
    key = EnrollmentKey(
        name=body.name, prefix=secret[:10], key_hash=hash_token(secret), tag=body.tag, uses=0,
        expires_at=utcnow() + timedelta(hours=body.hours), max_uses=body.max_uses, created_by=user.username,
    )
    db.add(key)
    await audit.record(
        db, user.username, "enrollment.key_create", key.name, body.model_dump(include={"tag", "hours", "max_uses"}), request
    )
    await db.commit()
    return {**_key_out(key), "key": secret}


@router.delete("/settings/enrollment/keys/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_key(
    key_id: Annotated[int, Path(ge=1, le=2**31 - 1)], request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> None:
    """Computers that enrolled with the key keep their own access keys."""
    name = await db.scalar(delete(EnrollmentKey).where(EnrollmentKey.id == key_id).returning(EnrollmentKey.name))
    if name is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Kayıt anahtarı bulunamadı")
    await audit.record(db, user.username, "enrollment.key_delete", name, None, request)
    await db.commit()


async def _locked_host(db: AsyncSession, host_id: str) -> Host:
    host = await db.scalar(select(Host).where(Host.id == host_id).with_for_update())
    if host is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Bilgisayar bulunamadı")
    return host


class BlockBody(ApiModel):
    reason: str = Field(default="", max_length=500)


@router.post("/hosts/{host_id}/block")
async def block_host(
    host_id: str, body: BlockBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    """Refuse everything the agent of a computer sends from now on. What it sent before is kept."""
    host = await _locked_host(db, host_id)
    if await db.get(BlockedAgent, host.machine_id):
        raise HTTPException(status.HTTP_409_CONFLICT, "Bu ajan zaten engelli")
    db.add(BlockedAgent(machine_id=host.machine_id, hostname=host.hostname, reason=body.reason.strip(), blocked_by=user.username))
    host.token_hash = hash_token(new_agent_token())
    db.add(Event(host_id=host.id, category="agent", severity="medium", message="Ajan yönetici tarafından engellendi", details={}))
    await audit.record(db, user.username, "agent.block", host.hostname, {"host_id": host.id, "reason": body.reason.strip()}, request)
    await db.commit()
    return {"status": "blocked"}


@router.get("/settings/enrollment/blocked")
async def list_blocked(db: AsyncSession = Depends(get_db), _: User = Depends(require_admin)) -> list[dict[str, Any]]:
    rows = await db.execute(
        select(BlockedAgent, Host.id).outerjoin(Host, Host.machine_id == BlockedAgent.machine_id).order_by(BlockedAgent.blocked_at.desc())
    )
    return [{
        "machine_id": row.machine_id, "hostname": row.hostname, "reason": row.reason, "blocked_by": row.blocked_by,
        "blocked_at": row.blocked_at, "host_id": host_id,
    } for row, host_id in rows]


class UnblockBody(ApiModel):
    machine_id: str = Field(min_length=1, max_length=128)


@router.post("/settings/enrollment/unblock", status_code=status.HTTP_204_NO_CONTENT)
async def unblock(
    body: UnblockBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> None:
    """The agent enrolls again by itself within a few minutes, if its enrollment key is still good."""
    name = await db.scalar(delete(BlockedAgent).where(BlockedAgent.machine_id == body.machine_id).returning(BlockedAgent.hostname))
    if name is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Engelli ajan bulunamadı")
    await audit.record(db, user.username, "agent.unblock", name, None, request)
    await db.commit()


@router.post("/hosts/{host_id}/renew-key")
async def renew_key(
    host_id: str, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, str]:
    """Make the access key of an agent worthless. The agent enrolls again with its enrollment key and gets a new one."""
    host = await _locked_host(db, host_id)
    host.token_hash = hash_token(new_agent_token())
    await audit.record(db, user.username, "agent.renew_key", host.hostname, {"host_id": host.id}, request)
    await db.commit()
    return {"status": "renewed"}


@router.get("/agent/check")
async def check_agent(host: Host = Depends(get_agent_host)) -> dict[str, Any]:
    """For the self test of an agent: its key is known. Nothing is stored."""
    return {"status": "ok", "hostname": host.display_name or host.hostname, "server_time": utcnow()}

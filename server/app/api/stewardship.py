"""How the server looks after alerts and itself: quiet hours, escalation, automatic cases, daily work and network access."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import Field, model_validator
from sqlalchemy.ext.asyncio import AsyncSession

from .. import alerting, audit, network, policy, upkeep
from ..db import get_db
from ..deps import get_current_user, require_admin
from ..models import User, utcnow
from ..notifier import CHANNELS
from ..schemas import ApiModel
from .automation import AlertingBody, Minute, Offset

router = APIRouter(prefix="/api", tags=["stewardship"], dependencies=[Depends(get_current_user)])

async def _save(db: AsyncSession, key: str, value: dict[str, Any], user: User, request: Request) -> dict[str, Any]:
    await policy.store(db, key, value)
    await audit.record(db, user.username, f"settings.{key}", "", value, request)
    await db.commit()
    policy.remember(key, value)
    return value


# After an alert was opened ------------------------------------------------------------------------


@router.get("/settings/alerting")
async def read_alerting() -> dict[str, Any]:
    return {**policy.current("alerting"), "quiet_now": alerting.quiet_now(policy.current("alerting"), utcnow())}


@router.put("/settings/alerting")
async def save_alerting(
    body: AlertingBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    value = body.model_dump()
    # Quiet hours that ended before the rule existed have nothing to announce.
    state = {"quiet_end": alerting.last_quiet_period(value, utcnow())[1].isoformat()}
    await policy.store(db, "alerting_state", state)
    await _save(db, "alerting", value, user, request)
    policy.remember("alerting_state", state)
    return {**value, "quiet_now": alerting.quiet_now(value, utcnow())}


# Daily work ------------------------------------------------------------------------------------------


class UpkeepBody(ApiModel):
    seal: bool
    backup: bool
    keep: int = Field(ge=1, le=90)
    minute: Minute
    utc_offset: Offset


@router.get("/system/upkeep")
async def read_upkeep(_: User = Depends(require_admin)) -> dict[str, Any]:
    state = policy.current("upkeep_state")
    return {
        "settings": policy.current("upkeep"), "backup_ready": upkeep.directory() is not None, "files": upkeep.files(),
        "channels": sum(channel.enabled for channel in CHANNELS.values()),
        "last_backup": state.get("backup"), "last_seal": state.get("seal"),
    }


@router.put("/settings/upkeep")
async def save_upkeep(
    body: UpkeepBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    if body.backup and upkeep.directory() is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Yedek dizini tanımlı değil (SENTINEL_BACKUP_DIR)")
    if body.seal and not any(channel.enabled for channel in CHANNELS.values()):
        raise HTTPException(status.HTTP_409_CONFLICT, "Mührün gönderileceği bir bildirim kanalı tanımlı değil")
    return await _save(db, "upkeep", body.model_dump(), user, request)


@router.post("/system/backups")
async def backup_now(request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)) -> dict[str, Any]:
    if upkeep.directory() is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Yedek dizini tanımlı değil (SENTINEL_BACKUP_DIR)")
    await audit.record(db, user.username, "system.backup", "", None, request)
    # Committed before the copy starts, so that the backup holds the entry about itself.
    await db.commit()
    return await upkeep.run_backup()


@router.post("/system/backups/{name}/check")
async def check_backup(name: str, _: User = Depends(require_admin)) -> dict[str, Any]:
    try:
        return await upkeep.check_backup(name)
    except FileNotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Yedek bulunamadı") from exc


# Network access ----------------------------------------------------------------------------------------


class NetworkBody(ApiModel):
    enabled: bool
    allowed: list[Annotated[str, Field(max_length=64)]] = Field(max_length=network.MAX_ENTRIES)

    @model_validator(mode="after")
    def _networks(self) -> "NetworkBody":
        self.allowed = network.normalize(self.allowed)
        if self.enabled and not self.allowed:
            raise ValueError("En az bir adres veya ağ girin")
        return self


@router.get("/settings/network")
async def read_network(request: Request, _: User = Depends(require_admin)) -> dict[str, Any]:
    return {**policy.current("network"), "own_address": audit.client_address(request)}


@router.put("/settings/network")
async def save_network(
    body: NetworkBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    value, own = body.model_dump(), audit.client_address(request)
    if not network.allowed(own, value):
        raise HTTPException(status.HTTP_409_CONFLICT, f"Liste kendi adresinizi ({own}) içermiyor; kaydedilirse panele giremezsiniz")
    return {**await _save(db, "network", value, user, request), "own_address": own}

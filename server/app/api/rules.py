from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, mutes
from ..db import get_db
from ..deps import get_current_user, require_admin
from ..models import Alert, AuditEntry, Host, Mute, User, utcnow
from ..rules import RULES, catalogue, find_rule, matrix
from ..schemas import MuteCreate
from ..serializers import audit_out, mute_out
from ..thresholds import get_thresholds

router = APIRouter(prefix="/api", tags=["rules"])

FAMILY = func.split_part(Alert.rule_key, ":", 1)


@router.get("/rules")
async def list_rules(db: AsyncSession = Depends(get_db), _: User = Depends(get_current_user)) -> list[dict[str, Any]]:
    """The rule catalogue with current settings and how often each rule fired."""
    since = utcnow() - timedelta(days=30)
    rows = await db.execute(
        select(FAMILY, func.count().filter(Alert.status != "resolved"), func.count().filter(Alert.first_seen >= since))
        .group_by(FAMILY)
    )
    active: dict[str, int] = {}
    recent: dict[str, int] = {}
    for family, open_count, recent_count in rows:
        rule = find_rule(family)
        if rule:
            active[rule.key] = active.get(rule.key, 0) + open_count
            recent[rule.key] = recent.get(rule.key, 0) + recent_count
    items = catalogue(await get_thresholds(db))
    for item in items:
        item["active_alerts"] = active.get(item["key"], 0)
        item["alerts_30d"] = recent.get(item["key"], 0)
    return items


async def matrix_columns(db: AsyncSession) -> list[dict[str, Any]]:
    """The rule catalogue as an ATT&CK matrix, with the alerts that are active under each technique."""
    since = utcnow() - timedelta(days=30)
    rows = await db.execute(
        select(FAMILY, func.count().filter(Alert.status != "resolved"), func.count().filter(Alert.first_seen >= since))
        .group_by(FAMILY)
    )
    active: dict[str, int] = {}
    recent: dict[str, int] = {}
    for family, open_count, recent_count in rows:
        rule = find_rule(family)
        if rule:
            active[rule.key] = active.get(rule.key, 0) + open_count
            recent[rule.key] = recent.get(rule.key, 0) + recent_count
    return matrix(active, recent)


@router.get("/mitre")
async def mitre_matrix(db: AsyncSession = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    """The rule catalogue as an ATT&CK matrix."""
    columns = await matrix_columns(db)
    mapped = {entry["key"] for column in columns for technique in column["techniques"] for entry in technique["rules"]}
    return {
        "tactics": columns,
        "techniques": sum(len(column["techniques"]) for column in columns),
        "rules_mapped": len(mapped),
        "rules_total": len(RULES),
    }


@router.get("/mutes")
async def list_mutes(db: AsyncSession = Depends(get_db), _: User = Depends(get_current_user)) -> list[dict[str, Any]]:
    rows = await db.execute(
        select(Mute, func.coalesce(func.nullif(Host.display_name, ""), Host.hostname))
        .outerjoin(Host, Host.id == Mute.host_id)
        .where(Mute.until > utcnow())
        .order_by(Mute.until)
    )
    return [mute_out(mute, hostname) for mute, hostname in rows]


@router.post("/mutes", status_code=status.HTTP_201_CREATED)
async def create_mute(
    body: MuteCreate, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    prefix = body.rule_prefix.strip()
    if not find_rule(prefix):
        raise HTTPException(422, "Bilinmeyen kural anahtarı")
    host = None
    if body.host_id:
        host = await db.get(Host, body.host_id)
        if not host:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Bilgisayar bulunamadı")
    mute = Mute(
        host_id=body.host_id or None, rule_prefix=prefix, until=utcnow() + timedelta(hours=body.hours),
        reason=body.reason.strip(), created_by=user.username,
    )
    db.add(mute)
    await audit.record(db, user.username, "mute.create", prefix,
                 {"host_id": body.host_id, "hours": body.hours, "reason": mute.reason}, request)
    await db.commit()
    mutes.invalidate()
    return mute_out(mute, (host.display_name or host.hostname) if host else None)


@router.delete("/mutes/{mute_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_mute(
    mute_id: int, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> None:
    mute = await db.get(Mute, mute_id)
    if not mute:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Susturma kaydı bulunamadı")
    await audit.record(db, user.username, "mute.delete", mute.rule_prefix, {"host_id": mute.host_id}, request)
    await db.delete(mute)
    await db.commit()
    mutes.invalidate()


@router.get("/audit/verify")
async def verify_audit(db: AsyncSession = Depends(get_db), _: User = Depends(require_admin)) -> dict[str, Any]:
    """Recompute the hash chain of the log and report whether every entry still fits."""
    return await audit.verify(db)


@router.get("/audit")
async def list_audit(
    username: str | None = None,
    action: str | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
) -> dict[str, Any]:
    conditions = []
    if username:
        conditions.append(AuditEntry.username == username)
    if action:
        conditions.append(AuditEntry.action.startswith(action))
    total = await db.scalar(select(func.count()).select_from(AuditEntry).where(*conditions))
    rows = await db.scalars(
        select(AuditEntry).where(*conditions).order_by(AuditEntry.ts.desc(), AuditEntry.id.desc()).limit(limit).offset(offset)
    )
    return {"total": total or 0, "items": [audit_out(entry) for entry in rows]}

"""Acting on what was found: alert ownership, bulk changes, maintenance windows, accounts and agent health."""

from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, mutes, respond
from ..db import SessionLocal, get_db
from ..deps import get_current_user, require_admin, session_owner
from ..hub import hub
from ..models import Event, Host, Snapshot, User, utcnow
from ..schemas import AlertAssign, AlertBulk, MaintenanceStart
from ..security import decode_access_token
from ..serializers import alert_out, in_maintenance
from .alerts import active_alert, change_alert, lock_alerts, refresh_risk

router = APIRouter(prefix="/api", tags=["respond"], dependencies=[Depends(get_current_user)])

NAME = func.coalesce(func.nullif(Host.display_name, ""), Host.hostname)


async def session_is_current(token: str) -> bool:
    """Whether a token still opens a session, for connections that do not pass through get_current_user."""
    claims = decode_access_token(token)
    if not claims:
        return False
    async with SessionLocal() as db:
        return await session_owner(db, claims) is not None


# Alerts -----------------------------------------------------------------------------


async def _check_assignee(db: AsyncSession, username: str | None) -> None:
    """Only an administrator can act on an alert, so only one can own it."""
    if username is not None and not await db.scalar(
        select(User.id).where(User.username == username, User.role == "admin")
    ):
        raise HTTPException(422, "Uyarı yalnızca kayıtlı bir yöneticiye atanabilir")


@router.post("/alerts/{alert_id}/assign")
async def assign_alert(
    alert_id: int, body: AlertAssign, request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    """Name the administrator who works on an alert, or leave it without one."""
    await _check_assignee(db, body.username)
    alert, host = await active_alert(db, alert_id)
    if alert.assigned_to != body.username:
        change_alert(db, alert, user, "assign", body.username)
        await audit.record(
            db, user.username, "alert.assign", alert.rule_key,
            {"alert_id": alert.id, "host_id": alert.host_id, "assigned_to": body.username}, request,
        )
        await db.commit()
        await hub.broadcast({"type": "alert", "host_id": alert.host_id})
    return alert_out(alert, host)


@router.post("/alerts/bulk")
async def bulk_alerts(
    body: AlertBulk, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    """Apply one action to many alerts in one transaction. Alerts it cannot apply to are named with the reason."""
    if body.action == "assign":
        await _check_assignee(db, body.username)
    alerts, hosts = await lock_alerts(db, body.ids)
    changed: list[int] = []
    skipped: list[dict[str, Any]] = []
    touched: set[str] = set()
    for alert_id in body.ids:
        alert = alerts.get(alert_id)
        reason = None
        if alert is None:
            reason = "missing"
        elif alert.status == "resolved":
            reason = "resolved"
        elif (body.action == "acknowledge" and alert.status == "acknowledged") or (
            body.action == "assign" and alert.assigned_to == body.username
        ):
            reason = "unchanged"
        if alert is None or reason:
            skipped.append({"id": alert_id, "reason": reason})
            continue
        change_alert(db, alert, user, body.action, body.username, body.resolution)
        changed.append(alert_id)
        touched.add(alert.host_id)

    await refresh_risk(db, [hosts[host_id] for host_id in sorted(touched)])
    details: dict[str, Any] = {"changed": changed, "skipped": len(skipped)}
    if body.action == "assign":
        details["assigned_to"] = body.username
    if body.action == "resolve" and body.resolution:
        details["resolution"] = body.resolution
    await audit.record(db, user.username, f"alert.bulk_{body.action}", f"{len(changed)} uyarı", details, request)
    await db.commit()
    for host_id in sorted(touched):
        await hub.broadcast({"type": "alert", "host_id": host_id})
    return {"changed": changed, "skipped": skipped}


# Maintenance --------------------------------------------------------------------------


async def _host(db: AsyncSession, host_id: str) -> Host:
    host = await db.get(Host, host_id)
    if not host:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Bilgisayar bulunamadı")
    return host


async def _lock_host(db: AsyncSession, host_id: str) -> Host:
    host = await db.scalar(select(Host).where(Host.id == host_id).with_for_update(key_share=True))
    if not host:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Bilgisayar bulunamadı")
    return host


def _maintenance_out(host: Host) -> dict[str, Any]:
    return {
        "host_id": host.id, "name": host.display_name or host.hostname, "until": host.maintenance_until,
        "reason": host.maintenance_reason or "", "by": host.maintenance_by,
    }


@router.put("/hosts/{host_id}/maintenance")
async def start_maintenance(
    host_id: str, body: MaintenanceStart, request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    """Raise no alerts for a host until the window ends. A window that is already open is replaced."""
    host = await _lock_host(db, host_id)
    host.maintenance_until = utcnow() + timedelta(hours=body.hours)
    host.maintenance_reason = body.reason.strip()
    host.maintenance_by = user.username
    hours = f"{body.hours:g}"
    db.add(Event(
        host_id=host.id, category="agent", severity="info", message=f"Bakım modu başlatıldı ({hours} saat)",
        details={"user": user.username, "reason": host.maintenance_reason, "until": host.maintenance_until.isoformat()},
    ))
    await audit.record(
        db, user.username, "maintenance.start", host.hostname,
        {"host_id": host.id, "hours": body.hours, "reason": host.maintenance_reason}, request,
    )
    await db.commit()
    mutes.invalidate()
    await hub.broadcast({"type": "host", "host_id": host.id})
    return _maintenance_out(host)


@router.delete("/hosts/{host_id}/maintenance", status_code=status.HTTP_204_NO_CONTENT)
async def end_maintenance(
    host_id: str, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> None:
    host = await _lock_host(db, host_id)
    if not in_maintenance(host):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Bu bilgisayar bakımda değil")
    host.maintenance_until = host.maintenance_reason = host.maintenance_by = None
    db.add(Event(
        host_id=host.id, category="agent", severity="info", message="Bakım modu bitirildi", details={"user": user.username},
    ))
    await audit.record(db, user.username, "maintenance.end", host.hostname, {"host_id": host.id}, request)
    await db.commit()
    mutes.invalidate()
    await hub.broadcast({"type": "host", "host_id": host.id})


@router.get("/fleet/maintenance")
async def fleet_maintenance(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """The hosts whose maintenance window is open, the one that ends first at the top."""
    hosts = await db.scalars(select(Host).where(Host.maintenance_until > utcnow()).order_by(Host.maintenance_until))
    return {"hosts": [_maintenance_out(host) for host in hosts]}


# Local accounts and agent health --------------------------------------------------------


async def _snapshot(db: AsyncSession, host_id: str, kind: str) -> tuple[Any, Any]:
    await _host(db, host_id)
    snapshot = await db.scalar(select(Snapshot).where(Snapshot.host_id == host_id, Snapshot.kind == kind))
    return (snapshot.ts, snapshot.payload) if snapshot else (None, None)


@router.get("/hosts/{host_id}/accounts")
async def host_accounts(host_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    ts, accounts = await _snapshot(db, host_id, "accounts")
    return {"ts": ts, "accounts": accounts}


@router.get("/fleet/accounts")
async def fleet_accounts(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Every local account of the fleet, on which hosts it exists and where it is an administrator."""
    rows = await db.execute(
        select(Snapshot.host_id, NAME, Snapshot.payload)
        .join(Host, Host.id == Snapshot.host_id).where(Snapshot.kind == "accounts")
    )
    total = await db.scalar(select(func.count()).select_from(Host))
    return respond.accounts_overview([tuple(row) for row in rows], total or 0)


@router.get("/hosts/{host_id}/agent-status")
async def host_agent_status(host_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    ts, agent_status = await _snapshot(db, host_id, "agent_status")
    return {"ts": ts, "status": agent_status}


@router.get("/fleet/agent-status")
async def fleet_agent_status(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """The state of the collectors and of the event queue, as every agent last reported it."""
    rows = await db.execute(
        select(Snapshot.host_id, NAME, Snapshot.ts, Snapshot.payload)
        .join(Host, Host.id == Snapshot.host_id).where(Snapshot.kind == "agent_status")
    )
    total = await db.scalar(select(func.count()).select_from(Host))
    return respond.agent_overview([tuple(row) for row in rows], total or 0)

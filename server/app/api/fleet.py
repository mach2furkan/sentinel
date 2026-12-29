from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import automation, fleet, insights
from ..db import get_db
from ..deps import get_current_user
from ..models import Alert, Event, Host, Mute, Snapshot, utcnow
from ..thresholds import get_thresholds

router = APIRouter(prefix="/api/fleet", tags=["fleet"], dependencies=[Depends(get_current_user)])

NAME = func.coalesce(func.nullif(Host.display_name, ""), Host.hostname)


async def load_snapshots(db: AsyncSession, *kinds: str) -> list[fleet.Snap]:
    rows = await db.execute(
        select(Snapshot.host_id, NAME, Snapshot.kind, Snapshot.payload, Snapshot.ts)
        .join(Host, Host.id == Snapshot.host_id)
        .where(Snapshot.kind.in_(kinds))
    )
    return [fleet.Snap(*row) for row in rows]


@router.get("/hunt")
async def hunt(q: str = Query(min_length=2, max_length=200), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Search the processes, connections, listening ports and autostart entries of every host."""
    return fleet.hunt(await load_snapshots(db, "processes", "connections", "security"), q)


@router.get("/exposure")
async def exposure(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """The ports the fleet accepts outside connections on."""
    return fleet.exposure(await load_snapshots(db, "connections"), await get_thresholds(db))


@router.get("/processes")
async def processes(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """The programs the fleet runs, by the number of hosts they run on."""
    return fleet.process_inventory(await load_snapshots(db, "processes"), await get_thresholds(db))


@router.get("/network")
async def network(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """The remote addresses the fleet is connected to and the hosts that share them."""
    return fleet.network_map(await load_snapshots(db, "connections"), await get_thresholds(db))


@router.get("/posture")
async def posture(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Hardening score of every host and the checks that fail most often."""
    rows = (await db.execute(select(Host.id, NAME, Host.last_metrics))).all()
    general = await get_thresholds(db)
    return fleet.fleet_posture(
        [(host_id, name) for host_id, name, _ in rows], await load_snapshots(db, "security", "connections"),
        {host_id: metrics for host_id, _, metrics in rows}, general, await automation.limits_by_host(db, general),
    )


@router.get("/risk-trend")
async def risk_trend(hours: int = Query(default=24, ge=1, le=24 * 14), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Fleet risk over time, replayed from the opening and closing times of the alerts."""
    end = utcnow()
    start = end - timedelta(hours=hours)
    rows = await db.execute(
        select(Alert.host_id, Alert.severity, Alert.first_seen, Alert.resolved_at)
        .where(Alert.first_seen <= end, or_(Alert.resolved_at.is_(None), Alert.resolved_at >= start))
    )
    hosts = await db.scalar(select(func.count()).select_from(Host)) or 0
    return {"hours": hours, "hosts": hosts, "points": fleet.risk_trend(list(rows), hosts, start, end)}


@router.get("/response")
async def response(days: int = Query(default=7, ge=1, le=90), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """How quickly the alerts of the period were acknowledged and closed."""
    now = utcnow()
    rows = await db.execute(
        select(Alert.severity, Alert.status, Alert.first_seen, Alert.acknowledged_at, Alert.resolved_at, Alert.resolved_by)
        .where(or_(Alert.first_seen >= now - timedelta(days=days), Alert.status != "resolved"))
    )
    return {"days": days, **fleet.response_metrics(list(rows), now)}


@router.get("/auth")
async def auth_watch(hours: int = Query(default=24, ge=1, le=24 * 14), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Sign-in failures and account changes the agents read from the operating system logs."""
    end = utcnow()
    start = end - timedelta(hours=hours)
    rows = await db.execute(
        select(Event.host_id, NAME.label("hostname"), Event.ts, Event.details)
        .join(Host, Host.id == Event.host_id)
        .where(Event.ts >= start, Event.ts <= end, Event.details["kind"].astext.in_(sorted(insights.AUTH_KINDS)))
        .order_by(Event.ts)
    )
    return {"hours": hours, **insights.auth_watch(list(rows), start, end)}


@router.get("/rule-activity")
async def rule_activity(days: int = Query(default=7, ge=1, le=90), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Which rules fired in the period and how their alerts ended: the figures rule tuning starts from."""
    now = utcnow()
    alerts = await db.execute(
        select(Alert.rule_key, Alert.host_id, Alert.status, Alert.count, Alert.first_seen, Alert.resolved_at,
               Alert.resolved_by)
        .where(Alert.first_seen >= now - timedelta(days=days))
    )
    mutes = await db.execute(select(Mute.host_id, Mute.rule_prefix, Mute.until).where(Mute.until > now))
    return {"days": days, **insights.rule_activity(list(alerts), list(mutes), now)}

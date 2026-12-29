from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, automation, insights, posture
from ..db import get_db
from ..deps import get_current_user, require_admin
from ..detection import SEVERITY_WEIGHT, risk_score
from ..history import history_cache
from ..hub import hub
from ..models import Alert, AlertNote, Event, Host, Snapshot, User, utcnow
from ..schemas import HostUpdate
from ..serializers import host_detail, host_summary
from ..thresholds import get_thresholds

router = APIRouter(prefix="/api/hosts", tags=["hosts"], dependencies=[Depends(get_current_user)])

MAX_POINTS = 240

METRICS_SQL = text("""
    SELECT date_bin(make_interval(secs => CAST(:bucket AS double precision)), ts, TIMESTAMPTZ '2000-01-01') AS t,
           avg(nullif(cpu, -1)) AS cpu, avg(nullif(mem, -1)) AS mem, avg(swap) AS swap, max(disk) AS disk,
           avg(nullif(disk_read_rate, -1)) AS disk_read_rate, avg(nullif(disk_write_rate, -1)) AS disk_write_rate,
           avg(nullif(net_sent_rate, -1)) AS net_sent_rate, avg(nullif(net_recv_rate, -1)) AS net_recv_rate,
           avg(temperature) AS temperature, avg(gpu) AS gpu,
           CAST(avg(process_count) AS double precision) AS process_count,
           CAST(avg(connection_count) AS double precision) AS connection_count
    FROM metric_samples
    WHERE host_id = :host_id AND ts >= :since
    GROUP BY 1 ORDER BY 1
""")


async def _open_alert_counts(db: AsyncSession) -> dict[str, int]:
    rows = await db.execute(
        select(Alert.host_id, func.count()).where(Alert.status == "open").group_by(Alert.host_id)
    )
    return {host_id: count for host_id, count in rows}


async def _get_host(db: AsyncSession, host_id: str) -> Host:
    host = await db.get(Host, host_id)
    if not host:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Bilgisayar bulunamadı")
    return host


@router.get("")
async def list_hosts(db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    counts = await _open_alert_counts(db)
    hosts = await db.scalars(select(Host).order_by(func.lower(Host.hostname)))
    return [host_summary(host, counts.get(host.id, 0)) for host in hosts]


@router.get("/{host_id}")
async def get_host(host_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    host = await _get_host(db, host_id)
    counts = await _open_alert_counts(db)
    return host_detail(host, counts.get(host.id, 0))


@router.patch("/{host_id}")
async def update_host(
    host_id: str,
    body: HostUpdate,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    host = await _get_host(db, host_id)
    if body.display_name is not None:
        host.display_name = body.display_name.strip()
    if body.description is not None:
        host.description = body.description.strip()
    await audit.record(db, user.username, "host.update", host.hostname, body.model_dump(exclude_none=True), request)
    await db.commit()
    await hub.broadcast({"type": "host", "host_id": host.id})
    return host_detail(host)


@router.delete("/{host_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_host(
    host_id: str, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> None:
    # Locked before the audit chain, the order every other change of a host follows.
    host = await db.get(Host, host_id, with_for_update=True)
    if not host:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Bilgisayar bulunamadı")
    await audit.record(db, user.username, "host.delete", host.hostname, {"host_id": host.id}, request)
    await db.delete(host)
    await db.commit()
    history_cache.discard(host_id)
    automation.invalidate()
    await hub.broadcast({"type": "host", "host_id": host_id})


@router.get("/{host_id}/risk")
async def host_risk(host_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """How the risk score of a host is composed: the weight each active alert contributes."""
    await _get_host(db, host_id)
    alerts = list(await db.scalars(
        select(Alert).where(Alert.host_id == host_id, Alert.status.in_(("open", "acknowledged")))
    ))
    def weight(alert: Alert) -> int:
        return SEVERITY_WEIGHT.get(alert.severity, 0)

    items = [
        {"alert_id": a.id, "rule_key": a.rule_key, "title": a.title, "severity": a.severity, "status": a.status,
         "weight": weight(a)}
        for a in sorted(alerts, key=weight, reverse=True)
    ]
    total = sum(weight(a) for a in alerts)
    return {"score": risk_score(a.severity for a in alerts), "uncapped": total, "capped": total > 100,
            "weights": {k: v for k, v in SEVERITY_WEIGHT.items() if v}, "items": items}


@router.get("/{host_id}/metrics")
async def host_metrics(
    host_id: str,
    minutes: int = Query(default=60, ge=5, le=60 * 24 * 30),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    await _get_host(db, host_id)
    bucket = max(5, round(minutes * 60 / MAX_POINTS))
    rows = await db.execute(
        METRICS_SQL, {"bucket": bucket, "host_id": host_id, "since": utcnow() - timedelta(minutes=minutes)}
    )
    return {"bucket_seconds": bucket, "points": [dict(row._mapping) for row in rows]}


@router.get("/{host_id}/timeline")
async def host_timeline(
    host_id: str, hours: int = Query(default=24, ge=1, le=24 * 14), db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Everything recorded about the host in one chronological list: alerts, what was done to them, events."""
    await _get_host(db, host_id)
    end = utcnow()
    start = end - timedelta(hours=hours)
    alerts = list(await db.scalars(
        select(Alert).where(Alert.host_id == host_id, Alert.first_seen <= end,
                            or_(Alert.resolved_at.is_(None), Alert.resolved_at >= start, Alert.first_seen >= start))
    ))
    notes = await db.scalars(
        select(AlertNote).join(Alert, Alert.id == AlertNote.alert_id)
        .where(Alert.host_id == host_id, AlertNote.ts >= start, AlertNote.ts <= end)
    )
    events = await db.execute(
        select(Event.ts, Event.category, Event.severity, Event.message)
        .where(Event.host_id == host_id, Event.ts >= start, Event.ts <= end, Event.category != "alert",
               Event.severity != "info")
        .order_by(Event.ts.desc()).limit(2000)
    )
    return {"hours": hours, **insights.timeline(alerts, list(notes), list(events), start, end)}


async def _snapshot(db: AsyncSession, host_id: str, kind: str) -> dict[str, Any]:
    await _get_host(db, host_id)
    snapshot = await db.scalar(select(Snapshot).where(Snapshot.host_id == host_id, Snapshot.kind == kind))
    if not snapshot:
        return {"ts": None, "data": None}
    return {"ts": snapshot.ts, "data": snapshot.payload}


@router.get("/{host_id}/posture")
async def host_posture(host_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Hardening score of a host: the checks of the security baseline and their outcome."""
    host = await _get_host(db, host_id)
    rows = await db.execute(
        select(Snapshot.kind, Snapshot.payload).where(Snapshot.host_id == host_id, Snapshot.kind.in_(("security", "connections")))
    )
    snapshots = dict(rows.all())
    return posture.evaluate(snapshots.get("security"), snapshots.get("connections"), host.last_metrics,
                            await automation.host_thresholds(db, host_id, await get_thresholds(db)))


@router.get("/{host_id}/processes")
async def host_processes(host_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    return await _snapshot(db, host_id, "processes")


@router.get("/{host_id}/connections")
async def host_connections(host_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    return await _snapshot(db, host_id, "connections")


@router.get("/{host_id}/security")
async def host_security(host_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    return await _snapshot(db, host_id, "security")

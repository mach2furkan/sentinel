"""Live and operational views: recent readings, availability, capacity, process history, drift, sign-ins, search."""

from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import delete, func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, ops
from ..config import get_settings
from ..db import get_db
from ..deps import get_current_user, require_admin
from ..hub import hub
from ..models import Alert, Baseline, Host, Snapshot, User, utcnow
from ..rules import RULES
from ..thresholds import get_thresholds

router = APIRouter(prefix="/api", tags=["operations"], dependencies=[Depends(get_current_user)])

NAME = func.coalesce(func.nullif(Host.display_name, ""), Host.hostname)
RECENT_POINTS = 60
SEARCH_LIMIT = 8
ORIGIN = "TIMESTAMPTZ '2000-01-01'"

RECENT_SQL = text(f"""
    SELECT host_id, date_bin(make_interval(secs => CAST(:bucket AS double precision)), ts, {ORIGIN}) AS t,
           avg(nullif(cpu, -1)) AS cpu, avg(nullif(mem, -1)) AS mem,
           avg(nullif(net_recv_rate, -1)) AS recv, avg(nullif(net_sent_rate, -1)) AS sent
      FROM metric_samples
     WHERE ts >= :since
     GROUP BY 1, 2 ORDER BY 1, 2
""")

EVENT_RATE_SQL = text(f"""
    SELECT date_bin(INTERVAL '1 minute', ts, {ORIGIN}) AS t, severity, count(*) AS n
      FROM events
     WHERE ts >= :since AND ts <= :until
     GROUP BY 1, 2
""")

# A slot counts once however many reports fall into it.
AVAILABILITY_SQL = text("""
    WITH slots AS (
        SELECT DISTINCT host_id,
               CAST(floor(extract(epoch FROM ts - :start) / CAST(:slot AS double precision)) AS integer) AS slot
          FROM metric_samples
         WHERE ts >= :start AND ts < :end
    )
    SELECT host_id, slot / CAST(:per AS integer) AS bucket, count(*) AS n FROM slots GROUP BY 1, 2
""")

# Time is measured from the start of the window: the fit then works with small numbers.
CAPACITY_SQL = text("""
    SELECT host_id, count(*) AS samples,
           CAST(extract(epoch FROM max(ts) - min(ts)) AS double precision) AS span_seconds,
           regr_slope(disk, x) AS disk_slope, regr_r2(disk, x) AS disk_r2,
           regr_slope(mem, x) AS mem_slope, regr_r2(mem, x) AS mem_r2
      FROM (
        SELECT host_id, ts, disk, nullif(mem, -1) AS mem,
               CAST(extract(epoch FROM ts - :start) AS double precision) AS x
          FROM metric_samples
         WHERE ts >= :start
      ) samples
     GROUP BY host_id
""")

PROCESS_HISTORY_SQL = text(f"""
    SELECT date_bin(make_interval(secs => CAST(:bucket AS double precision)), ts, {ORIGIN}) AS t,
           name, max(cpu) AS cpu, max(mem) AS mem
      FROM process_samples
     WHERE host_id = :host_id AND ts >= :since
     GROUP BY 1, 2 ORDER BY 1
""")


async def _host(db: AsyncSession, host_id: str) -> Host:
    host = await db.get(Host, host_id)
    if not host:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Bilgisayar bulunamadı")
    return host


def _like(term: str) -> str:
    escaped = term.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


# Live views -------------------------------------------------------------------


@router.get("/fleet/recent")
async def recent(minutes: int = Query(default=10, ge=1, le=60), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """The last minutes of every host. Live views start from this and continue with the pushed readings."""
    bucket = max(5, round(minutes * 60 / RECENT_POINTS))
    now = utcnow()
    rows = await db.execute(RECENT_SQL, {"bucket": bucket, "since": now - timedelta(minutes=minutes)})
    series: dict[str, list[dict[str, Any]]] = {}
    for host_id, t, cpu, mem, recv, sent in rows:
        series.setdefault(host_id, []).append({"t": t, "cpu": cpu, "mem": mem, "recv": recv, "sent": sent})
    return {"minutes": minutes, "bucket_seconds": bucket, "generated_at": now, "hosts": series}


@router.get("/fleet/event-rate")
async def event_rate(minutes: int = Query(default=30, ge=5, le=180), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Events stored per minute, and how many of them were of high or critical severity."""
    until = utcnow()
    start = until.replace(second=0, microsecond=0) - timedelta(minutes=minutes)
    rows = await db.execute(EVENT_RATE_SQL, {"since": start, "until": until})
    return {"minutes": minutes, "points": ops.event_rate([tuple(row) for row in rows], start, minutes)}


# Availability and capacity ------------------------------------------------------


@router.get("/fleet/availability")
async def availability(hours: int = Query(default=24, ge=1, le=24 * 14), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """How much of the period each host was reporting, in the server's own terms of being online."""
    end = utcnow()
    slot = get_settings().offline_after_seconds
    start, per_bucket = ops.availability_window(end, hours, slot)
    rows = await db.execute(AVAILABILITY_SQL, {"start": start, "end": end, "slot": slot, "per": per_bucket})
    hosts = (await db.execute(select(Host.id, NAME, Host.enrolled_at))).all()
    counts = {(host_id, bucket): n for host_id, bucket, n in rows}
    return {
        "hours": hours, "generated_at": end,
        **ops.availability([tuple(host) for host in hosts], counts, start, slot, per_bucket),
    }


@router.get("/fleet/capacity")
async def capacity(days: int = Query(default=7, ge=1, le=30), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Where disk and memory use is heading on every host."""
    now = utcnow()
    stats = await db.execute(CAPACITY_SQL, {"start": now - timedelta(days=days)})
    hosts = (await db.execute(select(Host.id, NAME, Host.last_metrics))).all()
    thresholds = await get_thresholds(db)
    return {
        "days": days, "generated_at": now,
        "disk_limit": thresholds["disk_percent"], "memory_limit": thresholds["memory_percent"],
        "hosts": ops.capacity([tuple(host) for host in hosts], {row.host_id: dict(row._mapping) for row in stats}, thresholds),
    }


# Process history ------------------------------------------------------------------


@router.get("/hosts/{host_id}/process-history")
async def process_history(
    host_id: str,
    minutes: int = Query(default=60, ge=10, le=60 * 24 * 14),
    metric: str = Query(default="cpu", pattern="^(cpu|mem)$"),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Which programs led the host in processor or memory use over the period."""
    await _host(db, host_id)
    bucket = max(ops.SAMPLE_EVERY_SECONDS, round(minutes * 60 / RECENT_POINTS))
    rows = await db.execute(
        PROCESS_HISTORY_SQL, {"bucket": bucket, "host_id": host_id, "since": utcnow() - timedelta(minutes=minutes)}
    )
    return {"minutes": minutes, "bucket_seconds": bucket, **ops.process_history([tuple(row) for row in rows], metric)}


# Baseline drift ---------------------------------------------------------------------

BASELINE_KINDS = ("processes", "connections", "security")


async def _state(db: AsyncSession, host_id: str) -> dict[str, Any]:
    rows = await db.execute(
        select(Snapshot.kind, Snapshot.payload, Snapshot.ts)
        .where(Snapshot.host_id == host_id, Snapshot.kind.in_(BASELINE_KINDS))
    )
    return {kind: (payload, ts) for kind, payload, ts in rows}


def _drift(baseline: Baseline, state: dict[str, Any]) -> dict[str, Any]:
    def payload(kind: str) -> Any:
        return state[kind][0] if kind in state else None

    return ops.drift(baseline.payload, payload("processes"), payload("connections"), payload("security"))


@router.get("/hosts/{host_id}/drift")
async def host_drift(host_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """What the host reports now that its recorded baseline does not hold."""
    await _host(db, host_id)
    baseline = await db.get(Baseline, host_id)
    state = await _state(db, host_id)
    reported_at = max((ts for _, ts in state.values()), default=None)
    if baseline is None:
        return {"baseline": None, "reported_at": reported_at, "drift": None}
    return {
        "baseline": {"ts": baseline.ts, "created_by": baseline.created_by,
                     "counts": {key: len(value) for key, value in baseline.payload.items()}},
        "reported_at": reported_at,
        "drift": _drift(baseline, state),
    }


@router.put("/hosts/{host_id}/baseline")
async def save_baseline(
    host_id: str, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    """Record what the host reports right now as its normal state."""
    host = await _host(db, host_id)
    state = await _state(db, host_id)
    if not state:
        raise HTTPException(status.HTTP_409_CONFLICT, "Bilgisayar henüz süreç, bağlantı veya güvenlik verisi göndermedi")
    payload = ops.make_baseline(*(state[kind][0] if kind in state else None for kind in BASELINE_KINDS))
    baseline = await db.get(Baseline, host_id)
    if baseline is None:
        baseline = Baseline(host_id=host_id, payload=payload)
        db.add(baseline)
    baseline.payload = payload
    baseline.ts = utcnow()
    baseline.created_by = user.username
    counts = {key: len(value) for key, value in payload.items()}
    await audit.record(db, user.username, "baseline.save", host.hostname, counts, request)
    await db.commit()
    await hub.broadcast({"type": "host", "host_id": host_id})
    return {"ts": baseline.ts, "created_by": baseline.created_by, "counts": counts}


@router.delete("/hosts/{host_id}/baseline", status_code=status.HTTP_204_NO_CONTENT)
async def delete_baseline(
    host_id: str, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> None:
    host = await _host(db, host_id)
    removed = await db.execute(delete(Baseline).where(Baseline.host_id == host_id))
    if not removed.rowcount:  # type: ignore[attr-defined]
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Bu bilgisayar için kayıtlı temel durum yok")
    await audit.record(db, user.username, "baseline.delete", host.hostname, None, request)
    await db.commit()
    await hub.broadcast({"type": "host", "host_id": host_id})


@router.get("/fleet/drift")
async def fleet_drift(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Every host against its baseline: how many differences, and which hosts have no baseline yet."""
    hosts = (await db.execute(select(Host.id, NAME).order_by(func.lower(NAME)))).all()
    baselines = {b.host_id: b for b in await db.scalars(select(Baseline))}
    states: dict[str, dict[str, Any]] = {}
    rows = await db.execute(
        select(Snapshot.host_id, Snapshot.kind, Snapshot.payload, Snapshot.ts)
        .where(Snapshot.kind.in_(BASELINE_KINDS), Snapshot.host_id.in_(list(baselines)))
    )
    for host_id, kind, payload, ts in rows:
        states.setdefault(host_id, {})[kind] = (payload, ts)
    items = []
    for host_id, name in hosts:
        baseline = baselines.get(host_id)
        item: dict[str, Any] = {"host_id": host_id, "name": name, "baseline_ts": None, "created_by": None,
                                "total": None, "counts": None}
        if baseline is not None:
            result = _drift(baseline, states.get(host_id, {}))
            item.update(
                baseline_ts=baseline.ts, created_by=baseline.created_by, total=result["total"],
                counts={key: len(value) for key, value in result.items() if isinstance(value, list)},
            )
        items.append(item)
    items.sort(key=lambda item: (item["total"] is None, -(item["total"] or 0), item["name"].lower()))
    return {
        "hosts": items,
        "with_baseline": len(baselines),
        "drifted": sum(1 for item in items if item["total"]),
    }


# Signed-in users ----------------------------------------------------------------------


@router.get("/fleet/sessions")
async def fleet_sessions(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Who is signed in on which host, from the latest report of each."""
    rows = await db.execute(
        select(Snapshot.host_id, NAME, Snapshot.ts, Snapshot.payload)
        .join(Host, Host.id == Snapshot.host_id).where(Snapshot.kind == "sessions")
    )
    return ops.sessions_overview([tuple(row) for row in rows])


@router.get("/hosts/{host_id}/sessions")
async def host_sessions(host_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    await _host(db, host_id)
    snapshot = await db.scalar(select(Snapshot).where(Snapshot.host_id == host_id, Snapshot.kind == "sessions"))
    if snapshot is None:
        return {"ts": None, "sessions": None}
    return {"ts": snapshot.ts, "sessions": [{**s, "remote": ops.is_remote(s)} for s in snapshot.payload]}


# Search ---------------------------------------------------------------------------------


@router.get("/search")
async def search(q: str = Query(min_length=2, max_length=100), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Hosts, active alerts and rules that match a term: what the quick search of the panel lists."""
    pattern = _like(q)

    def matches(*columns: Any) -> Any:
        return or_(*(column.ilike(pattern, escape="\\") for column in columns))

    hosts = await db.execute(
        select(Host.id, NAME, Host.ip_address, Host.os_name)
        .where(matches(Host.hostname, Host.display_name, Host.ip_address, Host.os_name, Host.description))
        .order_by(func.lower(NAME)).limit(SEARCH_LIMIT)
    )
    alerts = await db.execute(
        select(Alert.id, Alert.title, Alert.severity, Alert.host_id, NAME)
        .join(Host, Host.id == Alert.host_id)
        .where(Alert.status.in_(("open", "acknowledged")), matches(Alert.title, Alert.rule_key, Alert.description))
        .order_by(Alert.last_seen.desc()).limit(SEARCH_LIMIT)
    )
    term = q.strip().casefold()
    rules = [rule for rule in RULES if term in rule.key.casefold() or term in rule.title.casefold()][:SEARCH_LIMIT]
    return {
        "hosts": [{"id": host_id, "name": name, "ip_address": ip, "os_name": os_name} for host_id, name, ip, os_name in hosts],
        "alerts": [
            {"id": alert_id, "title": title, "severity": severity, "host_id": host_id, "hostname": name}
            for alert_id, title, severity, host_id, name in alerts
        ],
        "rules": [{"key": rule.key, "title": rule.title, "severity": rule.severity} for rule in rules],
    }

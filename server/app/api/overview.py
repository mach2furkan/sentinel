from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from .. import sanitize
from ..db import get_db
from ..deps import get_current_user
from ..models import Alert, Event, Host, utcnow
from ..serializers import alert_out, host_status, host_summary
from .alerts import SEVERITY_ORDER

router = APIRouter(prefix="/api/overview", tags=["overview"], dependencies=[Depends(get_current_user)])

FLEET_SQL = text("""
    SELECT date_bin(INTERVAL '1 minute', ts, TIMESTAMPTZ '2000-01-01') AS t,
           avg(nullif(cpu, -1)) AS cpu, avg(nullif(mem, -1)) AS mem
    FROM metric_samples WHERE ts >= :since
    GROUP BY 1 ORDER BY 1
""")

EVENTS_SQL = text("""
    SELECT date_trunc('hour', ts) AS t, count(*) AS count
    FROM events WHERE ts >= :since
    GROUP BY 1 ORDER BY 1
""")


@router.get("")
async def overview(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    now = utcnow()
    hosts = list(await db.scalars(select(Host)))
    online = [host for host in hosts if host_status(host) == "online"]

    severity_rows = await db.execute(
        select(Alert.severity, func.count())
        .where(Alert.status.in_(("open", "acknowledged")))
        .group_by(Alert.severity)
    )
    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_severity.update({severity: count for severity, count in severity_rows})

    category_rows = await db.execute(
        select(Alert.category, func.count())
        .where(Alert.status.in_(("open", "acknowledged")))
        .group_by(Alert.category)
        .order_by(func.count().desc())
    )

    open_counts = dict((await db.execute(
        select(Alert.host_id, func.count()).where(Alert.status == "open").group_by(Alert.host_id)
    )).all())

    recent = await db.execute(
        select(Alert, Host)
        .join(Host, Host.id == Alert.host_id)
        .where(Alert.status.in_(("open", "acknowledged")))
        .order_by(SEVERITY_ORDER, Alert.last_seen.desc())
        .limit(8)
    )

    fleet = await db.execute(FLEET_SQL, {"since": now - timedelta(hours=1)})
    events = await db.execute(EVENTS_SQL, {"since": now - timedelta(hours=24)})
    events_24h = await db.scalar(
        select(func.count()).select_from(Event).where(Event.ts >= now - timedelta(hours=24))
    )

    def average(key: str) -> float | None:
        readings = [sanitize.optional_number((host.last_metrics or {}).get(key)) for host in online]
        values = [value for value in readings if value is not None]
        return round(sum(values) / len(values), 1) if values else None

    return {
        "hosts": {"total": len(hosts), "online": len(online), "offline": len(hosts) - len(online)},
        "alerts": {"total": sum(by_severity.values()), "by_severity": by_severity,
                   "by_category": [{"category": c, "count": n} for c, n in category_rows]},
        "events_24h": events_24h or 0,
        "avg_cpu": average("cpu_percent"),
        "avg_mem": average("mem_percent"),
        "fleet": [dict(row._mapping) for row in fleet],
        "events_by_hour": [dict(row._mapping) for row in events],
        "top_risk": [
            host_summary(host, open_counts.get(host.id, 0))
            for host in sorted(hosts, key=lambda h: h.risk_score, reverse=True)[:6]
        ],
        "recent_alerts": [alert_out(alert, host) for alert, host in recent],
    }

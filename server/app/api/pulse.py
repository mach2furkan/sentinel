"""Fleet telemetry statistics computed from persisted samples in PostgreSQL."""

from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_db
from ..deps import get_current_user
from ..models import utcnow

router = APIRouter(prefix="/api/pulse", tags=["fleet"], dependencies=[Depends(get_current_user)])

# Keep the window inside the subquery so hosts without samples remain visible.
_STATS = text("""
    WITH samples AS (
        SELECT host_id, ts, cpu, mem, disk_read_rate, disk_write_rate, net_sent_rate, net_recv_rate,
               EXTRACT(EPOCH FROM ts - lag(ts) OVER (PARTITION BY host_id ORDER BY ts)) AS gap
          FROM metric_samples
         WHERE ts BETWEEN :start AND :end
    )
    SELECT h.id AS host_id, coalesce(nullif(h.display_name, ''), h.hostname) AS name,
           count(s.ts) AS samples, max(s.ts) AS last_ts,
           percentile_cont(0.95) WITHIN GROUP (ORDER BY nullif(cpu, -1)) AS cpu_p95,
           percentile_cont(0.95) WITHIN GROUP (ORDER BY nullif(mem, -1)) AS mem_p95,
           max(nullif(disk_read_rate, -1)) AS read_peak, max(nullif(disk_write_rate, -1)) AS write_peak,
           max(nullif(net_sent_rate, -1)) AS sent_peak, max(nullif(net_recv_rate, -1)) AS recv_peak,
           cast(max(gap) AS double precision) AS max_gap_s, count(*) FILTER (WHERE gap > 60) AS gaps
      FROM hosts h LEFT JOIN samples s ON s.host_id = h.id
     GROUP BY h.id
     ORDER BY name, h.id
""")


@router.get("")
async def pulse(hours: int = Query(default=1, ge=1, le=24), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Count only completed gaps between consecutive observations inside the window."""
    end = utcnow()
    result = await db.execute(_STATS, {"start": end - timedelta(hours=hours), "end": end})
    return {"hours": hours, "generated_at": end, "hosts": [dict(row) for row in result.mappings()]}

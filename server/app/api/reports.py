import csv
import io
from datetime import datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_db
from ..deps import get_current_user
from ..models import Alert, Event, Host, User, utcnow
from ..rules import find_rule, mitre_for
from .alerts import alert_filters
from .events import event_filters

router = APIRouter(prefix="/api/reports", tags=["reports"], dependencies=[Depends(get_current_user)])

EXPORT_LIMIT = 50_000

SUMMARY_SQL = text("""
    SELECT h.id AS host_id,
           coalesce(nullif(h.display_name, ''), h.hostname) AS hostname,
           h.os_name, h.risk_score,
           m.avg_cpu, m.max_cpu, m.avg_mem, m.max_mem, m.max_disk, m.samples,
           coalesce(a.total, 0) AS alerts_total,
           coalesce(a.critical, 0) AS alerts_critical,
           coalesce(a.high, 0) AS alerts_high,
           coalesce(a.medium, 0) AS alerts_medium,
           coalesce(a.low, 0) AS alerts_low,
           coalesce(e.total, 0) AS events_total
    FROM hosts h
    LEFT JOIN (
        SELECT host_id, avg(nullif(cpu, -1)) AS avg_cpu, max(nullif(cpu, -1)) AS max_cpu, avg(nullif(mem, -1)) AS avg_mem,
               max(nullif(mem, -1)) AS max_mem, max(disk) AS max_disk, count(*) AS samples
        FROM metric_samples WHERE ts >= :since GROUP BY host_id
    ) m ON m.host_id = h.id
    LEFT JOIN (
        SELECT host_id, count(*) AS total,
               count(*) FILTER (WHERE severity = 'critical') AS critical,
               count(*) FILTER (WHERE severity = 'high') AS high,
               count(*) FILTER (WHERE severity = 'medium') AS medium,
               count(*) FILTER (WHERE severity = 'low') AS low
        FROM alerts WHERE first_seen >= :since GROUP BY host_id
    ) a ON a.host_id = h.id
    LEFT JOIN (
        SELECT host_id, count(*) AS total FROM events WHERE ts >= :since GROUP BY host_id
    ) e ON e.host_id = h.id
    ORDER BY h.risk_score DESC, hostname
""")


def _cell(value: Any) -> Any:
    """Text a spreadsheet would run as a formula is marked as text. Agents report names an attacker can choose."""
    return "'" + value if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")) else value


def csv_response(filename: str, header: list[str], rows: list[list[Any]]) -> Response:
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=";")
    writer.writerow(header)
    writer.writerows([_cell(value) for value in row] for row in rows)
    # The BOM makes spreadsheet applications read Turkish characters correctly.
    return Response(
        content=("﻿" + buffer.getvalue()).encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _stamp(value: datetime | None) -> str:
    return value.astimezone().strftime("%Y-%m-%d %H:%M:%S") if value else ""


@router.get("/summary")
async def summary(days: int = Query(default=7, ge=1, le=90), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    since = utcnow() - timedelta(days=days)
    rows = await db.execute(SUMMARY_SQL, {"since": since})
    categories = await db.execute(
        select(Alert.category, func.count()).where(Alert.first_seen >= since)
        .group_by(Alert.category).order_by(func.count().desc())
    )
    family = func.split_part(Alert.rule_key, ":", 1)
    rule_rows = await db.execute(
        select(family, func.count(), func.count(func.distinct(Alert.host_id)), func.coalesce(func.sum(Alert.count), 0))
        .where(Alert.first_seen >= since).group_by(family).order_by(func.count().desc()).limit(10)
    )
    top_rules = []
    for key, alerts, hosts, occurrences in rule_rows:
        rule = find_rule(key)
        top_rules.append({
            "rule_key": key, "title": rule.title if rule else key, "category": rule.category if rule else None,
            "alerts": alerts, "hosts": hosts, "occurrences": int(occurrences), "mitre": mitre_for(key),
        })
    return {
        "top_rules": top_rules,
        "days": days,
        "since": since,
        "generated_at": utcnow(),
        "hosts": [dict(row._mapping) for row in rows],
        "alerts_by_category": [{"category": c, "count": n} for c, n in categories],
    }


@router.get("/events.csv")
async def export_events(
    host_id: str | None = None,
    category: str | None = None,
    severity: str | None = None,
    q: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    kind: str | None = Query(default=None, max_length=64),
    user: str | None = Query(default=None, max_length=128),
    address: str | None = Query(default=None, max_length=64),
    db: AsyncSession = Depends(get_db),
) -> Response:
    rows = await db.execute(
        select(Event, func.coalesce(func.nullif(Host.display_name, ""), Host.hostname))
        .join(Host, Host.id == Event.host_id)
        .where(*event_filters(host_id, category, severity, q, since, until, kind=kind, user=user, address=address))
        .order_by(Event.ts.desc())
        .limit(EXPORT_LIMIT)
    )
    return csv_response(
        "sentinel-olaylar.csv",
        ["Zaman", "Bilgisayar", "Kategori", "Önem", "Mesaj"],
        [[_stamp(e.ts), hostname, e.category, e.severity, e.message] for e, hostname in rows],
    )


@router.get("/alerts.csv")
async def export_alerts(
    status_: str | None = Query(default=None, alias="status"),
    severity: str | None = None,
    category: str | None = None,
    host_id: str | None = None,
    assignee: str | None = Query(default=None, max_length=64),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Response:
    rows = await db.execute(
        select(Alert, func.coalesce(func.nullif(Host.display_name, ""), Host.hostname))
        .join(Host, Host.id == Alert.host_id)
        .where(*alert_filters(status_, severity, category, host_id, assignee, user.username))
        .order_by(Alert.last_seen.desc())
        .limit(EXPORT_LIMIT)
    )
    return csv_response(
        "sentinel-uyarilar.csv",
        ["İlk Görülme", "Son Görülme", "Bilgisayar", "Kategori", "Önem", "Durum", "Başlık", "Açıklama", "Tekrar"],
        [
            [_stamp(a.first_seen), _stamp(a.last_seen), hostname, a.category, a.severity, a.status,
             a.title, a.description, a.count]
            for a, hostname in rows
        ],
    )

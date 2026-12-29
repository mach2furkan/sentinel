from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_db
from ..deps import get_current_user
from ..models import Event, Host
from ..serializers import event_out

router = APIRouter(prefix="/api/events", tags=["events"], dependencies=[Depends(get_current_user)])


def event_filters(
    host_id: str | None,
    category: str | None,
    severity: str | None,
    q: str | None,
    since: datetime | None,
    until: datetime | None,
    kind: str | None = None,
    user: str | None = None,
    address: str | None = None,
) -> list[Any]:
    conditions: list[Any] = []
    if host_id:
        conditions.append(Event.host_id == host_id)
    if category:
        conditions.append(Event.category == category)
    if severity:
        conditions.append(Event.severity == severity)
    if q and q.strip():
        escaped = q.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        conditions.append(Event.message.ilike(f"%{escaped}%", escape="\\"))
    if since:
        conditions.append(Event.ts >= since)
    if until:
        conditions.append(Event.ts <= until)
    # Detail fields: the record kind the collector gave, the account a record is about, and a source address.
    if kind and kind.strip():
        conditions.append(Event.details["kind"].astext == kind.strip())
    if user and user.strip():
        conditions.append(func.lower(Event.details["user"].astext) == user.strip().lower())
    if address and address.strip():
        value = address.strip()
        conditions.append(or_(
            Event.details["address"].astext == value,
            Event.details["origin"].astext == value,
            Event.details["ip"].astext == value,
        ))
    return conditions


@router.get("")
async def list_events(
    host_id: str | None = None,
    category: str | None = None,
    severity: str | None = None,
    q: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    kind: str | None = Query(default=None, max_length=64),
    user: str | None = Query(default=None, max_length=128),
    address: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    conditions = event_filters(host_id, category, severity, q, since, until, kind=kind, user=user, address=address)
    total = await db.scalar(select(func.count()).select_from(Event).where(*conditions))
    rows = await db.execute(
        select(Event, func.coalesce(func.nullif(Host.display_name, ""), Host.hostname))
        .join(Host, Host.id == Event.host_id)
        .where(*conditions)
        .order_by(Event.ts.desc(), Event.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return {"total": total or 0, "items": [event_out(event, hostname) for event, hostname in rows]}

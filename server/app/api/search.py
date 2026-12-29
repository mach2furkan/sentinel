"""Ranked search over the event records, similar records and message patterns.

The records are indexed in memory (textsearch.TextIndex): the newest INDEX_LIMIT records that pass the filters. The index
is kept until a newer record arrives, so several searches over the same records cost one indexing.
"""

import asyncio
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import logpatterns
from ..db import get_db
from ..deps import get_current_user
from ..models import Event, Host, utcnow
from ..serializers import event_out
from ..textsearch import TextIndex
from .events import event_filters

router = APIRouter(prefix="/api/events", tags=["events"], dependencies=[Depends(get_current_user)])

INDEX_LIMIT = 20_000
KEPT_INDEXES = 4
# The window of a search moves with the clock, so an index is not kept for long even when no record arrives.
KEPT_SECONDS = 60
DETAIL_FIELDS = ("kind", "user", "address", "origin", "ip", "service", "path", "command", "provider", "unit", "group", "member", "name")
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(slots=True)
class Record:
    """What the index needs of an event."""

    id: int
    host_id: str
    ts: datetime
    severity: str
    message: str
    text: str


@dataclass(slots=True)
class Corpus:
    records: list[Record]
    # Records with the same text are one document: a message repeated a thousand times is one answer, not a thousand.
    documents: list[list[Record]]
    index: TextIndex
    built: float


_kept: dict[tuple[Any, ...], Corpus] = {}
_building = asyncio.Lock()


def record_text(message: str, details: dict | None) -> str:
    values = [str(details[key]) for key in DETAIL_FIELDS if isinstance(details.get(key), str | int)] if details else []
    return " ".join([message, *(value for value in values if value not in message)])


def _build(rows: Sequence[Any]) -> Corpus:
    records = [Record(row.id, row.host_id, row.ts, row.severity, row.message, record_text(row.message, row.details)) for row in rows]
    same: dict[str, list[Record]] = {}
    for record in records:
        same.setdefault(record.text, []).append(record)
    documents = list(same.values())
    return Corpus(records, documents, TextIndex([group[0].text for group in documents]), time.monotonic())


async def corpus(db: AsyncSession, hours: int, host_id: str | None, category: str | None, severity: str | None) -> Corpus:
    """The indexed records of a filter, newest first."""
    since = utcnow() - timedelta(hours=hours) if hours else None
    async with _building:
        newest = await db.scalar(select(func.max(Event.id)))
        key = (newest, hours, host_id, category, severity)
        found = _kept.get(key)
        if found and time.monotonic() - found.built < KEPT_SECONDS:
            return found
        rows = (await db.execute(
            select(Event.id, Event.host_id, Event.ts, Event.severity, Event.message, Event.details)
            .where(*event_filters(host_id, category, severity, None, since, None))
            .order_by(Event.ts.desc(), Event.id.desc()).limit(INDEX_LIMIT)
        )).all()
        # Indexing is pure computation; in a thread it does not hold up the reports of the agents.
        built = await asyncio.to_thread(_build, rows)
        _kept.pop(key, None)
        _kept[key] = built
        while len(_kept) > KEPT_INDEXES:
            _kept.pop(next(iter(_kept)))
        return built


async def _events(db: AsyncSession, ids: list[int]) -> dict[int, dict[str, Any]]:
    rows = await db.execute(
        select(Event, func.coalesce(func.nullif(Host.display_name, ""), Host.hostname))
        .join(Host, Host.id == Event.host_id).where(Event.id.in_(ids))
    )
    return {event.id: event_out(event, hostname) for event, hostname in rows}


async def _results(db: AsyncSession, data: Corpus, hits: Sequence[Any]) -> list[dict[str, Any]]:
    shown = await _events(db, [data.documents[hit.document][0].id for hit in hits])
    items = []
    for hit in hits:
        group = data.documents[hit.document]
        # A record can be deleted between indexing and this query.
        if event := shown.get(group[0].id):
            items.append({
                **event, "score": round(hit.score, 3), "count": len(group), "hosts": len({record.host_id for record in group}),
                "matched": [{"word": word, "score": round(score, 3)}
                            for word, score in sorted(hit.matched.items(), key=lambda pair: -pair[1])[:8]],
            })
    return items


def _scope(data: Corpus) -> dict[str, Any]:
    return {"records": len(data.records), "documents": len(data.documents), "limited": len(data.records) == INDEX_LIMIT}


@router.get("/search")
async def search(
    q: str = Query(min_length=1, max_length=300),
    hours: int = Query(default=168, ge=0, le=24 * 366),
    host_id: str | None = None,
    category: str | None = None,
    severity: str | None = None,
    limit: int = Query(default=20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """The records that answer a query best, by BM25. Synonyms of both languages count half."""
    data = await corpus(db, hours, host_id, category, severity)
    started = time.perf_counter()
    hits = data.index.search(q, limit)
    took = (time.perf_counter() - started) * 1000
    return {**_scope(data), "took_ms": round(took, 2), "items": await _results(db, data, hits)}


@router.get("/{event_id}/similar")
async def similar(
    event_id: int,
    hours: int = Query(default=168, ge=0, le=24 * 366),
    limit: int = Query(default=10, ge=1, le=50),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """The records most like one record, by the cosine of their TF-IDF vectors."""
    event = await db.get(Event, event_id)
    if event is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Olay kaydı bulunamadı")
    data = await corpus(db, hours, None, None, None)
    text = record_text(event.message, event.details)
    same = [i for i, group in enumerate(data.documents) if group[0].text == text]
    hits = data.index.similar(text, limit, minimum=0.1, exclude=same)
    return {**_scope(data), "identical": sum(len(data.documents[i]) for i in same), "items": await _results(db, data, hits)}


@router.get("/patterns")
async def patterns(
    hours: int = Query(default=168, ge=0, le=24 * 366),
    host_id: str | None = None,
    category: str | None = None,
    severity: str | None = None,
    rare: bool = False,
    limit: int = Query(default=50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """The kinds of message among the records. With rare, the least frequent come first."""
    data = await corpus(db, hours, host_id, category, severity)
    # Oldest first, so the patterns do not depend on when the page is opened.
    records = data.records[::-1]
    found = await asyncio.to_thread(lambda: logpatterns.group(record.message for record in records))
    fresh = utcnow() - timedelta(hours=24)
    # "New" needs something older to compare with.
    comparable = bool(records) and records[0].ts < fresh
    items: list[dict[str, Any]] = []
    for pattern in found:
        members = [records[i] for i in pattern.members]
        items.append({
            "pattern": pattern.text, "count": len(members), "hosts": len({record.host_id for record in members}),
            "surprise": round(logpatterns.surprise(len(members), len(records)), 1),
            "severity": max((record.severity for record in members), key=lambda value: SEVERITY_ORDER.get(value, 0)),
            "first": min(record.ts for record in members), "last": max(record.ts for record in members),
            "new": comparable and min(record.ts for record in members) >= fresh,
            "event_id": members[-1].id, "example": members[-1].message,
        })
    # Among equally rare patterns the more severe, then the more recent, is worth reading first.
    items.sort(key=lambda item: (item["count"] if rare else -item["count"],
                                 -SEVERITY_ORDER.get(item["severity"], 0), -item["last"].timestamp()))
    return {**_scope(data), "patterns": len(items), "items": items[:limit]}

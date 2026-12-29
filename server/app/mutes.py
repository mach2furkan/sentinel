"""Temporary suppression of rules, for planned work and for alerts that are known and accepted.

A mute names a rule key prefix and optionally a host. While it is active, matching findings are
dropped before they become alerts. Every mute expires; nothing is silenced indefinitely.

A host in maintenance is treated as if every rule were muted on it until the end of its window.
The window is opened by hand for one host or comes from a weekly plan (see automation.py).
"""

from datetime import datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from . import automation
from .models import Host, Mute, utcnow

_cache: list[tuple[str | None, str, datetime]] | None = None
_maintenance: dict[str, datetime] | None = None
# Raised by every change. A query that was already running when a change was stored may return the state
# before it; its result is used once but not kept.
_generation = 0


def invalidate() -> None:
    global _cache, _maintenance, _generation
    _cache = None
    _maintenance = None
    _generation += 1


async def active_mutes(db: AsyncSession) -> list[tuple[str | None, str, datetime]]:
    """(host id or None, rule prefix, end) of the mutes that have not expired. Read on every report, so cached."""
    global _cache
    if _cache is not None:
        return _cache
    started = _generation
    rows = await db.execute(select(Mute.host_id, Mute.rule_prefix, Mute.until).where(Mute.until > utcnow()))
    found = [(host_id, prefix, until) for host_id, prefix, until in rows]
    if started == _generation:
        _cache = found
    return found


async def maintenance_hosts(db: AsyncSession) -> dict[str, datetime]:
    """The end of the maintenance window of every host that has one. Read on every report, so cached."""
    global _maintenance
    if _maintenance is not None:
        return _maintenance
    started = _generation
    rows = await db.execute(select(Host.id, Host.maintenance_until).where(Host.maintenance_until > utcnow()))
    found = {host_id: until for host_id, until in rows if until is not None}
    if started == _generation:
        _maintenance = found
    return found


async def in_maintenance(db: AsyncSession, host_id: str) -> bool:
    until = (await maintenance_hosts(db)).get(host_id)
    return (until is not None and until > utcnow()) or await automation.in_planned_maintenance(db, host_id)


def is_muted(mutes: list[tuple[str | None, str, datetime]], host_id: str, rule_key: str, now: datetime) -> bool:
    return any(
        until > now and (muted_host is None or muted_host == host_id) and rule_key.startswith(prefix)
        for muted_host, prefix, until in mutes
    )


async def drop_muted(db: AsyncSession, host_id: str, findings: list[Any]) -> list[Any]:
    if await in_maintenance(db, host_id):
        return []
    mutes = await active_mutes(db)
    if not mutes:
        return findings
    now = utcnow()
    return [finding for finding in findings if not is_muted(mutes, host_id, finding.rule_key, now)]


async def purge_expired(db: AsyncSession) -> None:
    await db.execute(delete(Mute).where(Mute.until <= utcnow()))
    invalidate()

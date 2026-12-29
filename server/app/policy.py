"""Policies an administrator sets in the panel: response targets, storage periods, the daily summary and access.

Each is one row of the settings table. The storage periods are also needed where no database session
is at hand, so the values are loaded when the server starts and kept in memory.
"""

from copy import deepcopy
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from .config import get_settings
from .models import Setting
from .passwords import MINIMUM_LENGTH

# Minutes until an alert should be taken up and until it should be closed, by severity.
SLA_DEFAULTS = {
    "critical": {"ack": 15, "resolve": 240},
    "high": {"ack": 60, "resolve": 1440},
    "medium": {"ack": 480, "resolve": 4320},
    "low": {"ack": 1440, "resolve": 10080},
}
DIGEST_DEFAULTS = {"enabled": False, "minute": 540, "utc_offset": 180}
# What a new password must satisfy (see passwords.py) and whether administrators need a second factor.
ACCESS_DEFAULTS = {"min_length": MINIMUM_LENGTH, "mixed": False, "block_common": True, "admin_2fa": False}
# When notifications wait, when neglected alerts are announced again and which alerts open a case (see alerting.py).
ALERTING_DEFAULTS = {
    "quiet": False, "quiet_start": 1320, "quiet_end": 420, "utc_offset": 180,
    "escalate_minutes": 0, "escalate_severity": "critical", "auto_case": "off",
}
# The daily work of the server (see upkeep.py) and the addresses that may use the panel (see network.py).
UPKEEP_DEFAULTS = {"seal": False, "backup": False, "keep": 7, "minute": 180, "utc_offset": 180}
NETWORK_DEFAULTS = {"enabled": False, "allowed": []}
# The zone of the hours in every rule (see clock.py), the rota and the weekly report (see duty.py) and the banner.
TIMEZONE_DEFAULTS = {"name": ""}
ONCALL_DEFAULTS = {
    "enabled": False, "members": [], "start": "2026-01-05", "days": 7, "minute": 540, "utc_offset": 180, "severity": "high",
}
WEEKLY_DEFAULTS = {"enabled": False, "weekday": 1, "minute": 540, "utc_offset": 180}
ANNOUNCEMENT_DEFAULTS = {"text": "", "tone": "info", "until": None, "by": "", "ts": None}
SIMPLE_DEFAULTS: dict[str, dict[str, Any]] = {
    "sla": SLA_DEFAULTS, "digest": DIGEST_DEFAULTS, "access": ACCESS_DEFAULTS,
    "alerting": ALERTING_DEFAULTS, "upkeep": UPKEEP_DEFAULTS, "network": NETWORK_DEFAULTS,
    "timezone": TIMEZONE_DEFAULTS, "oncall": ONCALL_DEFAULTS, "weekly": WEEKLY_DEFAULTS, "announcement": ANNOUNCEMENT_DEFAULTS,
}
KEYS = (*SIMPLE_DEFAULTS, "retention", "digest_state", "alerting_state", "upkeep_state", "weekly_state")

_values: dict[str, dict[str, Any]] = {}


def _defaults(key: str) -> dict[str, Any]:
    if key in SIMPLE_DEFAULTS:
        return deepcopy(SIMPLE_DEFAULTS[key])
    if key == "retention":
        days = get_settings().retention_days
        # Closed alerts are the memory of what happened; they are kept unless someone decides otherwise.
        return {"metrics_days": days, "events_days": days, "alerts_days": 0}
    return {}


def current(key: str) -> dict[str, Any]:
    return {**_defaults(key), **_values.get(key, {})}


async def load(db: AsyncSession) -> None:
    rows = await db.scalars(select(Setting).where(Setting.key.in_(KEYS)))
    _values.clear()
    _values.update({row.key: dict(row.value) for row in rows})


async def store(db: AsyncSession, key: str, value: dict[str, Any]) -> None:
    """Write a policy in the transaction of the caller, who applies it with `remember` after the commit."""
    statement = insert(Setting).values(key=key, value=value)
    await db.execute(statement.on_conflict_do_update(index_elements=[Setting.key], set_={"value": value}))


def remember(key: str, value: dict[str, Any]) -> None:
    _values[key] = dict(value)

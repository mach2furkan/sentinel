"""The local time of the organisation.

Every rule with an hour of the day stores a fixed distance to UTC. When a time zone is named in the
settings it is used instead, and the rules follow summer time.
"""

from datetime import datetime, timedelta, timezone, tzinfo
from functools import lru_cache
from zoneinfo import ZoneInfo, available_timezones

from . import policy


@lru_cache(maxsize=1)
def names() -> frozenset[str]:
    """The zones an administrator can choose: places, not abbreviations or aliases for a fixed distance."""
    return frozenset(name for name in available_timezones() if "/" in name and not name.startswith(("Etc/", "SystemV/"))) | {"UTC"}


def zone(utc_offset: int) -> tzinfo:
    """The named zone, or the fixed distance (in minutes) a rule was saved with."""
    name = policy.current("timezone")["name"]
    return ZoneInfo(name) if name else timezone(timedelta(minutes=utc_offset))


def local(now: datetime, utc_offset: int) -> datetime:
    return now.astimezone(zone(utc_offset))


def midnight(now: datetime, utc_offset: int) -> datetime:
    """The start of the local day. Adding minutes to it moves the hands of the local clock."""
    return local(now, utc_offset).replace(hour=0, minute=0, second=0, microsecond=0, fold=0)


def utc(moment: datetime) -> datetime:
    return moment.astimezone(timezone.utc)

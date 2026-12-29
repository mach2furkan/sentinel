"""Normalization of the data that enters through the API, applied before anything else reads it.

An agent runs on a computer the server does not control and forwards what the operating system
hands it: process names, log records, device labels. That text can hold characters PostgreSQL
refuses to store (NUL), values no column can take (infinity, a number beyond 32 bits) and fields
of another shape than the one the rules expect. A report that raised an error would be sent again
on the next cycle, and the same record would keep every later report of that computer from being
accepted. So the boundary never rejects a report for what one field contains: it repairs the field
and keeps the rest.
"""

import json
import math
from datetime import datetime, timezone
from typing import Any

INT32_MAX = 2**31 - 1
INT64_MAX = 2**63 - 1
# Bounds the recursion of the repair pass. Nothing an agent reports is nested nearly this deep.
MAX_DEPTH = 32


def text(value: Any, limit: int) -> str:
    """A storable string of at most limit characters. None becomes the empty string."""
    if value is None:
        return ""
    return str(value).replace("\x00", "")[:limit]


def optional_number(value: Any) -> float | None:
    """A finite float, or None when the value is missing, not numeric, NaN or infinite."""
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) else None


def number(value: Any, default: float = 0.0) -> float:
    result = optional_number(value)
    return default if result is None else result


def integer(value: Any, low: int = 0, high: int = INT32_MAX) -> int:
    """A whole number inside the range of the column it is stored in."""
    return int(min(max(number(value), low), high))


def clean_json(value: Any, depth: int = 0) -> Any:
    """A copy of a decoded JSON value that PostgreSQL can store as text or JSONB.

    NUL characters are removed from strings and keys, NaN and infinity become null, and anything
    nested deeper than MAX_DEPTH is cut off.
    """
    if isinstance(value, str):
        return value.replace("\x00", "") if "\x00" in value else value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        if depth >= MAX_DEPTH:
            return None
        return {clean_json(str(key)): clean_json(item, depth + 1) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        if depth >= MAX_DEPTH:
            return None
        return [clean_json(item, depth + 1) for item in value]
    return value


def storable(value: Any) -> Any:
    """clean_json, skipped when there is nothing to repair.

    This runs on every report of every agent, and nearly all reports are clean. Encoding the value
    again is done in C and shows whether a repair is needed: a NUL character can only appear as its
    escape sequence and the non-finite numbers only by name. The walk in Python, which costs about
    twenty times as much, is left for the reports that contain one of them.
    """
    try:
        encoded = json.dumps(value)
    except (TypeError, ValueError, RecursionError):
        return clean_json(value)
    if "\\u0000" in encoded or "NaN" in encoded or "Infinity" in encoded:
        return clean_json(value)
    return value


def records(value: Any) -> list[dict[str, Any]]:
    """The dictionaries of a list; a value that is not a list yields no records."""
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


# Readings the rules compute with and the panel draws. Each is a finite number or null after normalization.
METRIC_NUMBERS = (
    "cpu_percent", "cpu_freq_mhz", "mem_total", "mem_used", "mem_percent", "swap_total", "swap_percent",
    "disk_read_rate", "disk_write_rate", "net_sent_rate", "net_recv_rate", "uptime_seconds",
    "process_count", "connection_count",
)
DISK_NUMBERS = ("total", "used", "percent")
GPU_NUMBERS = ("util_percent", "mem_percent", "temperature_c")


def _numbers(record: dict[str, Any], keys: tuple[str, ...]) -> None:
    for key in keys:
        if key in record:
            record[key] = optional_number(record[key])


def metrics(raw: dict[str, Any]) -> dict[str, Any]:
    """Metrics in the shape the rules and the panel read.

    Disks are records, gpu is a record or null, and every reading that is computed with is a finite
    number or null. A reading of another type would otherwise be stored with the host and fail later,
    in whichever request first averages or compares it. The argument is left unchanged.
    """
    cleaned = dict(raw)
    _numbers(cleaned, METRIC_NUMBERS)
    cleaned["temperature_c"] = optional_number(cleaned.get("temperature_c"))
    cleaned["disks"] = [dict(disk) for disk in records(cleaned.get("disks"))]
    for disk in cleaned["disks"]:
        _numbers(disk, DISK_NUMBERS)
        disk["mount"] = text(disk.get("mount"), 255)
    cleaned["gpu"] = dict(cleaned["gpu"]) if isinstance(cleaned.get("gpu"), dict) else None
    if cleaned["gpu"]:
        _numbers(cleaned["gpu"], GPU_NUMBERS)
    if "cpu_per_core" in cleaned:
        per_core = cleaned["cpu_per_core"] if isinstance(cleaned["cpu_per_core"], list) else []
        cleaned["cpu_per_core"] = [number(value) for value in per_core]
    return cleaned


def security(raw: dict[str, Any]) -> dict[str, Any]:
    """A security audit whose sections have the expected shape; a malformed section is treated as absent."""
    cleaned = dict(raw)
    for key in ("firewall", "antivirus", "updates"):
        if key in cleaned:
            cleaned[key] = dict(mapping(cleaned[key]))
    firewall = cleaned.get("firewall")
    if firewall and "profiles" in firewall:
        firewall["profiles"] = records(firewall["profiles"])
    if "startup_items" in cleaned:
        cleaned["startup_items"] = records(cleaned["startup_items"])
    return cleaned


def event_time(stamp: datetime | None, now: datetime) -> datetime:
    """The time an agent gave for an event, made comparable with server time.

    A stamp without a zone is read as UTC, which is what the agent writes. A stamp in the future
    comes from a clock that runs ahead; it is replaced by the arrival time, because a record dated
    ahead would stay at the top of every listing and outlive the retention period.
    """
    if stamp is None:
        return now
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return min(stamp, now)

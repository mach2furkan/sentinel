"""Operational views computed from what the agents report: availability, capacity, process history,
baseline drift and signed-in users.

The functions take plain rows and return plain data, so they can be checked without a database. The
queries that feed them are in api/ops.py. Nothing here invents a value: a figure that cannot be
computed from the stored reports is returned as None and shown as unknown.
"""

import math
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from . import sanitize

# Availability ---------------------------------------------------------------

AVAILABILITY_BUCKETS = 48


def availability_window(end: datetime, hours: int, slot_seconds: int) -> tuple[datetime, int]:
    """Start of the window and the number of slots in one bucket.

    A slot is as long as the silence after which the server calls a host offline. A bucket is a whole
    number of slots, and the window a whole number of buckets, so every slot belongs to one bucket.
    """
    per_bucket = max(1, round(hours * 3600 / slot_seconds / AVAILABILITY_BUCKETS))
    return end - timedelta(seconds=AVAILABILITY_BUCKETS * per_bucket * slot_seconds), per_bucket


def availability(
    hosts: list[tuple[Any, ...]],
    counts: dict[tuple[str, int], int],
    start: datetime,
    slot_seconds: int,
    per_bucket: int,
) -> dict[str, Any]:
    """Share of the slots in which each host reported at least once.

    `counts` holds, per host and bucket, the number of slots with a report. Slots that ended before the
    host was enrolled are not expected of it, so a host added yesterday is not shown as down last week.
    """
    rows: list[dict[str, Any]] = []
    for host_id, name, enrolled_at in hosts:
        first_slot = 0
        if enrolled_at is not None and enrolled_at > start:
            first_slot = int((enrolled_at - start).total_seconds() // slot_seconds)
        buckets: list[float | None] = []
        expected_total = observed_total = 0
        for index in range(AVAILABILITY_BUCKETS):
            expected = (index + 1) * per_bucket - max(index * per_bucket, first_slot)
            if expected <= 0:
                buckets.append(None)
                continue
            observed = min(counts.get((host_id, index), 0), expected)
            expected_total += expected
            observed_total += observed
            buckets.append(round(observed / expected, 4))
        rows.append({
            "host_id": host_id,
            "name": name,
            "availability": round(100 * observed_total / expected_total, 2) if expected_total else None,
            "down_seconds": (expected_total - observed_total) * slot_seconds,
            "buckets": buckets,
        })
    known = [row["availability"] for row in rows if row["availability"] is not None]
    rows.sort(key=lambda row: (row["availability"] is None, row["availability"] or 0, row["name"].lower()))
    return {
        "start": start,
        "slot_seconds": slot_seconds,
        "bucket_seconds": per_bucket * slot_seconds,
        "fleet": round(sum(known) / len(known), 2) if known else None,
        "hosts": rows,
    }


# Capacity -------------------------------------------------------------------

MIN_FORECAST_SAMPLES = 30
MIN_FORECAST_HOURS = 3.0
# A slope below this many percentage points per day is not a trend worth projecting.
MIN_SLOPE_PER_DAY = 0.05


def days_until(current: float | None, per_day: float | None, limit: float) -> float | None:
    """Days until a reading that changes by `per_day` reaches `limit`; None when it is not heading there."""
    if current is None or per_day is None or per_day < MIN_SLOPE_PER_DAY:
        return None
    if current >= limit:
        return 0.0
    return round((limit - current) / per_day, 1)


def _trend(current: float | None, slope_per_second: float | None, r2: float | None, warn: float, enough: bool) -> dict[str, Any]:
    per_day = None
    if enough and slope_per_second is not None and math.isfinite(slope_per_second):
        per_day = round(slope_per_second * 86400, 3)
    return {
        "current": current,
        "per_day": per_day,
        "r2": round(r2, 3) if r2 is not None and math.isfinite(r2) else None,
        "days_to_warn": days_until(current, per_day, warn),
        "days_to_full": days_until(current, per_day, 100.0),
    }


def capacity(
    hosts: list[tuple[Any, ...]],
    stats: dict[str, dict[str, Any]],
    thresholds: dict[str, Any],
) -> list[dict[str, Any]]:
    """Where disk and memory use of every host is heading, from a line fitted to its stored samples.

    The current values come from the latest report. A host with too few samples, or samples that cover
    too short a time, gets no projection: a line through twenty minutes of data says nothing about days.
    """
    rows = []
    for host_id, name, last_metrics in hosts:
        metrics = sanitize.mapping(last_metrics)
        disks = sanitize.records(metrics.get("disks"))
        stat = stats.get(host_id) or {}
        samples = int(stat.get("samples") or 0)
        span_hours = float(stat.get("span_seconds") or 0) / 3600
        enough = samples >= MIN_FORECAST_SAMPLES and span_hours >= MIN_FORECAST_HOURS
        disk_now = max((sanitize.number(d.get("percent")) for d in disks), default=None)
        rows.append({
            "host_id": host_id,
            "name": name,
            "samples": samples,
            "span_hours": round(span_hours, 1),
            "enough": enough,
            "disk": _trend(disk_now, stat.get("disk_slope"), stat.get("disk_r2"), float(thresholds["disk_percent"]), enough),
            "mem": _trend(
                sanitize.optional_number(metrics.get("mem_percent")), stat.get("mem_slope"), stat.get("mem_r2"),
                float(thresholds["memory_percent"]), enough,
            ),
            "disks": [
                {"mount": str(d.get("mount") or ""), "total": sanitize.number(d.get("total")),
                 "used": sanitize.number(d.get("used")), "percent": sanitize.number(d.get("percent"))}
                for d in disks
            ],
        })

    def order(row: dict[str, Any]) -> tuple[bool, float, float, str]:
        days = row["disk"]["days_to_full"]
        return (days is None, days or 0.0, -(row["disk"]["current"] or 0.0), row["name"].lower())

    rows.sort(key=order)
    return rows


# Process history --------------------------------------------------------------

TOP_PROCESSES = 5
HISTORY_SERIES = 6
SAMPLE_EVERY_SECONDS = 60


def top_processes(processes: list[dict[str, Any]], limit: int = TOP_PROCESSES) -> list[dict[str, Any]]:
    """The programs that use the most processor time or memory, with the processes of one program summed."""
    totals: dict[str, dict[str, Any]] = {}
    for proc in processes:
        name = str(proc.get("name") or "").strip()[:255]
        if not name:
            continue
        entry = totals.setdefault(name.lower(), {"name": name, "cpu": 0.0, "mem": 0.0, "instances": 0})
        entry["cpu"] += sanitize.number(proc.get("cpu"))
        entry["mem"] += sanitize.number(proc.get("mem"))
        entry["instances"] += 1
    by_cpu = sorted(totals.values(), key=lambda e: e["cpu"], reverse=True)[:limit]
    by_mem = sorted(totals.values(), key=lambda e: e["mem"], reverse=True)[:limit]
    chosen = {entry["name"]: entry for entry in by_cpu + by_mem if entry["cpu"] > 0 or entry["mem"] > 0}
    return [
        {**entry, "cpu": round(min(entry["cpu"], 100.0), 2), "mem": round(min(entry["mem"], 100.0), 2)}
        for entry in chosen.values()
    ]


class ProcessSampler:
    """Decides which process reports are kept for the history: at most one per host and minute."""

    def __init__(self) -> None:
        self._last: dict[str, datetime] = {}

    def due(self, host_id: str, now: datetime) -> bool:
        last = self._last.get(host_id)
        if last is not None and (now - last).total_seconds() < SAMPLE_EVERY_SECONDS:
            return False
        self._last[host_id] = now
        return True

    def clear(self) -> None:
        self._last.clear()


process_sampler = ProcessSampler()


def process_history(rows: list[tuple[Any, ...]], metric: str) -> dict[str, Any]:
    """Which programs led the host over time. `rows` are (bucket, name, cpu, mem), highest reading per bucket.

    A program is only recorded while it is among the leading ones, so a gap in its line means it was
    below them at that time, not that it used nothing.
    """
    index = 2 if metric == "cpu" else 3
    totals: dict[str, float] = defaultdict(float)
    peaks: dict[str, tuple[float, datetime]] = {}
    seen: dict[str, int] = defaultdict(int)
    by_time: dict[datetime, dict[str, float]] = defaultdict(dict)
    for row in rows:
        ts, name, value = row[0], row[1], float(row[index] or 0)
        totals[name] += value
        seen[name] += 1
        if name not in peaks or value > peaks[name][0]:
            peaks[name] = (value, ts)
        by_time[ts][name] = value
    leaders = sorted(totals, key=lambda name: totals[name], reverse=True)
    names = leaders[:HISTORY_SERIES]
    points = [
        {"t": ts, "values": [round(values[name], 2) if name in values else None for name in names]}
        for ts, values in sorted(by_time.items())
    ]
    table = [
        {"name": name, "peak": round(peaks[name][0], 2), "peak_ts": peaks[name][1],
         "average": round(totals[name] / seen[name], 2), "buckets": seen[name]}
        for name in leaders[:20]
    ]
    return {"metric": metric, "names": names, "points": points, "programs": table, "buckets": len(by_time)}


# Baseline drift ---------------------------------------------------------------

# Programs open short-lived UDP sockets on ports of this range all the time; they are not services.
EPHEMERAL_UDP_FROM = 32768
DRIFT_LIMIT = 200


def _listening(connections: Any) -> dict[tuple[str, str, int], dict[str, Any]]:
    found = {}
    for sock in sanitize.records(sanitize.mapping(connections).get("listening")):
        protocol = str(sock.get("protocol") or "").upper()
        port = sanitize.integer(sock.get("port"))
        if not port or (protocol == "UDP" and port >= EPHEMERAL_UDP_FROM):
            continue
        ip = str(sock.get("ip") or "")
        found[(protocol, ip, port)] = {"protocol": protocol, "ip": ip, "port": port, "process": str(sock.get("process") or "")}
    return found


def _startup(security: Any) -> dict[tuple[str, str, str], dict[str, Any]]:
    found = {}
    for item in sanitize.records(sanitize.mapping(security).get("startup_items")):
        entry = {key: str(item.get(key) or "") for key in ("name", "command", "location", "user")}
        found[(entry["name"], entry["command"], entry["location"])] = entry
    return found


def _programs(processes: Any) -> dict[str, str]:
    return {str(p.get("name")).lower(): str(p.get("name")) for p in sanitize.records(processes) if p.get("name")}


def make_baseline(processes: Any, connections: Any, security: Any) -> dict[str, Any]:
    """The state an operator accepts as normal: what later reports are compared with."""
    return {
        "programs": sorted(_programs(processes).values(), key=str.lower),
        "listening": list(_listening(connections).values()),
        "startup": list(_startup(security).values()),
    }


def drift(baseline: dict[str, Any], processes: Any, connections: Any, security: Any) -> dict[str, Any]:
    """What the host reports now that the baseline does not hold, and what it no longer reports.

    The agent sends the leading processes, not all of them, so a program missing from a report may
    still be running. Programs are therefore only listed as new, never as gone.
    """
    known_ports = _listening({"listening": baseline.get("listening")})
    known_startup = _startup({"startup_items": baseline.get("startup")})
    known_programs = {str(name).lower() for name in baseline.get("programs") or []}
    ports, startup, programs = _listening(connections), _startup(security), _programs(processes)

    result: dict[str, Any] = {
        "listening_added": [ports[key] for key in sorted(ports.keys() - known_ports.keys())],
        "listening_removed": [known_ports[key] for key in sorted(known_ports.keys() - ports.keys())] if connections else [],
        "startup_added": [startup[key] for key in sorted(startup.keys() - known_startup.keys())],
        "startup_removed": [known_startup[key] for key in sorted(known_startup.keys() - startup.keys())] if security else [],
        "programs_added": [programs[key] for key in sorted(programs.keys() - known_programs)],
    }
    result["total"] = sum(len(items) for items in result.values())
    return {key: value[:DRIFT_LIMIT] if isinstance(value, list) else value for key, value in result.items()}


# Signed-in users ----------------------------------------------------------------

SESSION_LIMIT = 200
_LOCAL_ORIGINS = {"", "localhost", "127.0.0.1", "::1", "0.0.0.0", "::"}


def clean_sessions(value: Any) -> list[dict[str, Any]]:
    """The sign-ins an agent reported, reduced to the fields that are stored."""
    sessions = []
    for item in sanitize.records(value)[:SESSION_LIMIT]:
        user = sanitize.text(item.get("user"), 128).strip()
        if not user:
            continue
        sessions.append({
            "user": user,
            "terminal": sanitize.text(item.get("terminal"), 64),
            "origin": sanitize.text(item.get("origin"), 255).strip(),
            "started": sanitize.optional_number(item.get("started")),
        })
    return sessions


def is_remote(session: dict[str, Any]) -> bool:
    """Whether the sign-in came over the network. X displays (":0") and loopback are local."""
    origin = str(session.get("origin") or "").lower()
    return origin not in _LOCAL_ORIGINS and not origin.startswith(":")


def _session_key(session: dict[str, Any]) -> tuple[str, str, str]:
    return (str(session.get("user")), str(session.get("terminal") or ""), str(session.get("origin") or ""))


def session_changes(previous: Any, current: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Sign-ins that appeared and disappeared between two reports of a host."""
    before = {_session_key(s): s for s in sanitize.records(previous)}
    after = {_session_key(s): s for s in current}
    opened = [after[key] for key in after.keys() - before.keys()]
    closed = [before[key] for key in before.keys() - after.keys()]
    return sorted(opened, key=_session_key), sorted(closed, key=_session_key)


def sessions_overview(snapshots: list[tuple[Any, ...]]) -> dict[str, Any]:
    """Who is signed in where, from the latest report of every host: (host id, name, time, sessions)."""
    hosts: list[dict[str, Any]] = []
    users: dict[str, dict[str, Any]] = {}
    for host_id, name, ts, payload in snapshots:
        sessions = [{**s, "remote": is_remote(s)} for s in sanitize.records(payload)]
        hosts.append({"host_id": host_id, "name": name, "ts": ts, "sessions": sessions})
        for session in sessions:
            entry = users.setdefault(str(session.get("user")).lower(), {
                "user": session.get("user"), "sessions": 0, "remote": 0, "hosts": {},
            })
            entry["sessions"] += 1
            entry["remote"] += int(session["remote"])
            entry["hosts"][host_id] = name
    hosts.sort(key=lambda h: (-len(h["sessions"]), h["name"].lower()))
    people: list[dict[str, Any]] = [
        {**entry, "hosts": [
            {"host_id": host_id, "name": name}
            for host_id, name in sorted(entry["hosts"].items(), key=lambda item: item[1].lower())
        ]}
        for entry in users.values()
    ]
    people.sort(key=lambda p: (-len(p["hosts"]), -p["sessions"], str(p["user"]).lower()))
    return {
        "hosts": hosts,
        "users": people,
        "sessions": sum(len(h["sessions"]) for h in hosts),
        "remote": sum(p["remote"] for p in people),
        "reporting": len(hosts),
    }


# Event rate -------------------------------------------------------------------

_URGENT = {"high", "critical"}


def event_rate(rows: list[tuple[Any, ...]], start: datetime, minutes: int) -> list[dict[str, Any]]:
    """Events per minute, every minute of the window present. `rows` are (minute, severity, count)."""
    totals: dict[datetime, list[int]] = defaultdict(lambda: [0, 0])
    for minute, severity, count in rows:
        totals[minute][0] += count
        if severity in _URGENT:
            totals[minute][1] += count
    points = []
    for offset in range(minutes + 1):
        minute = start + timedelta(minutes=offset)
        total, urgent = totals.get(minute, (0, 0))
        points.append({"t": minute, "total": total, "urgent": urgent})
    return points

"""Views of the investigation workbench: tags, traces, device and file inventories, activity, outages.

The functions take plain rows and return plain data, so they can be checked without a database. The
queries that feed them are in api/workbench.py. Nothing here invents a value: what the stored reports
do not hold is returned as None or as an empty list.
"""

import ipaddress
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from . import ops, sanitize

# Tags -------------------------------------------------------------------------

TAG_PATTERN = re.compile(r"[a-z0-9çğıöşü._-]{1,32}")
MAX_TAGS = 10


def normalize_tags(values: list[str]) -> list[str]:
    """Trimmed, lower-case, distinct tags in alphabetical order; ValueError for what cannot be a tag."""
    tags: set[str] = set()
    for value in values:
        # "İ".lower() is an "i" followed by a combining dot, which no tag may hold.
        tag = value.strip().replace("İ", "i").lower()
        if not TAG_PATTERN.fullmatch(tag):
            raise ValueError("Etiket 1-32 karakter olmalı ve yalnızca harf, rakam, nokta, alt çizgi, tire içermeli")
        tags.add(tag)
    if len(tags) > MAX_TAGS:
        raise ValueError(f"Bir bilgisayara en fazla {MAX_TAGS} etiket verilebilir")
    return sorted(tags)


# Trace: one account or one address across the fleet ---------------------------

SESSION_ROWS = 500
CONNECTION_ROWS = 200
TOP = 10


def name_matches(value: Any, name: str) -> bool:
    """Whether a reported account is the searched one: the same name, or the name behind a domain."""
    stored, wanted = str(value or "").lower(), name.lower()
    return bool(wanted) and (stored == wanted or stored.endswith("\\" + wanted))


def normalize_address(value: Any) -> str | None:
    """The canonical text of an IP address, None for anything else. IPv4 mapped into IPv6 is IPv4."""
    try:
        address = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped or address)


def sessions_matching(snapshots: list[tuple[Any, ...]], *, user: str = "", address: str = "") -> list[dict[str, Any]]:
    """Current sign-ins of an account or from an address. `snapshots` are (host id, name, time, sessions)."""
    found = []
    for host_id, name, ts, payload in snapshots:
        for session in sanitize.records(payload):
            if user and not name_matches(session.get("user"), user):
                continue
            if address and normalize_address(session.get("origin")) != address:
                continue
            found.append({
                "host_id": host_id, "name": name, "ts": ts,
                "user": str(session.get("user") or ""), "terminal": str(session.get("terminal") or ""),
                "origin": str(session.get("origin") or ""), "started": session.get("started"),
                "remote": ops.is_remote(session),
            })
    found.sort(key=lambda item: (item["name"].lower(), item["user"].lower()))
    return found[:SESSION_ROWS]


def processes_of(snapshots: list[tuple[Any, ...]], user: str) -> list[dict[str, Any]]:
    """Per host how many reported processes belong to the account, and some of their program names."""
    found = []
    for host_id, name, ts, payload in snapshots:
        owned = [p for p in sanitize.records(payload) if name_matches(p.get("user"), user)]
        if not owned:
            continue
        programs = list(dict.fromkeys(str(p.get("name")) for p in owned if p.get("name")))
        found.append({"host_id": host_id, "name": name, "ts": ts, "count": len(owned), "programs": programs[:5]})
    found.sort(key=lambda item: (-item["count"], item["name"].lower()))
    return found


def connections_to(snapshots: list[tuple[Any, ...]], address: str) -> tuple[list[dict[str, Any]], bool]:
    """Current connections whose far end is the address, and whether the limit cut the list."""
    found: list[dict[str, Any]] = []
    for host_id, name, ts, payload in snapshots:
        for conn in sanitize.records(sanitize.mapping(payload).get("connections")):
            if normalize_address(conn.get("remote_ip")) != address:
                continue
            found.append({
                "host_id": host_id, "name": name, "ts": ts,
                "protocol": str(conn.get("protocol") or ""),
                "local_port": sanitize.integer(conn.get("local_port")),
                "remote_port": sanitize.integer(conn.get("remote_port")),
                "status": str(conn.get("status") or ""), "process": str(conn.get("process") or ""),
            })
    found.sort(key=lambda item: (item["name"].lower(), item["process"].lower(), item["remote_port"]))
    return found[:CONNECTION_ROWS], len(found) > CONNECTION_ROWS


def auth_summary(rows: list[tuple[Any, ...]]) -> dict[str, Any]:
    """Failed sign-ins from grouped rows of (host id, name, user, address, count, latest time)."""
    hosts: dict[str, dict[str, Any]] = {}
    users: Counter[str] = Counter()
    addresses: Counter[str] = Counter()
    last: datetime | None = None
    for host_id, name, user, address, count, latest in rows:
        entry = hosts.setdefault(host_id, {"host_id": host_id, "name": name, "failures": 0})
        entry["failures"] += count
        if user:
            users[user] += count
        if address:
            addresses[address] += count
        if latest is not None and (last is None or latest > last):
            last = latest
    return {
        "failures": sum(entry["failures"] for entry in hosts.values()),
        "by_host": sorted(hosts.values(), key=lambda e: (-e["failures"], e["name"].lower())),
        "by_address": [{"address": key, "failures": count} for key, count in addresses.most_common(TOP)],
        "users": [{"user": key, "failures": count} for key, count in users.most_common(TOP)],
        "last": last,
    }


# USB devices and file integrity -----------------------------------------------

EVENT_LIMIT = 5000


def _per_host(hosts: dict[str, dict[str, Any]], host_id: str, name: str, ts: datetime, **counters: int) -> dict[str, Any]:
    entry = hosts.setdefault(host_id, {"host_id": host_id, "name": name, "last": ts, **{key: 0 for key in counters}})
    entry["last"] = max(entry["last"], ts)
    for key, value in counters.items():
        entry[key] += value
    return entry


def usb_inventory(rows: list[tuple[Any, ...]]) -> dict[str, Any]:
    """Removable devices and the hosts they were seen on. `rows` are (host id, name, time, details).

    A device is recognized by its serial number. Without one, devices of the same name and size cannot
    be told apart and are listed together, with `serial` None so that the panel says so.
    """
    devices: dict[tuple[str, ...], dict[str, Any]] = {}
    hosts: dict[str, dict[str, Any]] = {}
    for host_id, name, ts, raw in rows:
        details = sanitize.mapping(raw)
        device = str(details.get("device") or "").strip() or "Adı bildirilmeyen aygıt"
        serial = str(details.get("serial") or "").strip()
        size = sanitize.optional_number(details.get("size"))
        key = ("serial", serial) if serial else ("name", device, str(size))
        connected = 1 if details.get("action") == "connected" else 0
        item = devices.setdefault(key, {
            "key": ":".join(key), "device": device, "serial": serial or None, "size": size,
            "connections": 0, "first_seen": ts, "last_seen": ts, "hosts": {},
        })
        if ts >= item["last_seen"]:
            item["device"], item["last_seen"] = device, ts
            item["size"] = size if size is not None else item["size"]
        item["first_seen"] = min(item["first_seen"], ts)
        item["connections"] += connected
        _per_host(item["hosts"], host_id, name, ts, connections=connected)
        total = hosts.setdefault(host_id, {"host_id": host_id, "name": name, "devices": set(), "connections": 0})
        total["devices"].add(key)
        total["connections"] += connected

    listed = [
        {**item, "shared": len(item["hosts"]) > 1,
         "hosts": sorted(item["hosts"].values(), key=lambda h: h["last"], reverse=True)}
        for item in devices.values()
    ]
    listed.sort(key=lambda d: (d["shared"], d["last_seen"]), reverse=True)
    totals = [{**entry, "devices": len(entry["devices"])} for entry in hosts.values()]
    totals.sort(key=lambda h: (-h["devices"], -h["connections"], h["name"].lower()))
    return {"devices": listed, "hosts": totals}


ACTIONS = ("modified", "created", "deleted")


def integrity_summary(rows: list[tuple[Any, ...]]) -> dict[str, Any]:
    """Changes of monitored files by path and by host. `rows` are (host id, name, time, details)."""
    paths: dict[str, dict[str, Any]] = {}
    hosts: dict[str, dict[str, Any]] = {}
    # Latest new digest of a path on each host.
    latest: dict[str, dict[str, tuple[datetime, str | None]]] = {}
    for host_id, name, ts, raw in rows:
        details = sanitize.mapping(raw)
        path = str(details.get("path") or "")
        action = str(details.get("action") or "")
        # The notice that a reference was created carries no path and changes nothing.
        if not path or action not in ACTIONS:
            continue
        digest = str(details.get("new_sha256") or "") or None
        item = paths.setdefault(path, {
            "path": path, "changes": 0, "actions": {key: 0 for key in ACTIONS},
            "last_change": ts, "last_action": action, "last_sha256": digest, "hosts": {},
        })
        item["changes"] += 1
        item["actions"][action] += 1
        if ts >= item["last_change"]:
            item.update(last_change=ts, last_action=action, last_sha256=digest)
        _per_host(item["hosts"], host_id, name, ts, changes=1)
        known = latest.setdefault(path, {})
        if host_id not in known or ts >= known[host_id][0]:
            known[host_id] = (ts, digest)
        total = hosts.setdefault(host_id, {"host_id": host_id, "name": name, "changes": 0, "paths": set()})
        total["changes"] += 1
        total["paths"].add(path)

    listed = []
    for path, item in paths.items():
        digests = {digest for _, digest in latest[path].values()}
        listed.append({
            **item,
            "shared": len(item["hosts"]) > 1,
            # A file deleted everywhere has no content to compare.
            "same_content": len(digests) == 1 and None not in digests,
            "hosts": sorted(item["hosts"].values(), key=lambda h: h["last"], reverse=True),
        })
    listed.sort(key=lambda p: (len(p["hosts"]), p["changes"], p["last_change"]), reverse=True)
    totals = [{**entry, "paths": len(entry["paths"])} for entry in hosts.values()]
    totals.sort(key=lambda h: (-h["changes"], h["name"].lower()))
    return {"paths": listed, "hosts": totals}


# Heat map ---------------------------------------------------------------------

# Working hours: Monday to Friday, from 08:00 up to 18:00 in the time of the viewer.
WORK_DAYS = 5
WORK_START, WORK_END = 8, 18


def heatmap(rows: list[tuple[Any, ...]]) -> dict[str, Any]:
    """Events by weekday and hour. `rows` are (ISO weekday 1 to 7, hour, count)."""
    cells = [[0] * 24 for _ in range(7)]
    for day, hour, count in rows:
        cells[day - 1][hour] += count
    by_day = [sum(day) for day in cells]
    total = sum(by_day)
    working = sum(sum(day[WORK_START:WORK_END]) for day in cells[:WORK_DAYS])
    return {
        "total": total,
        "max": max(max(day) for day in cells),
        "cells": cells,
        "by_day": by_day,
        "by_hour": [sum(day[hour] for day in cells) for hour in range(24)],
        "off_hours_share": round((total - working) / total, 4) if total else None,
    }


# Outages ----------------------------------------------------------------------


def _moment(value: Any) -> datetime | None:
    try:
        moment = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def outages(rows: list[tuple[Any, ...]], now: datetime) -> dict[str, Any]:
    """Interruptions of reporting from "agent offline" alerts.

    `rows` are (alert id, host id, name, details, first seen, resolved at, status). An operator can
    close such an alert while the host is still silent; the server then opens another one with the same
    last report. Alerts of one host with the same start are therefore one outage.
    """
    merged: dict[tuple[str, datetime], dict[str, Any]] = {}
    for alert_id, host_id, name, details, first_seen, resolved_at, state in sorted(rows, key=lambda r: (r[4], r[0])):
        start = _moment(sanitize.mapping(details).get("last_seen")) or first_seen
        earlier = merged.get((host_id, start))
        ongoing = state != "resolved"
        merged[(host_id, start)] = {
            "alert_id": alert_id, "host_id": host_id, "name": name, "start": start,
            "detected": earlier["detected"] if earlier else first_seen,
            "end": None if ongoing else resolved_at, "ongoing": ongoing,
        }
    listed: list[dict[str, Any]] = []
    for item in merged.values():
        end = now if item["ongoing"] else item["end"] or item["start"]
        listed.append({**item, "seconds": max(0, round((end - item["start"]).total_seconds()))})
    listed.sort(key=lambda o: o["start"], reverse=True)

    hosts: dict[str, dict[str, Any]] = {}
    for item in listed:
        entry = hosts.setdefault(item["host_id"], {
            "host_id": item["host_id"], "name": item["name"], "count": 0, "total_seconds": 0,
            "longest_seconds": 0, "last_start": item["start"],
        })
        entry["count"] += 1
        entry["total_seconds"] += item["seconds"]
        entry["longest_seconds"] = max(entry["longest_seconds"], item["seconds"])
        entry["last_start"] = max(entry["last_start"], item["start"])
    return {
        "total": len(listed),
        "ongoing": sum(1 for item in listed if item["ongoing"]),
        "outages": listed,
        "hosts": sorted(hosts.values(), key=lambda h: (-h["total_seconds"], h["name"].lower())),
    }


# Shift handover -------------------------------------------------------------


def operator_activity(
    acknowledged: dict[str, int], resolved: dict[str, int], notes: dict[str, int]
) -> list[dict[str, Any]]:
    """What every operator did in the period, the most active first."""
    rows: list[dict[str, Any]] = [
        {"username": name, "acknowledged": acknowledged.get(name, 0), "resolved": resolved.get(name, 0),
         "notes": notes.get(name, 0)}
        for name in acknowledged.keys() | resolved.keys() | notes.keys()
    ]
    rows.sort(key=lambda r: (-(r["acknowledged"] + r["resolved"] + r["notes"]), r["username"]))
    return rows

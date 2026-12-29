"""Questions asked of the whole fleet at once, answered from what the agents reported last.

Every rule looks at one report of one host. An analyst also asks the opposite question: where else
does this process run, which computers accept connections on this port, which address do several
computers talk to. The functions here answer them from the latest snapshot each host sent, so the
answer is as current as the agents are. They take plain rows and return plain data; the queries
that feed them are in api/fleet.py.
"""

import statistics
from datetime import datetime, timedelta
from typing import Any, NamedTuple

from . import posture, sanitize
from .detection import SEVERITY_WEIGHT, _is_external, _is_internal, _networks, _num, risk_score


class Snap(NamedTuple):
    """The latest snapshot of one kind from one host."""

    host_id: str
    hostname: str
    kind: str
    payload: Any
    ts: datetime | None = None


HUNT_LIMIT = 300
INVENTORY_LIMIT = 500
ENDPOINT_LIMIT = 200
GRAPH_ENDPOINTS = 28


def _processes(snap: Snap) -> list[dict[str, Any]]:
    return sanitize.records(snap.payload) if snap.kind == "processes" else []


def _sockets(snap: Snap, key: str) -> list[dict[str, Any]]:
    return sanitize.records(sanitize.mapping(snap.payload).get(key)) if snap.kind == "connections" else []


def _startup(snap: Snap) -> list[dict[str, Any]]:
    return sanitize.records(sanitize.mapping(snap.payload).get("startup_items")) if snap.kind == "security" else []


def _loopback(address: str) -> bool:
    return address.startswith("127.") or address == "::1"


def hunt(snapshots: list[Snap], query: str, limit: int = HUNT_LIMIT) -> dict[str, Any]:
    """Everything the fleet currently reports that matches a search term.

    Text is matched anywhere in names, paths, users, commands and addresses, without regard to case.
    A term made of digits is a port or a process identifier and must match one exactly: "44" should
    not return every port and identifier that contains those digits.
    """
    needle = query.strip().lower()
    numeric = int(needle) if needle.isdigit() else None
    items: list[dict[str, Any]] = []
    counts = {"process": 0, "connection": 0, "listening": 0, "startup": 0}
    hosts: set[str] = set()

    def matches(texts: tuple[Any, ...], numbers: tuple[Any, ...]) -> bool:
        if numeric is not None:
            return any(int(_num(number, -1)) == numeric for number in numbers)
        return any(needle in str(text or "").lower() for text in texts)

    def add(kind: str, snap: Snap, title: str, detail: str, extra: dict[str, Any]) -> None:
        counts[kind] += 1
        hosts.add(snap.host_id)
        if len(items) < limit:
            items.append({"type": kind, "host_id": snap.host_id, "hostname": snap.hostname, "title": title,
                          "detail": detail, "seen": snap.ts, **extra})

    if needle:
        for snap in snapshots:
            for proc in _processes(snap):
                if matches((proc.get("name"), proc.get("exe"), proc.get("user")), (proc.get("pid"),)):
                    add("process", snap, str(proc.get("name") or ""), str(proc.get("exe") or ""),
                        {"pid": proc.get("pid"), "user": proc.get("user")})
            for conn in _sockets(snap, "connections"):
                if matches((conn.get("remote_ip"), conn.get("process")), (conn.get("remote_port"), conn.get("pid"))):
                    add("connection", snap, f"{conn.get('remote_ip')}:{conn.get('remote_port')}",
                        str(conn.get("process") or ""), {"pid": conn.get("pid")})
            for sock in _sockets(snap, "listening"):
                if matches((sock.get("process"), sock.get("ip")), (sock.get("port"), sock.get("pid"))):
                    add("listening", snap, f"{sock.get('ip')}:{sock.get('port')}", str(sock.get("process") or ""),
                        {"pid": sock.get("pid")})
            for item in _startup(snap):
                if numeric is None and matches((item.get("name"), item.get("command")), ()):
                    add("startup", snap, str(item.get("name") or ""), str(item.get("command") or ""), {})
    total = sum(counts.values())
    return {"query": query.strip(), "total": total, "truncated": total > len(items), "hosts": len(hosts),
            "counts": counts, "items": items}


def exposure(snapshots: list[Snap], t: dict[str, Any]) -> dict[str, Any]:
    """Every port the fleet accepts connections on from outside the computer, with the hosts behind it."""
    risky = set(t["risky_listening_ports"])
    ports: dict[tuple[str, int], dict[str, Any]] = {}
    reporting: set[str] = set()
    for snap in snapshots:
        if snap.kind == "connections":
            reporting.add(snap.host_id)
        for sock in _sockets(snap, "listening"):
            port = int(_num(sock.get("port")))
            address = str(sock.get("ip") or "")
            if not port or _loopback(address):
                continue
            protocol = str(sock.get("protocol") or "TCP")
            entry = ports.setdefault((protocol, port), {"protocol": protocol, "port": port, "risky": port in risky, "hosts": {}})
            entry["hosts"].setdefault(snap.host_id, {
                "host_id": snap.host_id, "hostname": snap.hostname, "process": str(sock.get("process") or ""), "ip": address,
            })
    items = []
    for entry in ports.values():
        hosts = sorted(entry["hosts"].values(), key=lambda host: host["hostname"])
        items.append({**entry, "hosts": hosts, "host_count": len(hosts),
                      "processes": sorted({host["process"] for host in hosts if host["process"]})})
    items.sort(key=lambda item: (not item["risky"], -item["host_count"], item["port"]))
    return {"hosts": len(reporting), "ports": len(items), "risky": sum(1 for item in items if item["risky"]),
            "items": items[:INVENTORY_LIMIT]}


def process_inventory(snapshots: list[Snap], t: dict[str, Any]) -> dict[str, Any]:
    """Which programs run on how many computers. What runs on one computer only is worth a look.

    Agents report the processes that use the most resources, not all of them, so a program missing
    from a host here is not proof that it does not run there.
    """
    watch = [str(name).lower() for name in t["suspicious_processes"]]
    names: dict[str, dict[str, Any]] = {}
    reporting: set[str] = set()
    for snap in snapshots:
        if snap.kind != "processes":
            continue
        reporting.add(snap.host_id)
        for proc in _processes(snap):
            name = str(proc.get("name") or "")
            if not name:
                continue
            entry = names.setdefault(name.lower(), {"name": name, "instances": 0, "hosts": {}, "paths": set(), "users": set()})
            entry["instances"] += 1
            entry["hosts"][snap.host_id] = snap.hostname
            if proc.get("exe"):
                entry["paths"].add(str(proc["exe"]))
            if proc.get("user"):
                entry["users"].add(str(proc["user"]))
    total = len(reporting)
    items = []
    for key, entry in names.items():
        count = len(entry["hosts"])
        ordered = sorted(entry["hosts"].items(), key=lambda host: host[1])
        items.append({
            "name": entry["name"], "instances": entry["instances"], "host_count": count,
            "hosts": [{"host_id": host_id, "hostname": hostname} for host_id, hostname in ordered[:10]],
            "paths": sorted(entry["paths"])[:3], "users": sorted(entry["users"])[:3],
            "flagged": any(word and word in key for word in watch),
            # With fewer than three hosts every program is on "one host only"; that says nothing.
            "rare": total >= 3 and count == 1,
        })
    items.sort(key=lambda item: (not item["flagged"], not item["rare"], item["host_count"], item["name"].lower()))
    return {"hosts": total, "programs": len(items), "rare": sum(1 for item in items if item["rare"]),
            "flagged": sum(1 for item in items if item["flagged"]), "items": items[:INVENTORY_LIMIT]}


def network_map(snapshots: list[Snap], t: dict[str, Any]) -> dict[str, Any]:
    """The remote addresses the fleet is connected to right now, and which hosts share them."""
    blocked = _networks(t["blocked_addresses"])
    watched = set(t["suspicious_ports"]) | set(t["mining_ports"])
    endpoints: dict[str, dict[str, Any]] = {}
    names: dict[str, str] = {}
    for snap in snapshots:
        for conn in _sockets(snap, "connections"):
            address = str(conn.get("remote_ip") or "")
            if not _is_external(address):
                continue
            names[snap.host_id] = snap.hostname
            port = int(_num(conn.get("remote_port")))
            entry = endpoints.setdefault(address, {"address": address, "connections": 0, "hosts": {}, "ports": set(), "processes": set()})
            entry["connections"] += 1
            entry["hosts"][snap.host_id] = entry["hosts"].get(snap.host_id, 0) + 1
            if port:
                entry["ports"].add(port)
            if conn.get("process"):
                entry["processes"].add(str(conn["process"]))

    def reason(entry: dict[str, Any]) -> str | None:
        target = _networks([entry["address"]])
        if target and any(target[0].version == network.version and target[0].subnet_of(network) for network in blocked):
            return "blocked"
        return "port" if entry["ports"] & watched else None

    items = []
    for entry in endpoints.values():
        items.append({
            "address": entry["address"], "connections": entry["connections"], "host_count": len(entry["hosts"]),
            "hosts": [{"host_id": host_id, "hostname": names[host_id], "connections": count}
                      for host_id, count in sorted(entry["hosts"].items(), key=lambda h: names[h[0]])],
            "ports": sorted(entry["ports"])[:12], "processes": sorted(entry["processes"])[:6],
            "scope": "internal" if _is_internal(entry["address"]) else "public", "flag": reason(entry),
        })
    items.sort(key=lambda item: (item["flag"] is None, -item["host_count"], -item["connections"], item["address"]))
    shown = items[:GRAPH_ENDPOINTS]
    linked = {host["host_id"] for item in shown for host in item["hosts"]}
    return {
        "endpoints": len(items), "hosts": len(names), "connections": sum(item["connections"] for item in items),
        "shared": sum(1 for item in items if item["host_count"] > 1), "flagged": sum(1 for item in items if item["flag"]),
        "items": items[:ENDPOINT_LIMIT],
        "graph": {
            "hosts": [{"id": host_id, "name": names[host_id]} for host_id in sorted(linked, key=lambda h: names[h])],
            "endpoints": [{"address": item["address"], "scope": item["scope"], "flag": item["flag"],
                           "connections": item["connections"]} for item in shown],
            "edges": [{"host_id": host["host_id"], "address": item["address"], "connections": host["connections"]}
                      for item in shown for host in item["hosts"]],
        },
    }


def fleet_posture(
    hosts: list[tuple[str, str]], snapshots: list[Snap], metrics: dict[str, Any], t: dict[str, Any],
    own: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """The hardening score of every host, and the checks that fail most often across the fleet.

    own holds the thresholds of the hosts a profile applies to; t is used for all others.
    """
    by_host: dict[str, dict[str, Any]] = {}
    for snap in snapshots:
        by_host.setdefault(snap.host_id, {})[snap.kind] = snap.payload
    rows: list[dict[str, Any]] = []
    failing: dict[str, dict[str, Any]] = {}
    grades = dict.fromkeys("ABCDF", 0)
    for host_id, hostname in hosts:
        found = by_host.get(host_id, {})
        result = posture.evaluate(found.get("security"), found.get("connections"), metrics.get(host_id), (own or {}).get(host_id, t))
        if result["score"] is None:
            continue
        grades[result["grade"]] += 1
        failed = [check for check in result["checks"] if check["status"] == posture.FAIL]
        for check in failed:
            entry = failing.setdefault(check["key"], {"key": check["key"], "title": check["title"], "weight": check["weight"], "hosts": 0})
            entry["hosts"] += 1
        rows.append({"host_id": host_id, "hostname": hostname, "score": result["score"], "grade": result["grade"],
                     "failed": [check["title"] for check in failed]})
    rows.sort(key=lambda row: (row["score"], row["hostname"]))
    scores = [row["score"] for row in rows]
    average = round(sum(scores) / len(scores)) if scores else None
    return {
        "average": average, "grade": posture.grade(average) if average is not None else None,
        "evaluated": len(rows), "hosts": len(hosts), "grades": grades,
        "failing": sorted(failing.values(), key=lambda item: (-item["hosts"], -item["weight"])),
        "items": rows,
    }


def risk_trend(alerts: list[Any], host_count: int, start: datetime, end: datetime,
               buckets: int = 96) -> list[dict[str, Any]]:
    """The risk of the fleet over time, replayed from when each alert was opened and closed.

    alerts holds (host, severity, opened, closed). At each moment the risk of a host is what the risk
    score would have been then: the capped sum of the weights of the alerts that were active.
    """
    step = (end - start) / buckets
    points = []
    for index in range(1, buckets + 1):
        moment = start + step * index
        per_host: dict[str, list[str]] = {}
        for host_id, severity, opened, closed in alerts:
            if opened <= moment and (closed is None or closed > moment):
                per_host.setdefault(host_id, []).append(severity)
        scores = [risk_score(severities) for severities in per_host.values()]
        active = [severity for severities in per_host.values() for severity in severities]
        points.append({
            "t": moment, "average": round(sum(scores) / host_count, 1) if host_count else 0.0,
            "highest": max(scores, default=0), "alerts": len(active),
            "serious": sum(1 for severity in active if SEVERITY_WEIGHT.get(severity, 0) >= SEVERITY_WEIGHT["high"]),
        })
    return points


def _duration(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"count": 0, "median_seconds": None, "mean_seconds": None}
    return {"count": len(values), "median_seconds": round(statistics.median(values)), "mean_seconds": round(statistics.fmean(values))}


def response_metrics(alerts: list[Any], now: datetime) -> dict[str, Any]:
    """How quickly alerts are picked up and closed.

    Each row exposes severity, status, first_seen, acknowledged_at, resolved_at and resolved_by.
    Alerts the system closed by itself (the condition cleared) say nothing about how fast people
    respond and are counted separately.
    """
    acknowledge: list[float] = []
    resolve: dict[str, list[float]] = {}
    automatic = 0
    waiting: list[float] = []
    for alert in alerts:
        if alert.acknowledged_at is not None:
            acknowledge.append(max((alert.acknowledged_at - alert.first_seen).total_seconds(), 0.0))
        if alert.status == "resolved" and alert.resolved_at is not None:
            if alert.resolved_by == "sistem":
                automatic += 1
            else:
                resolve.setdefault(alert.severity, []).append(max((alert.resolved_at - alert.first_seen).total_seconds(), 0.0))
        elif alert.status == "open":
            waiting.append((now - alert.first_seen).total_seconds())
    resolved = [value for values in resolve.values() for value in values]
    return {
        "opened": len(alerts), "closed_by_system": automatic, "closed_by_operator": len(resolved),
        "acknowledge": _duration(acknowledge), "resolve": _duration(resolved),
        "resolve_by_severity": {severity: _duration(values) for severity, values in sorted(resolve.items())},
        "waiting": len(waiting), "waiting_over_day": sum(1 for age in waiting if age > timedelta(days=1).total_seconds()),
        "oldest_waiting_seconds": round(max(waiting)) if waiting else None,
    }

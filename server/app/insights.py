"""What happened around an alert, which accounts are under attack and which rules keep firing.

An analyst can follow the measurements behind an alert, put changes of state and investigation
notes alongside the events of a host, or look across the fleet for repeated sign-in failures.
The functions here take plain rows and return plain data. The caller supplies the period and
the rows to examine.
"""

import statistics
from collections import Counter
from datetime import datetime, timedelta
from typing import Any

from . import rules
from .detection import _is_internal

SPRAY_USERS = 5
BRUTE_FAILURES = 10
FLAP_MIN = 5
FLAP_SECONDS = 600

AUTH_KINDS = frozenset({
    "auth_failure", "account_locked", "account_created", "account_deleted", "group_changed", "privilege_use",
    "audit_cleared", "audit_policy_changed",
})

METRICS: dict[str, tuple[str, str, str, str | None]] = {
    "perf.cpu": ("cpu", "İşlemci kullanımı", "%", "cpu_percent"),
    "perf.memory": ("mem", "Bellek kullanımı", "%", "memory_percent"),
    "perf.disk": ("disk", "Disk kullanımı", "%", "disk_percent"),
    "perf.temperature": ("temperature", "Sıcaklık", "°C", "temperature_c"),
    "perf.swap": ("swap", "Takas alanı kullanımı", "%", "swap_percent"),
    "anomaly.cpu": ("cpu", "İşlemci kullanımı", "%", None),
    "anomaly.memory": ("mem", "Bellek kullanımı", "%", None),
    "anomaly.upload": ("net_sent_rate", "Gönderilen veri", "B/s", None),
    "anomaly.processes": ("process_count", "Süreç sayısı", "", None),
    "trend.memory": ("mem", "Bellek kullanımı", "%", None),
    "trend.disk": ("disk", "Disk kullanımı", "%", None),
}
_METRICS_BY_LENGTH = sorted(METRICS, key=len, reverse=True)


def metric_for(rule_key: str, t: dict[str, Any]) -> dict[str, Any] | None:
    """The measurement that explains why a rule fired, and its fixed threshold if it has one."""
    for family in _METRICS_BY_LENGTH:
        if rule_key == family or rule_key.startswith(family + "."):
            column, label, unit, setting = METRICS[family]
            return {"column": column, "label": label, "unit": unit,
                    "threshold": t[setting] if setting is not None else None}
    return None


def evidence_window(first_seen: datetime, last_seen: datetime, resolved_at: datetime | None,
                    now: datetime) -> dict[str, datetime]:
    """How far to look on either side of an alert for measurements and nearby events."""
    return {
        "metric_start": first_seen - timedelta(minutes=30),
        "metric_end": min(now, resolved_at + timedelta(minutes=10)) if resolved_at is not None else now,
        "event_start": first_seen - timedelta(minutes=15),
        "event_end": min(now, last_seen + timedelta(minutes=15)),
    }


def downsample(points: list[tuple[datetime, float | None]], limit: int = 240) -> list[dict[str, Any]]:
    """Average consecutive measurements, keeping the time of the last reading in each group."""
    if limit <= 0:
        return []
    readings = [(stamp, value) for stamp, value in points if value is not None]
    size = max(1, (len(readings) + limit - 1) // limit)
    items = []
    for index in range(0, len(readings), size):
        group = readings[index:index + size]
        items.append({"t": group[-1][0], "value": round(statistics.fmean(value for _, value in group), 2)})
    return items


def auth_watch(events: list[Any], start: datetime, end: datetime, buckets: int = 48) -> dict[str, Any]:
    """Where sign-ins fail and which accounts and addresses appear together.

    Trying many accounts from one address and trying the same account repeatedly leave different
    traces. A local sign-in can tell us the account even when there is no remote address.
    """
    if buckets <= 0:
        raise ValueError("Dilim sayısı sıfırdan büyük olmalı.")
    span = end - start
    points: list[dict[str, Any]] = [
        {"t": start + span * index / buckets, "failures": 0, "other": 0}
        for index in range(1, buckets + 1)
    ]
    kinds: Counter[str] = Counter()
    pairs: Counter[tuple[str, str]] = Counter()
    users: dict[str, dict[str, Any]] = {}
    addresses: dict[str, dict[str, Any]] = {}
    hosts: dict[str, dict[str, Any]] = {}
    recent: list[dict[str, Any]] = []

    for event in events:
        details = event.details or {}
        kind = str(details.get("kind") or "")
        if kind not in AUTH_KINDS or not start <= event.ts <= end:
            continue
        user = str(details.get("user") or "").strip()
        address = str(details.get("address") or "").strip()
        kinds[kind] += 1
        field = "failures" if kind == "auth_failure" else "other"
        index = min(buckets - 1, (event.ts - start) * buckets // span) if span else 0
        points[index][field] += 1
        host = hosts.setdefault(event.host_id, {
            "host_id": event.host_id, "hostname": event.hostname, "failures": 0, "other": 0,
        })
        host[field] += 1
        recent.append({"t": event.ts, "host_id": event.host_id, "hostname": event.hostname,
                       "kind": kind, "user": user, "address": address})
        if kind != "auth_failure":
            continue
        if user:
            pairs[user, address] += 1
            account = users.setdefault(user, {
                "user": user, "failures": 0, "hosts": set(), "addresses": set(), "last_seen": event.ts,
            })
            account["failures"] += 1
            account["hosts"].add(event.host_id)
            account["last_seen"] = max(account["last_seen"], event.ts)
            if address:
                account["addresses"].add(address)
        if address:
            source = addresses.setdefault(address, {
                "address": address, "failures": 0, "users": set(), "hosts": set(), "last_seen": event.ts,
            })
            source["failures"] += 1
            source["hosts"].add(event.host_id)
            source["last_seen"] = max(source["last_seen"], event.ts)
            if user:
                source["users"].add(user)

    ranked_users = [
        {**entry, "hosts": len(entry["hosts"]), "addresses": len(entry["addresses"])}
        for entry in users.values()
    ]
    ranked_users.sort(key=lambda item: (-item["failures"], item["user"]))
    ranked_addresses = [
        {**entry, "users": len(entry["users"]), "hosts": len(entry["hosts"]),
         "scope": "internal" if _is_internal(entry["address"]) else "public"}
        for entry in addresses.values()
    ]
    ranked_addresses.sort(key=lambda item: (-item["failures"], item["address"]))
    spray = [
        {"address": entry["address"], "users": entry["users"], "failures": entry["failures"]}
        for entry in ranked_addresses if entry["users"] >= SPRAY_USERS
    ]
    brute = [
        {"user": user, "address": address, "failures": count}
        for (user, address), count in sorted(pairs.items(), key=lambda pair: (-pair[1], pair[0]))
        if count >= BRUTE_FAILURES
    ]
    recent.sort(key=lambda item: item["t"], reverse=True)
    return {
        "total": sum(kinds.values()), "failures": kinds["auth_failure"], "kinds": dict(kinds), "points": points,
        "users": ranked_users[:10], "addresses": ranked_addresses[:10],
        "hosts": sorted(hosts.values(), key=lambda item: (-item["failures"], item["hostname"])),
        "spray": spray, "brute": brute, "recent": recent[:50],
    }


def _muted(key: str, prefixes: list[str]) -> bool:
    return any(key.startswith(prefix) or prefix.startswith(key + ".") for prefix in prefixes)


def rule_activity(alerts: list[Any], mutes: list[Any], now: datetime) -> dict[str, Any]:
    """How often each rule fired and how long its alerts stayed open.

    A condition that repeatedly clears by itself soon after it appears can keep an operator busy
    even when there is little left to investigate.
    """
    # A mute made from an alert names the full key of that alert on one host; it still silences part of the rule.
    prefixes = [mute.rule_prefix for mute in mutes if mute.until > now]
    groups: dict[str, list[Any]] = {}
    catalogue: dict[str, rules.Rule] = {}
    for alert in alerts:
        rule = rules.find_rule(alert.rule_key)
        key = rule.key if rule is not None else alert.rule_key
        groups.setdefault(key, []).append(alert)
        if rule is not None:
            catalogue[key] = rule

    items: list[dict[str, Any]] = []
    for key, rows in groups.items():
        rule = catalogue.get(key)
        durations: list[float] = []
        automatic = 0
        operator = 0
        quick = 0
        for alert in rows:
            if alert.status != "resolved":
                continue
            if alert.resolved_by == "sistem":
                automatic += 1
            else:
                operator += 1
            if alert.resolved_at is not None:
                seconds = max((alert.resolved_at - alert.first_seen).total_seconds(), 0.0)
                durations.append(seconds)
                if alert.resolved_by == "sistem" and seconds <= FLAP_SECONDS:
                    quick += 1
        fired = len(rows)
        items.append({
            "key": key, "title": rule.title if rule else key, "category": rule.category if rule else "",
            "severity": rule.severity if rule else "", "kind": rule.kind if rule else "",
            "fired": fired, "hosts": len({alert.host_id for alert in rows}),
            "active": fired - automatic - operator, "closed_by_system": automatic, "closed_by_operator": operator,
            "repeats": sum(alert.count for alert in rows),
            "median_open_seconds": statistics.median(durations) if durations else None,
            "last_fired": max(alert.first_seen for alert in rows), "muted": _muted(key, prefixes),
            "flapping": fired >= FLAP_MIN and quick * 5 >= fired * 4,
        })
    items.sort(key=lambda item: (-item["fired"], item["key"]))
    return {
        "rules_total": len(rules.RULES), "rules_fired": len(items), "rules_silent": len(rules.RULES) - len(catalogue),
        "alerts": len(alerts), "flapping": sum(1 for item in items if item["flapping"]), "items": items,
    }


def timeline(alerts: list[Any], notes: list[Any], events: list[Any], start: datetime, end: datetime,
             limit: int = 300) -> dict[str, Any]:
    """What happened on a host, with the investigation alongside the events that prompted it.

    The hourly counts cover the whole period even when only the most recent entries fit on the page.
    """
    items: list[dict[str, Any]] = []
    counts = dict.fromkeys(("alert_opened", "alert_acknowledged", "alert_resolved", "note", "event"), 0)
    hours: dict[datetime, dict[str, Any]] = {}
    hour = start.replace(minute=0, second=0, microsecond=0)
    while hour <= end:
        hours[hour] = {"t": hour, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        hour += timedelta(hours=1)

    def add(stamp: datetime | None, kind: str, severity: str, title: str, detail: str = "",
            actor: str | None = None, alert_id: Any = None) -> None:
        if stamp is None or not start <= stamp <= end:
            return
        items.append({"t": stamp, "type": kind, "severity": severity, "title": title,
                      "detail": detail, "actor": actor, "alert_id": alert_id})
        counts[kind] += 1
        bucket = hours[stamp.replace(minute=0, second=0, microsecond=0)]
        bucket[severity if severity in bucket else "info"] += 1

    for alert in alerts:
        add(alert.first_seen, "alert_opened", alert.severity, alert.title, alert.description, alert_id=alert.id)
        add(alert.acknowledged_at, "alert_acknowledged", "info", alert.title,
            actor=alert.acknowledged_by, alert_id=alert.id)
        detail = "Koşul ortadan kalktı" if alert.resolved_by == "sistem" else "Yönetici kapattı"
        add(alert.resolved_at, "alert_resolved", "info", alert.title, detail, alert.resolved_by, alert.id)
    for note in notes:
        add(note.ts, "note", "info", "İnceleme notu", note.text, note.username, note.alert_id)
    for event in events:
        if event.category != "alert" and event.severity != "info":
            add(event.ts, "event", event.severity, event.message)

    items.sort(key=lambda item: item["t"], reverse=True)
    shown = items[:max(0, limit)]
    return {"items": shown, "truncated": len(items) > len(shown), "buckets": list(hours.values()), "counts": counts}

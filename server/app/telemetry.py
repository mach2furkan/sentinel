"""Counters of the running server process, exposed in the Prometheus text format."""

import math
import time
from collections import defaultdict, deque
from typing import Any

started_at = time.time()
requests_total: dict[tuple[str, int], int] = defaultdict(int)
ingest_seconds_sum = 0.0
ingest_count = 0
recent_ingest: deque[tuple[float, float]] = deque(maxlen=600)
alerts_opened_total: dict[str, int] = defaultdict(int)
rejected_oversize_total = 0
duplicate_events_total = 0
history_cache: dict[str, int] = defaultdict(int)


def observe_request(group: str, status: int, seconds: float) -> None:
    global ingest_seconds_sum, ingest_count
    requests_total[(group, status)] += 1
    if group == "ingest" and status < 400:
        ingest_seconds_sum += seconds
        ingest_count += 1
        recent_ingest.append((time.time(), seconds))


def percentile(values: list[float], q: float) -> float | None:
    """The observation at the nearest rank for a fraction between zero and one."""
    if not values:
        return None
    rank = min(len(values), max(1, math.ceil(q * len(values))))
    return sorted(values)[rank - 1]


def ingest_stats(now: float | None = None) -> dict[str, Any]:
    """How many reports arrived in the last five minutes and how long recent reports took."""
    moment = time.time() if now is None else now
    observations = list(recent_ingest)
    values = [seconds * 1000 for _, seconds in observations]
    p50 = percentile(values, 0.50)
    p95 = percentile(values, 0.95)
    return {
        "count_total": ingest_count,
        "per_minute": round(sum(1 for stamp, _ in observations if moment - 300 <= stamp <= moment) / 5, 1),
        "p50_ms": round(p50, 1) if p50 is not None else None,
        "p95_ms": round(p95, 1) if p95 is not None else None,
        "max_ms": round(max(values), 1) if values else None,
        "mean_ms": round(sum(values) / len(values), 1) if values else None,
    }


def requests_summary() -> list[dict[str, Any]]:
    """Requests served and errors returned by each group of routes."""
    groups: dict[str, dict[str, Any]] = {}
    for (group, status), count in requests_total.items():
        entry = groups.setdefault(group, {"group": group, "total": 0, "errors": 0})
        entry["total"] += count
        if status >= 400:
            entry["errors"] += count
    return [groups[group] for group in sorted(groups)]


def cache_hit_ratio() -> float | None:
    """The share of history lookups answered from memory."""
    hits = history_cache.get("hit", 0)
    total = hits + history_cache.get("miss", 0)
    return hits / total if total else None


def route_group(path: str) -> str:
    if path == "/api/agent/ingest":
        return "ingest"
    if path.startswith("/api/agent/"):
        return "agent"
    if path.startswith("/api/"):
        return "api"
    return "web"


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render(gauges: list[tuple[str, str, dict[str, str], float]]) -> str:
    """gauges holds (name, help, labels, value) for values read from the database at scrape time."""
    lines: list[str] = []
    seen: set[str] = set()

    def emit(name: str, kind: str, text: str, labels: dict[str, str], value: float) -> None:
        if name not in seen:
            seen.add(name)
            lines.append(f"# HELP {name} {text}")
            lines.append(f"# TYPE {name} {kind}")
        label_text = ",".join(f'{key}="{_escape(str(item))}"' for key, item in labels.items())
        lines.append(f"{name}{{{label_text}}} {value:g}" if label_text else f"{name} {value:g}")

    for name, text, labels, value in gauges:
        emit(name, "gauge", text, labels, value)
    emit("sentinel_uptime_seconds", "gauge", "Seconds since the server process started.", {}, time.time() - started_at)
    for (group, status), count in sorted(requests_total.items()):
        emit("sentinel_http_requests_total", "counter", "HTTP requests handled, by route group and status.",
             {"group": group, "status": str(status)}, count)
    emit("sentinel_ingest_duration_seconds_sum", "counter", "Total time spent handling agent reports.", {}, ingest_seconds_sum)
    emit("sentinel_ingest_duration_seconds_count", "counter", "Agent reports handled successfully.", {}, ingest_count)
    for severity, count in sorted(alerts_opened_total.items()):
        emit("sentinel_alerts_opened_total", "counter", "Alerts opened since the process started.", {"severity": severity}, count)
    emit("sentinel_rejected_oversize_total", "counter", "Requests rejected for exceeding the body size limit.", {},
         rejected_oversize_total)
    emit("sentinel_duplicate_events_total", "counter", "Events left out because an earlier report already delivered them.",
         {}, duplicate_events_total)
    for outcome in ("hit", "miss"):
        emit("sentinel_history_cache_total", "counter", "Reports whose history was in memory (hit) or read in full (miss).",
             {"outcome": outcome}, history_cache[outcome])
    return "\n".join(lines) + "\n"

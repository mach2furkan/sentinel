"""Rules of the asset register, of the response trend and of the threshold suggestions, without a database."""

import math
from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime, timedelta
from statistics import median
from typing import Any

CRITICALITY = {"low": 0.5, "normal": 1.0, "high": 1.5, "critical": 2.0}
CRITICALITY_LABEL = {"low": "Düşük", "normal": "Normal", "high": "Yüksek", "critical": "Kritik"}


def priority(risk: int, criticality: str) -> int:
    """The risk of a computer weighed with how much depends on it: which one to look at first."""
    return min(100, round(risk * CRITICALITY.get(criticality, 1.0)))


# Response trend ---------------------------------------------------------------------------------

SYSTEM = "sistem"


def _middle(values: list[float]) -> float | None:
    return round(median(values), 1) if values else None


def response_trend(rows: Iterable[tuple[Any, ...]], now: datetime, weeks: int) -> list[dict[str, Any]]:
    """Per week, counted back from now: alerts opened, how fast people took them up and closed them, false alarms.

    A row is (first seen, taken up, closed, closed by, resolution). Alerts that closed by themselves say
    nothing about the speed of people and are left out of the closing time.
    """
    start = now - timedelta(weeks=weeks)
    opened: dict[int, int] = defaultdict(int)
    taken: dict[int, list[float]] = defaultdict(list)
    closed: dict[int, list[float]] = defaultdict(list)
    judged: dict[int, list[bool]] = defaultdict(list)
    for first_seen, taken_at, closed_at, closed_by, resolution in rows:
        week = math.floor((first_seen - start) / timedelta(weeks=1))
        if not 0 <= week < weeks:
            continue
        opened[week] += 1
        if taken_at is not None:
            taken[week].append((taken_at - first_seen).total_seconds() / 60)
        if closed_at is not None and closed_by != SYSTEM:
            closed[week].append((closed_at - first_seen).total_seconds() / 60)
        if resolution:
            judged[week].append(resolution == "false_positive")
    return [{
        "start": start + timedelta(weeks=week), "opened": opened[week],
        "ack_minutes": _middle(taken[week]), "resolve_minutes": _middle(closed[week]), "resolved": len(closed[week]),
        "false_share": round(100 * sum(judged[week]) / len(judged[week]), 1) if judged[week] else None,
    } for week in range(weeks)]


# Threshold suggestions -------------------------------------------------------------------------------

# Threshold, the rule it belongs to, the column that is measured, its name and unit and the highest value that makes sense.
TUNABLE: tuple[tuple[str, str, str, str, str, int], ...] = (
    ("cpu_percent", "perf.cpu", "cpu", "İşlemci", "%", 98),
    ("memory_percent", "perf.memory", "mem", "Bellek", "%", 98),
    ("disk_percent", "perf.disk", "disk", "Disk doluluğu", "%", 98),
    ("swap_percent", "perf.swap", "swap", "Takas alanı", "%", 98),
    ("temperature_c", "perf.temperature", "temperature", "Sıcaklık", "°C", 105),
)
# Alerts someone judged before their number says anything, and the share of noise from which a threshold is too low.
JUDGED_MINIMUM = 3
NOISE_SHARE = 0.5
# Measurements needed before a threshold is called too high: about a day of one computer.
SAMPLES_MINIMUM = 5000
SLACK = 25


def suggest(
    current: float, p99: float | None, samples: int, alerts: int, judged: int, noise: int, highest: int,
) -> dict[str, Any]:
    """Whether a threshold fits what was measured and how its alerts were judged.

    p99 is the level the busiest computer stays below 99 percent of the time.
    """
    if p99 is None or samples == 0:
        return {"action": "none", "value": None, "reason": "Bu ölçüm için henüz veri yok."}
    if judged >= JUDGED_MINIMUM and noise / judged >= NOISE_SHARE:
        value = min(highest, math.ceil(p99) + 2)
        share = round(100 * noise / judged)
        if value > current:
            return {"action": "raise", "value": value,
                    "reason": f"Değerlendirilen {judged} uyarının %{share} kadarı gerçek tehdit değildi."}
        return {"action": "profile", "value": None,
                "reason": f"Değerlendirilen {judged} uyarının %{share} kadarı gürültü, ancak eşik ölçümlerin zaten üzerinde. "
                          "Gürültü üreten bilgisayarlara etiketle ayrı bir eşik profili tanımlayın."}
    if alerts == 0 and samples >= SAMPLES_MINIMUM and p99 + SLACK < current:
        return {"action": "lower", "value": math.ceil((p99 + current) / 2),
                "reason": "Hiç uyarı üretmedi ve ölçümler eşiğin çok altında; bir sorun geç fark edilebilir."}
    return {"action": "keep", "value": None, "reason": "Eşik ölçümlerle uyumlu."}

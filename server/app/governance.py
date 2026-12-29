"""Figures for the people who answer for the operation: response targets, rule quality, compliance, summaries.

Everything is computed from what the server recorded; the functions here take plain rows.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from statistics import median
from typing import Any

from . import clock, posture

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_NAMES = {"critical": "kritik", "high": "yüksek", "medium": "orta", "low": "düşük"}
SYSTEM = "sistem"
RESOLUTIONS = {
    "true_positive": "Gerçek tehdit", "false_positive": "Yanlış alarm", "expected": "Beklenen etkinlik", "test": "Deneme",
}
# Fewer judged alerts than this say nothing about a rule.
QUALITY_MINIMUM = 3
NOISY_SHARE = 0.5


@dataclass(frozen=True)
class AlertRow:
    id: int
    host_id: str
    hostname: str
    rule_key: str
    title: str
    severity: str
    status: str
    first_seen: datetime
    acknowledged_at: datetime | None
    resolved_at: datetime | None
    resolved_by: str | None
    assigned_to: str | None
    resolution: str | None


# Response targets -------------------------------------------------------------------


def _taken_up(row: AlertRow) -> datetime | None:
    """When a person first reacted: took the alert up, or closed it right away."""
    if row.acknowledged_at:
        return row.acknowledged_at
    return row.resolved_at if row.resolved_by != SYSTEM else None


def _outcome(done: datetime | None, row: AlertRow, minutes: float, now: datetime, ended: bool) -> str | None:
    """met, missed, waiting, or None when the alert went away by itself before the target ran out."""
    due = row.first_seen + timedelta(minutes=minutes)
    if done is not None:
        return "met" if done <= due else "missed"
    if ended:
        return "missed" if row.resolved_at and row.resolved_at > due else None
    return "missed" if now > due else "waiting"


def _share(met: int, missed: int) -> float | None:
    return round(met * 100 / (met + missed), 1) if met + missed else None


def sla_report(rows: Iterable[AlertRow], targets: dict[str, dict[str, int]], now: datetime) -> dict[str, Any]:
    table: dict[str, dict[str, Any]] = {
        severity: {"ack": {"met": 0, "missed": 0, "waiting": 0}, "resolve": {"met": 0, "missed": 0, "waiting": 0}, "alerts": 0}
        for severity in SEVERITIES
    }
    breaches: list[dict[str, Any]] = []
    for row in rows:
        if row.severity not in table:
            continue
        target, entry = targets[row.severity], table[row.severity]
        entry["alerts"] += 1
        ended = row.status == "resolved"
        outcomes = {
            "ack": _outcome(_taken_up(row), row, target["ack"], now, ended),
            "resolve": _outcome(row.resolved_at, row, target["resolve"], now, ended),
        }
        for stage, outcome in outcomes.items():
            if outcome:
                entry[stage][outcome] += 1
        late = [stage for stage, outcome in outcomes.items() if outcome == "missed"]
        # Only what someone can still act on: the stage that is late and not done yet.
        open_stage = "resolve" if "resolve" in late else "ack" if "ack" in late and _taken_up(row) is None else None
        if not ended and open_stage:
            due = row.first_seen + timedelta(minutes=target[open_stage])
            breaches.append({
                "alert_id": row.id, "host_id": row.host_id, "hostname": row.hostname, "title": row.title,
                "severity": row.severity, "assigned_to": row.assigned_to, "stage": open_stage, "due": due,
                "overdue_seconds": round((now - due).total_seconds()),
            })
    breaches.sort(key=lambda item: (SEVERITIES.index(item["severity"]), -item["overdue_seconds"]))
    totals = {}
    for stage in ("ack", "resolve"):
        met = sum(entry[stage]["met"] for entry in table.values())
        missed = sum(entry[stage]["missed"] for entry in table.values())
        totals[stage] = {"met": met, "missed": missed, "share": _share(met, missed)}
    return {
        "severities": [
            {"severity": severity, "target": targets[severity], **entry,
             "ack_share": _share(entry["ack"]["met"], entry["ack"]["missed"]),
             "resolve_share": _share(entry["resolve"]["met"], entry["resolve"]["missed"])}
            for severity, entry in table.items()
        ],
        "totals": totals, "breaches": breaches[:100], "breach_count": len(breaches),
    }


# Rule quality -----------------------------------------------------------------------


def rule_quality(counts: Iterable[tuple[str, str | None, int]], titles: dict[str, str]) -> list[dict[str, Any]]:
    """How the closed alerts of each rule were judged. counts holds (rule family, resolution, alerts)."""
    table: dict[str, dict[str, int]] = {}
    for family, resolution, number in counts:
        entry = table.setdefault(family, {**dict.fromkeys(RESOLUTIONS, 0), "unjudged": 0})
        entry[resolution if resolution in RESOLUTIONS else "unjudged"] += number
    result = []
    for family, entry in table.items():
        # A test says nothing about the rule, so it counts on neither side.
        judged = entry["true_positive"] + entry["false_positive"] + entry["expected"]
        precision = round(entry["true_positive"] * 100 / judged, 1) if judged else None
        noise = (entry["false_positive"] + entry["expected"]) / judged if judged else 0
        result.append({
            "rule_key": family, "title": titles.get(family, family), **entry, "judged": judged, "precision": precision,
            "noisy": judged >= QUALITY_MINIMUM and noise > NOISY_SHARE,
        })
    return sorted(result, key=lambda item: (-item["judged"], -item["unjudged"], item["title"]))


# Compliance --------------------------------------------------------------------------


@dataclass(frozen=True)
class Control:
    key: str
    title: str
    cis: str
    iso: str
    advice: str


# References: CIS Critical Security Controls v8 safeguards and ISO/IEC 27001:2022 Annex A controls.
CONTROLS: tuple[Control, ...] = (
    Control("firewall", "Uç noktada güvenlik duvarı", "4.5", "A.8.20",
            "Güvenlik duvarını tüm profillerde açın."),
    Control("antivirus", "Zararlı yazılım koruması", "10.1", "A.8.7",
            "Antivirüs yazılımını kurun ve etkinleştirin."),
    Control("realtime", "Gerçek zamanlı koruma", "10.1", "A.8.7",
            "Gerçek zamanlı korumayı yeniden açın."),
    Control("definitions", "Güncel zararlı yazılım imzaları", "10.2", "A.8.7",
            "İmza güncellemelerini otomatikleştirin."),
    Control("updates", "İşletim sistemi yamaları", "7.3", "A.8.8",
            "Bekleyen işletim sistemi güncellemelerini yükleyin."),
    Control("uac", "Yetki yükseltme denetimi", "5.4", "A.8.2",
            "Kullanıcı Hesabı Denetimini açın."),
    Control("autorun", "Yetkisiz başlangıç programı yok", "2.3", "A.8.19",
            "Geçici dizinden çalışan başlangıç öğelerini kaldırın."),
    Control("services", "Gereksiz servisler kapalı", "4.8", "A.8.9",
            "Dışa açık riskli servisleri kapatın veya erişimini daraltın."),
    Control("disk", "Yeterli depolama kapasitesi", "8.3", "A.8.6",
            "Dolan disklerde yer açın."),
    Control("logging", "Merkezi günlük toplama", "8.9", "A.8.15",
            "Ajan yapılandırmasında günlük toplamayı açın."),
    Control("clock", "Eşitlenmiş saat", "8.4", "A.8.17",
            "Bilgisayarların saatini ortak bir kaynaktan eşitleyin."),
    Control("inventory", "Yazılım envanteri", "2.1", "A.5.9",
            "Yazılım envanterini bildiren ajan sürümünü kurun."),
    Control("mfa", "Yöneticilerde iki adımlı doğrulama", "6.5", "A.8.5",
            "Her yönetici hesabı için Ayarlar > Hesabım sayfasından iki adımlı doğrulamayı açın."),
    Control("log_retention", "Günlüklerin en az 90 gün saklanması", "8.10", "A.8.15",
            "Olay saklama süresini 90 gün veya üzerine çıkarın."),
)


def compliance(
    hosts: list[tuple[str, str]], results: dict[str, dict[str, str]], administrators: dict[str, bool], events_days: int,
) -> dict[str, Any]:
    """results gives the outcome of the host controls (pass, fail or unknown) per host."""
    controls: list[dict[str, Any]] = []
    for control in CONTROLS:
        if control.key == "mfa":
            subjects = [(name, "", posture.PASS if enabled else posture.FAIL) for name, enabled in sorted(administrators.items())]
            scope = "account"
        elif control.key == "log_retention":
            subjects = [("Sunucu", "", posture.PASS if events_days >= 90 else posture.FAIL)]
            scope = "server"
        else:
            subjects = [(name, host_id, results.get(host_id, {}).get(control.key, posture.UNKNOWN)) for host_id, name in hosts]
            scope = "host"
        passed = sum(1 for _, _, state in subjects if state == posture.PASS)
        failed = [{"name": name, "host_id": host_id} for name, host_id, state in subjects if state == posture.FAIL]
        controls.append({
            "key": control.key, "title": control.title, "cis": control.cis, "iso": control.iso, "advice": control.advice,
            "scope": scope, "passed": passed, "failed": len(failed), "unknown": len(subjects) - passed - len(failed),
            "share": _share(passed, len(failed)), "failing": failed[:50],
        })
    shares = [item["share"] for item in controls if item["share"] is not None]
    return {
        "score": round(sum(shares) / len(shares)) if shares else None,
        "satisfied": sum(1 for share in shares if share == 100), "assessed": len(shares), "total": len(controls),
        "controls": controls,
    }


# Management summary ---------------------------------------------------------------------


def _minutes(values: list[float]) -> float | None:
    return round(median(values) / 60, 1) if values else None


def period_figures(rows: list[AlertRow], start: datetime, end: datetime) -> dict[str, Any]:
    """What happened to alerts between two moments."""
    opened = [row for row in rows if start <= row.first_seen < end]
    closed = [row for row in rows if row.resolved_at and start <= row.resolved_at < end]
    taken = [(row, at) for row in rows if (at := _taken_up(row)) and start <= at < end]
    by_people = [row for row in closed if row.resolved_by != SYSTEM]
    return {
        "opened": len(opened),
        "by_severity": {severity: sum(1 for row in opened if row.severity == severity) for severity in SEVERITIES},
        "closed": len(closed), "closed_by_people": len(by_people),
        "true_positives": sum(1 for row in closed if row.resolution == "true_positive"),
        "false_positives": sum(1 for row in closed if row.resolution == "false_positive"),
        "hosts": len({row.host_id for row in opened}),
        "ack_minutes": _minutes([(at - row.first_seen).total_seconds() for row, at in taken]),
        "resolve_minutes": _minutes([(row.resolved_at - row.first_seen).total_seconds() for row in by_people if row.resolved_at]),
    }


def change(current: float | None, previous: float | None) -> float | None:
    """Percent change against the earlier period; None when there is nothing to compare with."""
    if current is None or not previous:
        return None
    return round((current - previous) * 100 / previous)


def _number(value: float) -> str:
    """With the decimal comma of the language."""
    return f"{value:g}".replace(".", ",")


def highlights(facts: dict[str, Any]) -> list[dict[str, str]]:
    """The summary in sentences, the pressing ones first. Every sentence repeats a figure of the report."""
    found: list[tuple[int, str, str]] = []
    current, previous = facts["current"], facts["previous"]
    if facts["open_critical"]:
        found.append((0, "critical", f"{facts['open_critical']} kritik uyarı hâlâ açık."))
    if facts["breaches"]:
        found.append((1, "high", f"{facts['breaches']} etkin uyarının müdahale hedefi aşıldı."))
    if facts["offline"]:
        found.append((2, "medium", f"{facts['hosts']} bilgisayarın {facts['offline']} tanesinden şu anda veri alınamıyor."))
    if facts["comparable"]:
        delta = change(current["opened"], previous["opened"])
        if delta is not None and abs(delta) >= 10:
            tone, word = ("medium", "arttı") if delta > 0 else ("good", "azaldı")
            found.append((3, tone, f"Açılan uyarı sayısı önceki döneme göre %{abs(delta)} {word}."))
    if facts["sla_share"] is not None:
        tone = "good" if facts["sla_share"] >= 90 else "medium"
        found.append((4, tone, f"Uyarıların %{_number(facts['sla_share'])} kadarı hedef sürede ele alındı."))
    if facts["posture"] is not None:
        tone = "good" if facts["posture"] >= 75 else "medium"
        found.append((5, tone, f"Filonun güvenlik duruş puanı 100 üzerinden {facts['posture']}."))
    if not current["opened"]:
        found.append((6, "good", "Bu dönemde yeni uyarı açılmadı."))
    return [{"tone": tone, "text": text} for _, tone, text in sorted(found, key=lambda item: item[0])]


def digest_text(facts: dict[str, Any]) -> str:
    """The daily summary as one message a chat channel can show."""
    severities = ", ".join(
        f"{count} {SEVERITY_NAMES[severity]}" for severity, count in facts["by_severity"].items() if count
    )
    lines = [
        "Sentinel günlük özeti",
        f"Son 24 saatte açılan uyarı: {facts['opened']}" + (f" ({severities})" if severities else ""),
        f"Kapatılan uyarı: {facts['closed']}, etkin uyarı: {facts['active']}",
        f"Bilgisayarlar: {facts['online']}/{facts['hosts']} çevrimiçi",
        f"Kaydedilen olay: {facts['events']}",
    ]
    if facts["breaches"]:
        lines.append(f"Müdahale hedefi aşılan uyarı: {facts['breaches']}")
    return "\n".join(lines)


def digest_due(settings: dict[str, Any], last_day: str | None, now: datetime) -> str | None:
    """The local day whose summary should be sent now, or None. Each day is sent once, also after a restart."""
    if not settings["enabled"]:
        return None
    local = clock.local(now, settings["utc_offset"])
    day = local.date().isoformat()
    if day == last_day or local.hour * 60 + local.minute < settings["minute"]:
        return None
    return day

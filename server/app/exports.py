"""Documents in the formats other security tools read.

A software bill of materials (CycloneDX 1.6), a coverage layer for the MITRE ATT&CK Navigator, the
indicators as a STIX 2.1 bundle, the maintenance plans as an iCalendar file and a case as Markdown. Every function here
turns plain values into a document and touches neither the database nor the clock.
"""

import ipaddress
import re
import uuid
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

from . import __version__, clock, policy

# Identifiers of exported objects are derived from this namespace, so that a second export of the same
# indicator updates it at the receiver instead of adding a copy.
NAMESPACE = uuid.UUID("6f0c7f0e-3a53-4c0b-9b0a-2d1c5b7f4e11")
WEEKDAYS = ("MO", "TU", "WE", "TH", "FR", "SA", "SU")


def _utc(value: datetime) -> datetime:
    return value.astimezone(timezone.utc)


# CycloneDX --------------------------------------------------------------------------------


def cyclonedx(host: dict[str, str], programs: Iterable[dict[str, str]], now: datetime) -> dict[str, Any]:
    """The installed programs of one computer. host holds id, name, os_name and os_version."""
    components: list[dict[str, Any]] = []
    if host.get("os_name"):
        system = {"type": "operating-system", "bom-ref": "os", "name": host["os_name"]}
        if host.get("os_version"):
            system["version"] = host["os_version"]
        components.append(system)
    for number, item in enumerate(programs, start=1):
        component = {"type": "application", "bom-ref": f"program-{number}", "name": item["name"]}
        if item.get("version"):
            component["version"] = item["version"]
        if item.get("vendor"):
            component["publisher"] = item["vendor"]
        components.append(component)
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": _utc(now).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": "Sentinel", "version": __version__}]},
            "component": {"type": "device", "bom-ref": f"host-{host['id']}", "name": host["name"]},
        },
        "components": components,
    }


# ATT&CK Navigator --------------------------------------------------------------------------


def navigator_layer(columns: list[dict[str, Any]], measure: str, now: datetime) -> dict[str, Any]:
    """The rule catalogue as a Navigator layer. measure is rules, active or recent: what the colour stands for.

    The techniques carry no tactic, so the Navigator marks them in every tactic they belong to.
    """
    names = {"rules": "Kural kapsamı", "active": "Etkin uyarılar", "recent": "Son 30 günün uyarıları"}
    techniques = []
    for column in columns:
        for cell in column["techniques"]:
            techniques.append({
                "techniqueID": cell["id"], "score": len(cell["rules"]) if measure == "rules" else cell[measure],
                "comment": "\n".join(rule["title"] for rule in cell["rules"]), "enabled": True, "showSubtechniques": True,
            })
    techniques.sort(key=lambda item: item["techniqueID"])
    return {
        "name": f"Sentinel - {names[measure]}", "versions": {"layer": "4.5", "navigator": "5.1.0"},
        "domain": "enterprise-attack",
        "description": f"Sentinel {__version__} tespit kuralları, {_utc(now):%Y-%m-%d %H:%M} UTC",
        "sorting": 3, "hideDisabled": False, "techniques": techniques,
        "gradient": {
            "colors": ["#ffffff", "#2f7de1"] if measure == "rules" else ["#ffffff", "#d64545"],
            "minValue": 0, "maxValue": max([item["score"] for item in techniques], default=0) or 1,
        },
    }


# STIX --------------------------------------------------------------------------------------


def _quoted(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def stix_pattern(kind: str, value: str) -> str:
    """The indicator as a STIX pattern. A network is matched as a subset, a single address as equal."""
    if kind == "ip":
        family = "ipv6-addr" if ipaddress.ip_network(value, strict=False).version == 6 else "ipv4-addr"
        return f"[{family}:value {'ISSUBSET' if '/' in value else '='} {_quoted(value)}]"
    path = {"process": "process:image_ref.name", "user": "user-account:account_login", "sha256": "file:hashes.'SHA-256'"}[kind]
    return f"[{path} = {_quoted(value)}]"


def _stamp(value: datetime) -> str:
    return _utc(value).strftime("%Y-%m-%dT%H:%M:%S.") + f"{_utc(value).microsecond // 1000:03d}Z"


def stix_bundle(items: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """The indicators that a STIX 2.1 reader accepts, with the severity as a label."""
    author = f"identity--{uuid.uuid5(NAMESPACE, 'identity')}"
    objects: list[dict[str, Any]] = []
    for item in items:
        created = _stamp(item["created_at"])
        entry = {
            "type": "indicator", "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid5(NAMESPACE, item['kind'] + ':' + item['value'])}", "created_by_ref": author,
            "created": created, "modified": created, "name": item["value"],
            "indicator_types": ["malicious-activity"], "pattern": stix_pattern(item["kind"], item["value"]),
            "pattern_type": "stix", "valid_from": created, "labels": [f"severity:{item['severity']}"],
        }
        if item.get("note"):
            entry["description"] = item["note"]
        # The format requires the end to lie after the start; a value that was never in force has no end here.
        if item.get("expires_at") and item["expires_at"] > item["created_at"] + timedelta(milliseconds=1):
            entry["valid_until"] = _stamp(item["expires_at"])
        objects.append(entry)
    if objects:
        first = min(entry["created"] for entry in objects)
        objects.insert(0, {
            "type": "identity", "spec_version": "2.1", "id": author, "created": first, "modified": first,
            "name": "Sentinel", "identity_class": "system",
        })
    bundle: dict[str, Any] = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}"}
    # An empty list of objects is not allowed; a bundle without any leaves the property out.
    return {**bundle, "objects": objects} if objects else bundle


# iCalendar ----------------------------------------------------------------------------------


def _escaped(value: str) -> str:
    value = value.replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,")
    return value.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\\n")


def _folded(line: str) -> str:
    """Lines longer than 75 octets continue on the next one after a space, never inside a character."""
    parts, current = [], ""
    for character in line:
        if len((current + character).encode()) > 75:
            parts.append(current)
            current = " "
        current += character
    return "\r\n".join([*parts, current])


CALENDAR_YEARS = 5


def _zone_lines(name: str, now: datetime) -> list[str]:
    """A zone as iCalendar wants it: the clock changes of the coming years, each with the distance before and after."""
    zone = ZoneInfo(name)

    def distance(moment: datetime) -> timedelta:
        return moment.astimezone(zone).utcoffset() or timedelta(0)

    def written(value: timedelta) -> str:
        minutes = round(value.total_seconds() / 60)
        return f"{'-' if minutes < 0 else '+'}{abs(minutes) // 60:02}{abs(minutes) % 60:02}"

    hour = now.astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0) - timedelta(days=366)
    before = distance(hour)
    changes = [(hour.astimezone(zone).replace(tzinfo=None), before, before, bool(hour.astimezone(zone).dst()))]
    for _ in range(366 * (CALENDAR_YEARS + 1)):
        following = hour + timedelta(days=1)
        if distance(following) != before:
            while distance(hour) == before:
                hour += timedelta(minutes=15)
            after = distance(hour)
            # The beginning is given as the clock showed it before the change.
            summer = bool(hour.astimezone(zone).dst())
            changes.append(((hour + before).replace(tzinfo=None), before, after, summer))
            before = after
        hour = following
    lines = ["BEGIN:VTIMEZONE", f"TZID:{name}"]
    for start, old, new, summer in changes:
        kind = "DAYLIGHT" if summer else "STANDARD"
        lines += [f"BEGIN:{kind}", f"DTSTART:{start:%Y%m%dT%H%M%S}", f"TZOFFSETFROM:{written(old)}", f"TZOFFSETTO:{written(new)}",
                  f"END:{kind}"]
    return [*lines, "END:VTIMEZONE"]


def calendar(plans: Iterable[dict[str, Any]], now: datetime) -> str:
    """The weekly maintenance windows as repeating calendar entries.

    A plan with a fixed distance to UTC is written in UTC and needs no zone definition. The weekdays are
    moved along: 01:00 on Monday in Turkey is 22:00 on Sunday in UTC. With a named time zone the entries
    carry local times and the zone is described with its clock changes.
    """
    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", f"PRODID:-//Sentinel//{__version__}//TR", "CALSCALE:GREGORIAN",
             "METHOD:PUBLISH", "X-WR-CALNAME:Sentinel bakım planları"]
    name = policy.current("timezone")["name"]
    if name:
        lines += _zone_lines(name, now)
    for plan in plans:
        today = clock.midnight(now, plan["utc_offset"])
        starts = []
        for ahead in range(7):
            midnight = today + timedelta(days=ahead)
            if midnight.isoweekday() in plan["days"]:
                start = midnight + timedelta(minutes=plan["start_minute"])
                starts.append(start if name else _utc(start))
        if not starts:
            continue
        days = [WEEKDAYS[index] for index in sorted({start.weekday() for start in starts})]
        lines += [
            "BEGIN:VEVENT", f"UID:plan-{plan['id']}@sentinel", f"DTSTAMP:{_utc(now):%Y%m%dT%H%M%SZ}",
            f"DTSTART;TZID={name}:{starts[0]:%Y%m%dT%H%M%S}" if name else f"DTSTART:{starts[0]:%Y%m%dT%H%M%SZ}",
            f"DURATION:PT{plan['duration_minutes']}M",
            f"RRULE:FREQ=WEEKLY;BYDAY={','.join(days)}", f"SUMMARY:{_escaped('Bakım: ' + plan['name'])}",
            f"DESCRIPTION:{_escaped('Etiket: ' + plan['tag'] if plan['tag'] else 'Tüm bilgisayarlar')}",
            "TRANSP:TRANSPARENT", "END:VEVENT",
        ]
    return "\r\n".join(_folded(line) for line in [*lines, "END:VCALENDAR"]) + "\r\n"


# Case document ---------------------------------------------------------------------------------

CASE_STATUS = {"open": "Açık", "investigating": "İnceleniyor", "closed": "Kapatıldı"}
ALERT_STATUS = {"open": "Açık", "acknowledged": "İnceleniyor", "resolved": "Kapatıldı"}
SEVERITY = {"critical": "Kritik", "high": "Yüksek", "medium": "Orta", "low": "Düşük"}


def _plain(value: Any) -> str:
    """Text as text: what an agent or a person wrote cannot become a heading, a table column, a link or HTML."""
    return re.sub(r"([\\`*_\[\]<>|#~])", r"\\\1", " ".join(str(value or "").split()))


def _when(value: datetime | None) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if value else "-"


def _table(header: list[str], rows: list[list[str]]) -> list[str]:
    line = lambda cells: "| " + " | ".join(cells) + " |"  # noqa: E731
    return [line(header), line(["---"] * len(header)), *(line(row) for row in rows), ""]


def case_markdown(case: dict[str, Any], now: datetime) -> str:
    """A case as a document: summary, course of events, alerts, tasks, evidence and result. Times are in UTC."""
    moments = [(case["created_at"], f"Vaka açıldı ({_plain(case['created_by'])})")]
    for alert in case["alerts"]:
        where = f"{_plain(alert['hostname'])}: {_plain(alert['title'])}"
        moments.append((alert["first_seen"], f"Uyarı: {where}"))
        if alert["acknowledged_at"]:
            moments.append((alert["acknowledged_at"], f"İncelemeye alındı ({_plain(alert['acknowledged_by'])}): {where}"))
        if alert["resolved_at"]:
            moments.append((alert["resolved_at"], f"Kapandı ({_plain(alert['resolved_by'])}): {where}"))
    moments += [(note["ts"], f"Not ({_plain(note['username'])}): {_plain(note['text'])}") for note in case["notes"]]
    moments += [
        (task["done_at"], f"Görev tamamlandı ({_plain(task['done_by'])}): {_plain(task['text'])}") for task in case["tasks"] if task["done"]
    ]
    moments += [(item["added_at"], f"Delil kaydedildi ({_plain(item['added_by'])}): {_plain(item['name'])}") for item in case["evidence"]]
    if case["closed_at"]:
        moments.append((case["closed_at"], f"Vaka kapatıldı ({_plain(case['closed_by'])})"))

    lines = [f"# Vaka {case['id']}: {_plain(case['title'])}", ""]
    lines += [f"Belge {_when(now)} UTC tarihinde oluşturuldu. Tüm zamanlar UTC'dir.", ""]
    lines += _table(["Alan", "Değer"], [
        ["Önem", SEVERITY.get(case["severity"], case["severity"])], ["Durum", CASE_STATUS.get(case["status"], case["status"])],
        ["Sorumlu", _plain(case["owner"]) or "Atanmamış"],
        ["Bilgisayarlar", ", ".join(_plain(host["name"]) for host in case["hosts"]) or "-"],
        ["İlk görülme", _when(case["first_seen"])], ["Son görülme", _when(case["last_seen"])],
    ])
    if case["description"]:
        lines += ["## Açıklama", "", _plain(case["description"]), ""]
    if case["resolution"]:
        lines += ["## Sonuç", "", _plain(case["resolution"]), ""]
    review = case.get("review")
    if review:
        titles = {"root_cause": "Kök neden", "impact": "Etkisi", "went_well": "İyi giden", "improve": "İyileştirilecek"}
        lines += [f"## Değerlendirme ({_plain(review['updated_by'])})", ""]
        lines += _table(["Konu", "Açıklama"], [[title, _plain(review[key])] for key, title in titles.items() if review[key]])
    lines += ["## Zaman Çizelgesi", ""]
    lines += _table(["Zaman", "Olay"], [[_when(moment), text] for moment, text in sorted(moments, key=lambda item: item[0])])
    lines += [f"## Uyarılar ({case['alert_count']})", ""]
    if case["truncated"]:
        lines += [f"İlk {len(case['alerts'])} uyarı yer alıyor.", ""]
    lines += _table(["Uyarı", "Bilgisayar", "Önem", "Durum", "ATT&CK"], [
        [_plain(alert["title"]), _plain(alert["hostname"]), SEVERITY.get(alert["severity"], alert["severity"]),
         ALERT_STATUS.get(alert["status"], alert["status"]), ", ".join(item["id"] for item in alert["mitre"]) or "-"]
        for alert in case["alerts"]
    ])
    if case["tasks"]:
        lines += ["## Görevler", "", *(f"- [{'x' if task['done'] else ' '}] {_plain(task['text'])}" for task in case["tasks"]), ""]
    if case["evidence"]:
        lines += ["## Deliller", ""]
        lines += _table(["Dosya", "Boyut (bayt)", "SHA-256", "Kaydeden", "Zaman"], [
            [_plain(item["name"]), str(item["size"]), f"`{item['sha256']}`", _plain(item["added_by"]), _when(item["added_at"])]
            for item in case["evidence"]
        ])
    return "\n".join(lines)

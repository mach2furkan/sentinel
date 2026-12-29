"""Installed programs: repair of what agents report, changes between two reports, and the fleet inventory."""

from collections.abc import Iterable
from typing import Any

from . import sanitize

PROGRAM_LIMIT = 5000
CHANGES_PER_REPORT = 100


def clean(raw: Any) -> list[dict[str, str]]:
    """The programs of a report in a fixed shape, without repetitions, ordered by name."""
    found: dict[tuple[str, str], dict[str, str]] = {}
    for item in sanitize.records(raw):
        name = sanitize.text(item.get("name"), 200).strip()
        version = sanitize.text(item.get("version"), 80).strip()
        if name:
            found.setdefault((name.lower(), version), {
                "name": name, "version": version, "vendor": sanitize.text(item.get("vendor"), 120).strip(),
            })
    return [found[key] for key in sorted(found)][:PROGRAM_LIMIT]


def _versions(programs: Iterable[dict[str, str]]) -> dict[str, tuple[str, set[str]]]:
    table: dict[str, tuple[str, set[str]]] = {}
    for item in programs:
        table.setdefault(item["name"].lower(), (item["name"], set()))[1].add(item["version"])
    return table


def changes(previous: Any, current: list[dict[str, str]]) -> list[dict[str, Any]]:
    """Events for the programs that were installed, removed or updated since the previous report."""
    before, after = _versions(clean(previous)), _versions(current)
    found: list[tuple[str, str, str, str, str]] = []
    for key, (name, versions) in after.items():
        if key not in before:
            found.append((name, "installed", "low", "", ", ".join(sorted(versions))))
        elif versions != before[key][1]:
            found.append((name, "updated", "info", ", ".join(sorted(before[key][1])), ", ".join(sorted(versions))))
    for key, (name, versions) in before.items():
        if key not in after:
            found.append((name, "removed", "info", ", ".join(sorted(versions)), ""))
    words = {"installed": "Yazılım kuruldu", "updated": "Yazılım güncellendi", "removed": "Yazılım kaldırıldı"}
    events = []
    for name, action, severity, old, new in sorted(found, key=lambda item: item[0].lower())[:CHANGES_PER_REPORT]:
        shown = f"{old} → {new}" if old and new else new or old
        events.append({
            "severity": severity, "message": f"{words[action]}: {name}" + (f" ({shown})" if shown else ""),
            "details": {"action": action, "name": name, "old_version": old, "new_version": new},
        })
    if len(found) > CHANGES_PER_REPORT:
        events.append({
            "severity": "info", "message": f"{len(found) - CHANGES_PER_REPORT} yazılım değişikliği daha kaydedildi",
            "details": {"action": "more", "count": len(found) - CHANGES_PER_REPORT},
        })
    return events


def inventory(rows: Iterable[tuple[str, str, Any]], needle: str = "") -> dict[str, Any]:
    """Every program of the fleet with its versions and hosts. rows holds (host id, host name, programs)."""
    needle = needle.strip().lower()
    table: dict[str, dict[str, Any]] = {}
    reporting = 0
    for host_id, hostname, payload in rows:
        reporting += 1
        for item in sanitize.records(payload):
            key = str(item.get("name") or "").lower()
            if not key or (needle and needle not in key and needle not in str(item.get("vendor") or "").lower()):
                continue
            entry = table.setdefault(key, {"name": item["name"], "vendor": item.get("vendor") or "", "versions": {}, "hosts": {}})
            entry["versions"].setdefault(str(item.get("version") or ""), set()).add(host_id)
            entry["hosts"][host_id] = hostname
    programs = [
        {
            "name": entry["name"], "vendor": entry["vendor"], "host_count": len(entry["hosts"]),
            "versions": [
                {"version": version, "hosts": len(hosts)}
                for version, hosts in sorted(entry["versions"].items(), key=lambda pair: (-len(pair[1]), pair[0]))
            ],
            "hosts": [
                {"host_id": host_id, "name": name}
                for host_id, name in sorted(entry["hosts"].items(), key=lambda pair: pair[1].lower())
            ][:100],
        }
        for entry in table.values()
    ]
    programs.sort(key=lambda item: (-item["host_count"], item["name"].lower()))
    return {
        "reporting": reporting, "total": len(programs),
        "mixed": sum(1 for item in programs if len(item["versions"]) > 1 and item["host_count"] > 1),
        "single": sum(1 for item in programs if item["host_count"] == 1),
        "programs": programs,
    }

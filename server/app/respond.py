"""Accounts and agent health as the agents report them: cleaning, comparison and fleet wide summaries.

The functions take plain records and return plain data, so they can be checked without a database. The
queries that feed them are in api/respond.py and api/agent.py. A value an agent did not report stays None
and is shown as unknown.
"""

from datetime import datetime, timezone
from typing import Any

from . import sanitize
from .detection import Finding

# Local accounts -----------------------------------------------------------------

ACCOUNT_LIMIT = 500
FLEET_ACCOUNT_LIMIT = 1000


def clean_accounts(value: Any) -> list[dict[str, Any]]:
    """The accounts an agent reported, reduced to the fields that are stored. A repeated name counts once."""
    accounts: dict[str, dict[str, Any]] = {}
    for item in sanitize.records(value):
        name = sanitize.text(item.get("name"), 128).strip()
        if not name or name in accounts:
            continue
        disabled = item.get("disabled")
        accounts[name] = {
            "name": name,
            "uid": sanitize.text(item.get("uid"), 64),
            "admin": item.get("admin") is True,
            "disabled": disabled if isinstance(disabled, bool) else None,
        }
        if len(accounts) >= ACCOUNT_LIMIT:
            break
    return list(accounts.values())


def account_changes(previous: Any, current: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[Finding]]:
    """What changed between two account lists of a host: the events to store and the alerts to raise."""
    before = {str(item.get("name")): item for item in sanitize.records(previous)}
    after = {item["name"]: item for item in current}
    events: list[dict[str, Any]] = []
    findings: list[Finding] = []

    def note(message: str, severity: str, account: dict[str, Any], action: str) -> None:
        details = {"user": account.get("name"), "uid": account.get("uid"), "admin": account.get("admin"), "action": action}
        events.append({"message": f"{message}: {account.get('name')}", "severity": severity, "details": details})

    # A list at its limit is cut off: an account can enter or leave it without having been created or deleted.
    complete = len(before) < ACCOUNT_LIMIT and len(after) < ACCOUNT_LIMIT
    if complete:
        for name in sorted(after.keys() - before.keys()):
            note("Yerel hesap eklendi", "low", after[name], "added")
        for name in sorted(before.keys() - after.keys()):
            note("Yerel hesap kaldırıldı", "low", before[name], "removed")
    for name in sorted(after):
        account, earlier = after[name], before.get(name)
        if not account["admin"] or (earlier is not None and earlier.get("admin")):
            continue
        if earlier is not None:
            note("Hesap yönetici yetkisi aldı", "medium", account, "promoted")
        findings.append(Finding(
            f"evt.account.admin:{name}", "security", "high", "Yeni yönetici hesabı",
            f"{name} hesabı artık yönetici yetkisine sahip. Bir önceki bildirimde "
            + ("bu hesap yönetici değildi." if earlier is not None else "bu hesap yoktu."),
            {"user": name, "uid": account["uid"], "existing": earlier is not None},
        ))
    return events, findings


def accounts_overview(snapshots: list[tuple[Any, ...]], hosts_total: int, limit: int = FLEET_ACCOUNT_LIMIT) -> dict[str, Any]:
    """Which account exists on which hosts, from the latest report of each: (host id, name, accounts)."""
    accounts: dict[str, dict[str, Any]] = {}
    for host_id, host_name, payload in snapshots:
        # Windows treats names that differ in case as one account.
        seen: set[str] = set()
        for item in sanitize.records(payload):
            key = str(item.get("name")).casefold()
            if key in seen:
                continue
            seen.add(key)
            entry = accounts.setdefault(key, {"name": item.get("name"), "admin_on": 0, "hosts": []})
            entry["admin_on"] += int(bool(item.get("admin")))
            entry["hosts"].append({"host_id": host_id, "name": host_name, "admin": bool(item.get("admin"))})
    rows = sorted(accounts.values(), key=lambda a: (-a["admin_on"], -len(a["hosts"]), str(a["name"]).casefold()))
    for row in rows:
        row["hosts"].sort(key=lambda h: (not h["admin"], h["name"].lower()))
    return {
        "reporting": len(snapshots),
        "hosts_total": hosts_total,
        "admins": sum(1 for row in rows if row["admin_on"]),
        "accounts": rows[:limit],
        "truncated": len(rows) > limit,
    }


# Agent health ---------------------------------------------------------------------

COLLECTOR_LIMIT = 20


def _moment(value: Any) -> str | None:
    """An ISO 8601 time with a zone, or None when the text is not one."""
    try:
        moment = datetime.fromisoformat(sanitize.text(value, 64))
        return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat()
    except (ValueError, OverflowError):
        return None


def clean_agent_status(value: Any) -> dict[str, Any]:
    """What an agent says about its own collectors and its event queue, reduced to the fields that are stored."""
    raw = sanitize.mapping(value)
    collectors: dict[str, dict[str, Any]] = {}
    for key, item in sanitize.mapping(raw.get("collectors")).items():
        name = sanitize.text(key, 32).strip()
        if not name or not isinstance(item, dict) or not isinstance(item.get("ok"), bool):
            continue
        collectors[name] = {
            "ok": item["ok"],
            "error": None if item["ok"] else sanitize.text(item.get("error"), 300) or None,
            "at": _moment(item.get("at")),
        }
        if len(collectors) >= COLLECTOR_LIMIT:
            break
    enabled = raw.get("log_collection")
    return {
        "collectors": collectors,
        "queued_events": sanitize.integer(raw.get("queued_events")),
        "dropped_events": sanitize.integer(raw.get("dropped_events")),
        "repeated_events": sanitize.integer(raw.get("repeated_events")),
        "log_collection": enabled if isinstance(enabled, bool) else None,
    }


# What a collector gathers, as the panel names it. A collector this server does not know keeps its own name.
COLLECTOR_LABEL = {
    "metrics": "Ölçüm", "processes": "Süreç ve bağlantı", "sessions": "Oturum", "security": "Güvenlik denetimi",
    "accounts": "Yerel hesap", "integrity": "Dosya bütünlüğü", "usb": "Harici aygıt", "logs": "Sistem günlüğü",
}


def failing_collectors(status: Any) -> list[str]:
    collectors = sanitize.mapping(sanitize.mapping(status).get("collectors"))
    return sorted(name for name, item in collectors.items() if sanitize.mapping(item).get("ok") is False)


def collector_findings(status: dict[str, Any]) -> list[Finding]:
    """One finding per collector that failed on its last run: the host is not watched in that area."""
    findings = []
    for name in failing_collectors(status):
        error = status["collectors"][name]["error"]
        findings.append(Finding(
            f"agent.collector:{name}", "agent", "medium", "Ajan toplayıcısı çalışmıyor",
            f"{COLLECTOR_LABEL.get(name, name)} toplayıcısı son çalışmasında hata verdi; bilgisayar bu alanda izlenemiyor. "
            f"Hata: {error or 'bildirilmedi'}",
            {"collector": name, "error": error, "at": status["collectors"][name]["at"]},
        ))
    return findings


def agent_overview(snapshots: list[tuple[Any, ...]], hosts_total: int) -> dict[str, Any]:
    """The health every agent last reported: (host id, name, time, status), the failing ones first."""
    hosts = []
    for host_id, name, ts, payload in snapshots:
        status = sanitize.mapping(payload)
        hosts.append({
            "host_id": host_id, "name": name, "ts": ts,
            "collectors": len(sanitize.mapping(status.get("collectors"))),
            "failing": failing_collectors(status),
            "queued_events": status.get("queued_events", 0),
            "dropped_events": status.get("dropped_events", 0),
        })
    hosts.sort(key=lambda h: (-len(h["failing"]), h["name"].lower()))
    return {"hosts": hosts, "reporting": len(hosts), "hosts_total": hosts_total}

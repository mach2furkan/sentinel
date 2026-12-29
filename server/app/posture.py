"""Hardening score of a host: how much of a short security baseline its latest audit satisfies.

The risk score answers "what is wrong right now" from the open alerts. This score answers "how well
is the computer prepared": each check is a setting that should hold on every computer, weighted by
how much its absence helps an attacker. A check the agent could not read counts neither for nor
against the host, so a platform that does not expose a setting is not punished for it.
"""

from typing import Any

from . import sanitize
from .detection import TEMP_DIR_MARKERS

PASS, FAIL, UNKNOWN = "pass", "fail", "unknown"


def _state(value: Any, expected: bool = True) -> str:
    if not isinstance(value, bool):
        return UNKNOWN
    return PASS if value is expected else FAIL


def _within(value: Any, limit: float) -> str:
    number = sanitize.optional_number(value)
    if number is None:
        return UNKNOWN
    return PASS if number <= limit else FAIL


def evaluate(security: Any, sockets: Any, metrics: Any, t: dict[str, Any]) -> dict[str, Any]:
    """The checks of a host with their outcome, and the share of the applicable weight that passed."""
    security = sanitize.mapping(security)
    firewall = sanitize.mapping(security.get("firewall"))
    antivirus = sanitize.mapping(security.get("antivirus"))
    updates = sanitize.mapping(security.get("updates"))
    metrics = sanitize.mapping(metrics)

    startup = security.get("startup_items")
    if isinstance(startup, list):
        commands = [str(item.get("command") or "").lower() for item in sanitize.records(startup)]
        autorun = FAIL if any(marker in command for command in commands for marker in TEMP_DIR_MARKERS) else PASS
    else:
        autorun = UNKNOWN

    listening = sanitize.mapping(sockets).get("listening")
    if isinstance(listening, list):
        risky = set(t["risky_listening_ports"])
        exposed = sorted({
            int(sanitize.number(sock.get("port"))) for sock in sanitize.records(listening)
            if int(sanitize.number(sock.get("port"))) in risky and not str(sock.get("ip") or "").startswith("127.")
            and sock.get("ip") != "::1"
        })
        services = FAIL if exposed else PASS
    else:
        exposed, services = [], UNKNOWN

    disks = [sanitize.number(disk.get("percent")) for disk in sanitize.records(metrics.get("disks"))]
    checks: list[tuple[str, str, int, str, str]] = [
        ("firewall", "Güvenlik duvarı açık", 20, _state(firewall.get("enabled")), ""),
        ("antivirus", "Antivirüs etkin", 20, _state(antivirus.get("enabled")), str(antivirus.get("name") or "")),
        ("realtime", "Gerçek zamanlı koruma açık", 10, _state(antivirus.get("realtime")), ""),
        ("definitions", "Antivirüs imzaları güncel", 5,
         _within(antivirus.get("definitions_age_days"), t["definitions_age_days"]), ""),
        ("updates", "İşletim sistemi güncel", 15, _within(updates.get("days_since"), t["update_age_days"]), ""),
        ("uac", "Kullanıcı Hesabı Denetimi açık", 10, _state(security.get("uac_enabled")), ""),
        ("autorun", "Geçici dizinden başlangıç öğesi yok", 5, autorun, ""),
        ("services", "Riskli servis dışa açık değil", 10, services, ", ".join(map(str, exposed))),
        ("disk", "Disklerde boş alan var", 5, _within(max(disks), t["disk_percent"] - 0.001) if disks else UNKNOWN, ""),
    ]
    items = [
        {"key": key, "title": title, "weight": weight, "status": status, "note": note}
        for key, title, weight, status, note in checks
    ]
    applicable = sum(weight for _, _, weight, status, _ in checks if status != UNKNOWN)
    passed = sum(weight for _, _, weight, status, _ in checks if status == PASS)
    return {
        "score": round(passed * 100 / applicable) if applicable else None,
        "grade": grade(passed * 100 / applicable) if applicable else None,
        "passed": sum(1 for item in items if item["status"] == PASS),
        "failed": sum(1 for item in items if item["status"] == FAIL),
        "unknown": sum(1 for item in items if item["status"] == UNKNOWN),
        "checks": items,
    }


def grade(score: float) -> str:
    for limit, letter in ((90, "A"), (75, "B"), (60, "C"), (40, "D")):
        if score >= limit:
            return letter
    return "F"

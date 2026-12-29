"""Who is on duty, and what the team is told: the rota, the weekly report and outages of many computers."""

from datetime import date, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from . import clock, governance, policy
from .models import Alert, User, utcnow

RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
LISTED = 10
# So many computers lost within one check, and at least this share of the fleet, are one outage.
OUTAGE_HOSTS = 3
OUTAGE_SHARE = 0.25


def turn(rules: dict[str, Any], now: datetime) -> int | None:
    """The number of the turn that is running, counted from the start of the rota. None outside of it."""
    if not rules["enabled"] or not rules["members"]:
        return None
    # The day of the rota begins at the handover hour.
    day = (clock.local(now, rules["utc_offset"]).replace(tzinfo=None) - timedelta(minutes=rules["minute"])).date()
    passed = (day - date.fromisoformat(rules["start"])).days
    return passed // rules["days"] if passed >= 0 else None


def member(rules: dict[str, Any], number: int) -> str:
    return str(rules["members"][number % len(rules["members"])])


def on_duty(rules: dict[str, Any], now: datetime) -> str | None:
    number = turn(rules, now)
    return None if number is None else member(rules, number)


def schedule(rules: dict[str, Any], now: datetime, turns: int = 6) -> list[dict[str, Any]]:
    """The running turn and the ones after it, with their beginning and end in local time."""
    if not rules["enabled"] or not rules["members"]:
        return []
    first = turn(rules, now) or 0
    zone, start = clock.zone(rules["utc_offset"]), datetime.fromisoformat(rules["start"])
    found = []
    for number in range(first, first + turns):
        begin = (start + timedelta(days=number * rules["days"], minutes=rules["minute"])).replace(tzinfo=zone)
        found.append({
            "username": member(rules, number), "start": clock.utc(begin),
            "end": clock.utc(begin + timedelta(days=rules["days"])), "current": number == turn(rules, now),
        })
    return found


async def assign(db: AsyncSession, created: list[Alert]) -> str | None:
    """Give new serious alerts nobody owns to the administrator on duty. Returns that administrator."""
    rules = policy.current("oncall")
    chosen = [alert for alert in created if RANK.get(alert.severity, 0) >= RANK[rules["severity"]] and not alert.assigned_to]
    username = on_duty(rules, utcnow()) if chosen else None
    # The account may have been deleted or demoted since the rota was saved.
    if username is None or not await db.scalar(select(User.id).where(User.username == username, User.role == "admin")):
        return None
    for alert in chosen:
        alert.assigned_to = username
    return username


def weekly_due(rules: dict[str, Any], last_day: str | None, now: datetime) -> str | None:
    """The local day whose weekly report should be sent now, or None."""
    if clock.local(now, rules["utc_offset"]).isoweekday() != rules["weekday"]:
        return None
    return governance.digest_due(rules, last_day, now)


def weekly_text(report: dict[str, Any]) -> str:
    """The management summary of seven days as one message."""
    current = report["current"]

    def time(value: float | None) -> str:
        return "ölçülemedi" if value is None else f"{value:g} dakika".replace(".", ",")

    lines = [
        "Sentinel haftalık raporu",
        f"Açılan uyarı: {current['opened']}, kapatılan: {current['closed']}, etkin: {report['active']}",
        f"Gerçek tehdit: {current['true_positives']}, yanlış alarm: {current['false_positives']}",
        f"Ortanca incelemeye alma süresi: {time(current['ack_minutes'])}, kapatma süresi: {time(current['resolve_minutes'])}",
        *(f"- {item['text']}" for item in report["highlights"]),
    ]
    if report["top_rules"]:
        lines.append("En sık: " + ", ".join(f"{item['title']} ({item['alerts']})" for item in report["top_rules"][:3]))
    return "\n".join(lines)


def is_outage(lost: int, fleet: int) -> bool:
    return lost >= OUTAGE_HOSTS and lost >= fleet * OUTAGE_SHARE


def outage_message(names: list[str], fleet: int) -> dict[str, Any]:
    """One message in place of one per computer: a switch or a power line failed, not every computer by itself."""
    shown = ", ".join(sorted(names, key=str.casefold)[:LISTED])
    if len(names) > LISTED:
        shown += f" ve {len(names) - LISTED} bilgisayar daha"
    return {
        "text": f"Toplu kesinti: {fleet} bilgisayarın {len(names)} tanesiyle bağlantı aynı anda kesildi. "
                f"Önce ağı, elektriği ve sunucunun bağlantısını denetleyin.\n{shown}",
        "source": "sentinel", "type": "outage", "count": len(names),
    }

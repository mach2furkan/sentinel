"""What happens to an alert after it was opened: quiet hours, reminders about neglected ones and cases.

The rules are one row of the settings table (policy key "alerting"). This module decides; the channels in
notifier.py deliver.
"""

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from . import clock, duty, playbooks, policy
from .automation_models import CaseTask
from .models import Alert, Event, Host, utcnow
from .workbench_models import Case, CaseAlert, CaseNote

SYSTEM = "sistem"
RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
DAY = 1440
# Alerts of one computer that arrive within this time belong to the case that was opened first.
CASE_HOURS = 24
CASE_TASK_LIMIT = 100
ESCALATION_BATCH = 200
LISTED = 10
# A summary of the quiet hours that could not be sent for this long is no longer news.
SUMMARY_HOURS = 6


def _length(rules: dict[str, Any]) -> int:
    return (rules["quiet_end"] - rules["quiet_start"]) % DAY


def quiet_now(rules: dict[str, Any], now: datetime) -> bool:
    """Whether the quiet hours are running. They may reach over midnight."""
    if not rules["quiet"]:
        return False
    local = clock.local(now, rules["utc_offset"])
    return (local.hour * 60 + local.minute - rules["quiet_start"]) % DAY < _length(rules)


def held(rules: dict[str, Any], severity: str, now: datetime) -> bool:
    """Whether an alert waits for the morning. A critical one never does."""
    return severity != "critical" and quiet_now(rules, now)


def last_quiet_period(rules: dict[str, Any], now: datetime) -> tuple[datetime, datetime]:
    """Start and end of the quiet hours that ended most recently."""
    end = clock.midnight(now, rules["utc_offset"]) + timedelta(minutes=rules["quiet_end"])
    if end > now:
        end -= timedelta(days=1)
    return clock.utc(end - timedelta(minutes=_length(rules))), clock.utc(end)


def _lines(rows: list[tuple[Alert, str]]) -> list[str]:
    lines = [f"- {name}: {alert.title}" for alert, name in rows[:LISTED]]
    if len(rows) > LISTED:
        lines.append(f"- ve {len(rows) - LISTED} uyarı daha")
    return lines


NAME = func.coalesce(func.nullif(Host.display_name, ""), Host.hostname)
BY_SEVERITY = {severity: [name for name, rank in RANK.items() if rank >= RANK[severity]] for severity in RANK}


async def quiet_summary(db: AsyncSession, now: datetime) -> dict[str, dict[str, Any]] | None:
    """What was held back in the quiet hours that have just ended: one message per lowest severity of a channel.

    None when there is nothing to do. The period is marked as handled in the transaction of the caller.
    """
    rules = policy.current("alerting")
    if not rules["quiet"] or quiet_now(rules, now):
        return None
    start, end = last_quiet_period(rules, now)
    if policy.current("alerting_state").get("quiet_end") == end.isoformat():
        return None
    state = {"quiet_end": end.isoformat()}
    await policy.store(db, "alerting_state", state)
    policy.remember("alerting_state", state)
    if now - end > timedelta(hours=SUMMARY_HOURS):
        return {}
    rows = [(alert, name) for alert, name in await db.execute(
        select(Alert, NAME).join(Host, Host.id == Alert.host_id)
        .where(Alert.first_seen >= start, Alert.first_seen < end, Alert.severity != "critical").order_by(Alert.first_seen)
    )]
    messages = {}
    for minimum in RANK:
        chosen = [row for row in rows if RANK.get(row[0].severity, 0) >= RANK[minimum]]
        if chosen:
            active = sum(alert.status != "resolved" for alert, _ in chosen)
            text = [f"Sessiz saatlerde {len(chosen)} uyarı açıldı, {active} tanesi hâlâ etkin.", *_lines(chosen)]
            messages[minimum] = {"text": "\n".join(text), "source": "sentinel", "type": "quiet", "count": len(chosen)}
    return messages


async def escalate(db: AsyncSession, now: datetime) -> tuple[dict[str, Any] | None, list[str]]:
    """Mark the alerts nobody has taken up in time and describe them in one message.

    Each alert is announced once. A computer under maintenance is left out until its work is over.
    """
    rules = policy.current("alerting")
    if not rules["escalate_minutes"]:
        return None, []
    severities = [name for name in BY_SEVERITY[rules["escalate_severity"]] if not held(rules, name, now)]
    if not severities:
        return None, []
    rows = [(alert, name) for alert, name in await db.execute(
        select(Alert, NAME).join(Host, Host.id == Alert.host_id)
        .where(
            Alert.status == "open", Alert.escalated_at.is_(None), Alert.severity.in_(severities),
            Alert.first_seen <= now - timedelta(minutes=rules["escalate_minutes"]),
            or_(Host.maintenance_until.is_(None), Host.maintenance_until <= now),
        )
        .order_by(Alert.first_seen).limit(ESCALATION_BATCH).with_for_update(of=Alert, skip_locked=True)
    )]
    if not rows:
        return None, []
    for alert, _ in rows:
        alert.escalated_at = now
        db.add(Event(
            host_id=alert.host_id, ts=now, category="alert", severity=alert.severity,
            message=f"Uyarı yükseltildi, {rules['escalate_minutes']} dakikadır ele alınmadı: {alert.title}",
            details={"rule": alert.rule_key},
        ))
    text = [f"{len(rows)} uyarı {rules['escalate_minutes']} dakikadır ele alınmadı.", *_lines(rows)]
    message = {"text": "\n".join(text), "source": "sentinel", "type": "escalation", "count": len(rows)}
    return message, sorted({alert.host_id for alert, _ in rows})


async def open_cases(db: AsyncSession, host: Host, created: list[Alert]) -> int | None:
    """Give new serious alerts to whoever is on duty and put them into a case with the steps of their guides.

    Runs in the transaction that stores the alerts, while the row of the computer is locked: two reports
    of one computer cannot open two cases. Returns the number of the case.
    """
    on_duty = await duty.assign(db, created)
    minimum = policy.current("alerting")["auto_case"]
    serious = [alert for alert in created if minimum != "off" and RANK.get(alert.severity, 0) >= RANK[minimum]]
    if not serious:
        return None
    await db.flush()
    now = utcnow()
    item = await db.scalar(
        select(Case)
        .where(
            Case.created_by == SYSTEM, Case.status != "closed", Case.created_at >= now - timedelta(hours=CASE_HOURS),
            Case.id.in_(select(CaseAlert.case_id).join(Alert, Alert.id == CaseAlert.alert_id).where(Alert.host_id == host.id)),
        )
        .order_by(Case.id.desc()).limit(1).with_for_update()
    )
    worst = max(serious, key=lambda alert: RANK[alert.severity])
    if item is None:
        item = Case(
            title=f"{host.display_name or host.hostname}: {worst.title}"[:200], severity=worst.severity, created_by=SYSTEM, owner=on_duty,
            description="Bu vaka uyarının önem derecesi nedeniyle kendiliğinden açıldı.",
        )
        db.add(item)
        await db.flush()
    else:
        item.updated_at = now
        if RANK[worst.severity] > RANK.get(item.severity, 0):
            item.severity = worst.severity
        db.add(CaseNote(
            case_id=item.id, ts=now, username=SYSTEM,
            text="Yeni uyarı eklendi: " + ", ".join(alert.title for alert in serious)[:1900],
        ))
    await db.execute(
        insert(CaseAlert)
        .values([{"case_id": item.id, "alert_id": alert.id, "added_by": SYSTEM, "added_at": now} for alert in serious])
        .on_conflict_do_nothing()
    )
    present = set(await db.scalars(select(CaseTask.text).where(CaseTask.case_id == item.id)))
    guides = dict.fromkeys(guide for alert in serious if (guide := playbooks.find(alert.rule_key)))
    steps = [step for step in dict.fromkeys(step for guide in guides for _, step in guide.steps) if step not in present]
    db.add_all(CaseTask(case_id=item.id, text=step, created_by=SYSTEM) for step in steps[:max(0, CASE_TASK_LIMIT - len(present))])
    return item.id

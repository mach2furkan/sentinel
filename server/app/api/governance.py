"""Response targets, rule quality, compliance, the management summary, software, storage and notifications."""

from datetime import datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import Field
from sqlalchemy import delete, func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, automation, fleet, governance, playbooks, policy, posture, rules, sanitize, software
from ..automation_models import CustomRule, SecondFactor
from ..config import get_settings
from ..db import get_db
from ..deps import get_current_user, require_admin
from ..models import Alert, Event, Host, MetricSample, ProcessSample, Snapshot, User, utcnow
from ..notifier import CHANNELS, announce, mailer, notifier, syslog
from ..schemas import ApiModel
from ..thresholds import get_thresholds
from ..workbench_models import CaseAlert
from .automation import SlaBody
from .fleet import load_snapshots

router = APIRouter(prefix="/api", tags=["governance"], dependencies=[Depends(get_current_user)])

NAME = func.coalesce(func.nullif(Host.display_name, ""), Host.hostname)
ACTIVE = ("open", "acknowledged")
FAMILY = func.split_part(Alert.rule_key, ":", 1)
ALERT_ROWS = 50_000


async def _alert_rows(db: AsyncSession, since: datetime) -> tuple[list[governance.AlertRow], bool]:
    """Alerts that were opened, taken up or closed since a moment, and all that are active."""
    rows = (await db.execute(
        select(Alert.id, Alert.host_id, NAME.label("hostname"), Alert.rule_key, Alert.title, Alert.severity, Alert.status, Alert.first_seen,
               Alert.acknowledged_at, Alert.resolved_at, Alert.resolved_by, Alert.assigned_to, Alert.resolution)
        .join(Host, Host.id == Alert.host_id)
        .where(or_(Alert.first_seen >= since, Alert.acknowledged_at >= since, Alert.resolved_at >= since, Alert.status.in_(ACTIVE)))
        .order_by(Alert.first_seen.desc()).limit(ALERT_ROWS + 1)
    )).all()
    return [governance.AlertRow(**row._mapping) for row in rows[:ALERT_ROWS]], len(rows) > ALERT_ROWS


# Response guides -----------------------------------------------------------------------


@router.get("/playbooks")
async def list_playbooks() -> list[dict[str, Any]]:
    """Every response guide with the rules it is for."""
    covered: dict[str, list[dict[str, str]]] = {}
    for rule in rules.RULES:
        found = playbooks.find(rule.key)
        if found:
            covered.setdefault(found.key, []).append({"key": rule.key, "title": rule.title})
    return [{**playbooks.playbook_out(book), "rules": covered.get(book.key, [])} for book in playbooks.PLAYBOOKS]


# Response targets ------------------------------------------------------------------------


@router.get("/sla")
async def sla(days: int = Query(default=30, ge=1, le=365), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    now = utcnow()
    since = now - timedelta(days=days)
    rows, truncated = await _alert_rows(db, since)
    relevant = [row for row in rows if row.first_seen >= since or row.status in ACTIVE]
    return {"days": days, "truncated": truncated, **governance.sla_report(relevant, policy.current("sla"), now)}


@router.put("/settings/sla")
async def save_sla(
    body: SlaBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    value = body.model_dump()
    await policy.store(db, "sla", value)
    await audit.record(db, user.username, "settings.sla", "", value, request)
    await db.commit()
    policy.remember("sla", value)
    return policy.current("sla")


@router.get("/rules/quality")
async def quality(days: int = Query(default=90, ge=1, le=365), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """How the alerts people closed were judged, per rule. Alerts that closed by themselves are not part of it."""
    # Every rule an operator wrote is judged on its own, all others by their family.
    subject = func.regexp_replace(Alert.rule_key, "^(evt[.]custom:[0-9]+|[^:]+).*$", "\\1")
    counts = (await db.execute(
        select(subject, Alert.resolution, func.count())
        .where(Alert.status == "resolved", Alert.resolved_at >= utcnow() - timedelta(days=days),
               Alert.resolved_by != governance.SYSTEM)
        .group_by(subject, Alert.resolution)
    )).all()
    titles = {f"evt.custom:{key}": name for key, name in await db.execute(select(CustomRule.id, CustomRule.name))}
    for family in {row[0] for row in counts}:
        rule = rules.find_rule(family)
        if family not in titles and rule:
            titles[family] = rule.title
    items = governance.rule_quality(counts, titles)
    return {
        "days": days, "rules": items, "labels": governance.RESOLUTIONS,
        "judged": sum(item["judged"] for item in items), "unjudged": sum(item["unjudged"] for item in items),
        "noisy": sum(1 for item in items if item["noisy"]),
    }


# Compliance ---------------------------------------------------------------------------------


@router.get("/compliance")
async def compliance(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """The state of the fleet against the controls the platform can observe."""
    state = await automation.load(db)
    general = await get_thresholds(db)
    hosts = list(await db.scalars(select(Host).order_by(func.lower(NAME))))
    snapshots: dict[str, dict[str, Any]] = {}
    for host_id, kind, payload in await db.execute(
        select(Snapshot.host_id, Snapshot.kind, Snapshot.payload)
        .where(Snapshot.kind.in_(("security", "connections", "agent_status")))
    ):
        snapshots.setdefault(host_id, {})[kind] = payload
    listed = set(await db.scalars(select(Snapshot.host_id).where(Snapshot.kind == "software")))
    skewed = set(await db.scalars(select(Alert.host_id).where(Alert.rule_key == "agent.clock", Alert.status.in_(ACTIVE))))

    results: dict[str, dict[str, str]] = {}
    for host in hosts:
        found = snapshots.get(host.id, {})
        limits = automation.apply_profiles(general, state.profiles, state.tags_of(host.id))
        checks = posture.evaluate(found.get("security"), found.get("connections"), host.last_metrics, limits)["checks"]
        collecting = sanitize.mapping(found.get("agent_status")).get("log_collection")
        results[host.id] = {
            **{check["key"]: check["status"] for check in checks},
            "logging": posture.UNKNOWN if not isinstance(collecting, bool) else posture.PASS if collecting else posture.FAIL,
            "clock": posture.FAIL if host.id in skewed else posture.PASS if host.last_seen else posture.UNKNOWN,
            "inventory": posture.PASS if host.id in listed else posture.FAIL,
        }
    administrators = {
        name: confirmed is not None for name, confirmed in await db.execute(
            select(User.username, SecondFactor.confirmed_at).outerjoin(SecondFactor, SecondFactor.user_id == User.id)
            .where(User.role == "admin")
        )
    }
    return {
        "generated_at": utcnow(), "hosts": len(hosts),
        **governance.compliance(
            [(host.id, host.display_name or host.hostname) for host in hosts], results, administrators,
            policy.current("retention")["events_days"],
        ),
    }


# Management summary ----------------------------------------------------------------------------


@router.get("/reports/executive")
async def executive(days: int = Query(default=7, ge=1, le=90), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """The period in figures and sentences, next to the period of the same length before it."""
    now = utcnow()
    start, before = now - timedelta(days=days), now - timedelta(days=2 * days)
    rows, truncated = await _alert_rows(db, before)
    current = governance.period_figures(rows, start, now)
    previous = governance.period_figures(rows, before, start)
    active = [row for row in rows if row.status in ACTIVE]
    targets = governance.sla_report([row for row in rows if row.first_seen >= start], policy.current("sla"), now)
    late = governance.sla_report(active, policy.current("sla"), now)["breach_count"]

    online_since = now - timedelta(seconds=get_settings().offline_after_seconds)
    hosts = list(await db.scalars(select(Host)))
    offline = sum(1 for host in hosts if host.last_seen is None or host.last_seen < online_since)
    first = min((host.enrolled_at for host in hosts), default=now)

    general = await get_thresholds(db)
    score = fleet.fleet_posture(
        [(host.id, host.display_name or host.hostname) for host in hosts],
        await load_snapshots(db, "security", "connections"),
        {host.id: host.last_metrics for host in hosts}, general, await automation.limits_by_host(db, general),
    )
    by_host: dict[str, dict[str, Any]] = {}
    by_rule: dict[str, dict[str, Any]] = {}
    for row in rows:
        if row.first_seen < start:
            continue
        host_entry = by_host.setdefault(row.host_id, {"host_id": row.host_id, "name": row.hostname, "alerts": 0, "critical": 0})
        host_entry["alerts"] += 1
        host_entry["critical"] += row.severity == "critical"
        rule = rules.find_rule(row.rule_key)
        own = row.rule_key.startswith("evt.custom:")
        key = row.rule_key if own or rule is None else rule.key
        rule_entry = by_rule.setdefault(key, {
            "rule_key": key, "title": row.title if own or rule is None else rule.title, "alerts": 0,
        })
        rule_entry["alerts"] += 1
    comparable = first <= before
    facts = {
        "current": current, "previous": previous, "comparable": comparable, "breaches": late, "offline": offline,
        "hosts": len(hosts), "open_critical": sum(1 for row in active if row.severity == "critical"),
        "sla_share": targets["totals"]["ack"]["share"], "posture": score["average"],
    }
    return {
        "days": days, "start": start, "end": now, "previous_start": before, "truncated": truncated, **facts,
        "changes": {key: governance.change(current[key], previous[key]) if comparable else None
                    for key in ("opened", "closed", "hosts", "ack_minutes", "resolve_minutes")},
        "active": len(active), "resolve_share": targets["totals"]["resolve"]["share"], "grade": score["grade"],
        "highlights": governance.highlights(facts),
        "top_hosts": sorted(by_host.values(), key=lambda item: (-item["critical"], -item["alerts"], item["name"]))[:5],
        "top_rules": sorted(by_rule.values(), key=lambda item: (-item["alerts"], item["title"]))[:5],
        "weak_checks": score["failing"][:5],
    }


# Software ------------------------------------------------------------------------------------------


@router.get("/fleet/software")
async def fleet_software(
    q: str = Query(default="", max_length=200), limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0, le=1_000_000), db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rows = await db.execute(
        select(Snapshot.host_id, NAME, Snapshot.payload).join(Host, Host.id == Snapshot.host_id).where(Snapshot.kind == "software")
    )
    found = software.inventory([(host_id, name, programs) for host_id, name, programs in rows], sanitize.text(q, 200))
    total = await db.scalar(select(func.count()).select_from(Host)) or 0
    return {**found, "hosts_total": total, "programs": found["programs"][offset:offset + limit]}


@router.get("/hosts/{host_id}/software")
async def host_software(host_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    if not await db.get(Host, host_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Bilgisayar bulunamadı")
    snapshot = await db.scalar(select(Snapshot).where(Snapshot.host_id == host_id, Snapshot.kind == "software"))
    return {"ts": snapshot.ts if snapshot else None, "programs": snapshot.payload if snapshot else None}


# Storage ----------------------------------------------------------------------------------------------


class RetentionBody(ApiModel):
    metrics_days: int = Field(ge=1, le=3650)
    events_days: int = Field(ge=1, le=3650)
    # Zero keeps closed alerts without a limit.
    alerts_days: int = Field(ge=0, le=3650)


TABLES_SQL = text("""
    SELECT c.relname AS name, pg_total_relation_size(c.oid) AS bytes,
           greatest(c.reltuples, pg_stat_get_live_tuples(c.oid), 0)::bigint AS rows
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind = 'r' AND n.nspname = current_schema()
     ORDER BY 2 DESC
""")


@router.get("/system/storage")
async def storage(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    tables = [dict(row._mapping) for row in await db.execute(TABLES_SQL)]
    now = utcnow()
    oldest = {}
    daily = {}
    for name, model in (("metric_samples", MetricSample), ("events", Event), ("process_samples", ProcessSample)):
        oldest[name] = await db.scalar(select(func.min(model.ts)))
        daily[name] = await db.scalar(select(func.count()).select_from(model).where(model.ts >= now - timedelta(days=1))) or 0
    return {
        "total_bytes": await db.scalar(text("SELECT pg_database_size(current_database())")),
        "tables": tables, "oldest": oldest, "rows_last_day": daily, "retention": policy.current("retention"),
    }


@router.put("/settings/retention")
async def save_retention(
    body: RetentionBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    """Set how long records are kept. Older ones are removed by the hourly cleanup, not by this request."""
    value = body.model_dump()
    await policy.store(db, "retention", value)
    await audit.record(db, user.username, "settings.retention", "", value, request)
    await db.commit()
    policy.remember("retention", value)
    return value


async def purge_closed_alerts(db: AsyncSession, days: int) -> int:
    """Remove closed alerts older than the period. Those that belong to a case stay with it."""
    if days <= 0:
        return 0
    result = await db.execute(delete(Alert).where(
        Alert.status == "resolved", Alert.resolved_at < utcnow() - timedelta(days=days),
        Alert.id.not_in(select(CaseAlert.alert_id)),
    ))
    return result.rowcount or 0  # type: ignore[attr-defined]


# Notifications ------------------------------------------------------------------------------------------


class DigestBody(ApiModel):
    enabled: bool
    minute: int = Field(ge=0, le=1439)
    utc_offset: int = Field(ge=-840, le=840)


@router.get("/notifications")
async def notifications() -> dict[str, Any]:
    return {
        **notifier.status(), "deliveries": list(notifier.deliveries), "digest": policy.current("digest"),
        "signed": bool(notifier.secret), "mail": {**mailer.status(), "deliveries": list(mailer.deliveries)},
        "syslog": {**syslog.status(), "deliveries": list(syslog.deliveries)},
    }


@router.post("/notifications/test")
async def test_notification(
    request: Request, channel: Literal["webhook", "mail", "syslog"] = "webhook", db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    """Send one message over a channel now and answer with what the receiver said."""
    target = CHANNELS[channel]
    if not target.enabled:
        variable = {
            "webhook": "SENTINEL_WEBHOOK_URL", "mail": "SENTINEL_SMTP_HOST, SENTINEL_SMTP_FROM, SENTINEL_SMTP_TO",
            "syslog": "SENTINEL_SYSLOG_HOST",
        }[channel]
        raise HTTPException(status.HTTP_409_CONFLICT, f"Bildirim adresi tanımlı değil ({variable})")
    await audit.record(db, user.username, "notification.test", channel, None, request)
    await db.commit()
    return await target.deliver_now({
        "text": f"Sentinel deneme bildirimi. Gönderen: {user.username}", "source": "sentinel", "type": "test",
    })


async def digest_facts(db: AsyncSession) -> dict[str, Any]:
    now = utcnow()
    start = now - timedelta(days=1)
    rows, _ = await _alert_rows(db, start)
    figures = governance.period_figures(rows, start, now)
    active = [row for row in rows if row.status in ACTIVE]
    online_since = now - timedelta(seconds=get_settings().offline_after_seconds)
    hosts, online = (await db.execute(
        select(func.count(), func.count().filter(Host.last_seen >= online_since)).select_from(Host)
    )).one()
    return {
        **figures, "active": len(active), "hosts": hosts, "online": online,
        "breaches": governance.sla_report(active, policy.current("sla"), now)["breach_count"],
        "events": await db.scalar(select(func.count()).select_from(Event).where(Event.ts >= start)) or 0,
    }


@router.get("/notifications/digest")
async def preview_digest(db: AsyncSession = Depends(get_db)) -> dict[str, str]:
    """The text the daily summary would have if it were sent now."""
    return {"text": governance.digest_text(await digest_facts(db))}


@router.put("/settings/digest")
async def save_digest(
    body: DigestBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    value = body.model_dump()
    await policy.store(db, "digest", value)
    await audit.record(db, user.username, "settings.digest", "", value, request)
    await db.commit()
    policy.remember("digest", value)
    return value


async def send_due_digest(db: AsyncSession) -> bool:
    """Called by the housekeeping loop: queue the summary of the day once its hour has come."""
    day = governance.digest_due(policy.current("digest"), policy.current("digest_state").get("day"), utcnow())
    if day is None or not any(channel.enabled for channel in CHANNELS.values()):
        return False
    message = {"text": governance.digest_text(await digest_facts(db)), "source": "sentinel", "type": "digest", "day": day}
    await policy.store(db, "digest_state", {"day": day})
    await db.commit()
    policy.remember("digest_state", {"day": day})
    announce(message)
    return True

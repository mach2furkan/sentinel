from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, automation, insights, playbooks, rules
from ..db import get_db
from ..deps import get_current_user, require_admin
from ..detection import risk_score
from ..hub import hub
from ..models import Alert, AlertNote, Event, Host, MetricSample, User, utcnow
from ..schemas import AlertResolve, NoteCreate
from ..serializers import alert_out, event_out, note_out
from ..thresholds import get_thresholds

router = APIRouter(prefix="/api/alerts", tags=["alerts"])

SEVERITY_ORDER = case(
    {"critical": 0, "high": 1, "medium": 2, "low": 3}, value=Alert.severity, else_=4
)


def alert_filters(
    status_: str | None, severity: str | None, category: str | None, host_id: str | None,
    assignee: str | None = None, username: str | None = None,
) -> list[Any]:
    """assignee is "me" (the user named by username), "none" (alerts without an owner) or a username."""
    conditions: list[Any] = []
    if status_ == "active":
        conditions.append(Alert.status.in_(("open", "acknowledged")))
    elif status_:
        conditions.append(Alert.status == status_)
    if severity:
        conditions.append(Alert.severity == severity)
    if category:
        conditions.append(Alert.category == category)
    if host_id:
        conditions.append(Alert.host_id == host_id)
    if assignee == "none":
        conditions.append(Alert.assigned_to.is_(None))
    elif assignee:
        conditions.append(Alert.assigned_to == (username if assignee == "me" else assignee))
    return conditions


@router.get("")
async def list_alerts(
    status_: str | None = Query(default=None, alias="status"),
    severity: str | None = None,
    category: str | None = None,
    host_id: str | None = None,
    assignee: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, Any]:
    conditions = alert_filters(status_, severity, category, host_id, assignee, user.username)
    total = await db.scalar(select(func.count()).select_from(Alert).where(*conditions))
    rows = await db.execute(
        select(Alert, Host)
        .join(Host, Host.id == Alert.host_id)
        .where(*conditions)
        .order_by(SEVERITY_ORDER if status_ in ("open", "active") else Alert.last_seen.desc(), Alert.last_seen.desc())
        .limit(limit)
        .offset(offset)
    )
    return {"total": total or 0, "items": [alert_out(alert, host) for alert, host in rows]}


async def lock_alerts(db: AsyncSession, ids: list[int]) -> tuple[dict[int, Alert], dict[str, Host]]:
    """Lock alerts for a change, together with their hosts, and read their current state.

    The hosts come first and both in a fixed order: a report of an agent holds its host row before it
    touches the alerts, so any other order could leave the two waiting for each other. The lock
    is the one an ordinary UPDATE takes; it does not stop others from inserting rows that refer to these.
    """
    host_ids = set(await db.scalars(select(Alert.host_id).where(Alert.id.in_(ids))))
    hosts = await db.scalars(
        select(Host).where(Host.id.in_(host_ids)).order_by(Host.id)
        .with_for_update(key_share=True).execution_options(populate_existing=True)
    )
    by_host = {host.id: host for host in hosts}
    alerts = await db.scalars(
        select(Alert).where(Alert.id.in_(ids)).order_by(Alert.id)
        .with_for_update(key_share=True).execution_options(populate_existing=True)
    )
    return {alert.id: alert for alert in alerts}, by_host


def change_alert(
    db: AsyncSession, alert: Alert, user: User, action: str, assignee: str | None = None, resolution: str | None = None,
) -> None:
    """Apply one operator action to a locked, active alert and write the event that records it."""
    details: dict[str, Any] = {"rule": alert.rule_key, "user": user.username}
    if action == "acknowledge":
        alert.status = "acknowledged"
        alert.acknowledged_by = user.username
        alert.acknowledged_at = utcnow()
        # Whoever takes up an alert nobody owns becomes its owner.
        alert.assigned_to = alert.assigned_to or user.username
        message = f"Uyarı incelemeye alındı: {alert.title}"
    elif action == "resolve":
        alert.status = "resolved"
        alert.resolved_at = utcnow()
        alert.resolved_by = user.username
        alert.resolution = resolution
        if resolution:
            details["resolution"] = resolution
        message = f"Uyarı kapatıldı: {alert.title}"
    else:
        alert.assigned_to = assignee
        details["assigned_to"] = assignee
        message = f"Uyarı atandı: {alert.title}" if assignee else f"Uyarı ataması kaldırıldı: {alert.title}"
    db.add(Event(host_id=alert.host_id, category="alert", severity="info", message=message, details=details))


async def refresh_risk(db: AsyncSession, hosts: list[Host]) -> None:
    """Recompute the risk score of locked hosts from the alerts that are still active."""
    await db.flush()
    severities: dict[str, list[str]] = {host.id: [] for host in hosts}
    rows = await db.execute(
        select(Alert.host_id, Alert.severity)
        .where(Alert.host_id.in_(list(severities)), Alert.status.in_(("open", "acknowledged")))
    )
    for host_id, severity in rows:
        severities[host_id].append(severity)
    for host in hosts:
        host.risk_score = risk_score(severities[host.id])


async def active_alert(db: AsyncSession, alert_id: int) -> tuple[Alert, Host]:
    """One alert, locked for a change. An alert that is gone or closed is answered as an error."""
    alerts, hosts = await lock_alerts(db, [alert_id])
    alert = alerts.get(alert_id)
    if not alert:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Uyarı bulunamadı")
    if alert.status == "resolved":
        raise HTTPException(status.HTTP_409_CONFLICT, "Uyarı zaten kapatılmış")
    return alert, hosts[alert.host_id]


async def _transition(
    db: AsyncSession, alert_id: int, user: User, action: str, request: Request, resolution: str | None = None,
) -> dict[str, Any]:
    alert, host = await active_alert(db, alert_id)
    change_alert(db, alert, user, action, resolution=resolution)
    await refresh_risk(db, [host])
    details = {"alert_id": alert.id, "host_id": alert.host_id, **({"resolution": resolution} if resolution else {})}
    await audit.record(db, user.username, f"alert.{alert.status}", alert.rule_key, details, request)
    await db.commit()
    await hub.broadcast({"type": "alert", "host_id": alert.host_id})
    return alert_out(alert, host)


@router.post("/{alert_id}/acknowledge")
async def acknowledge(
    alert_id: int, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict:
    return await _transition(db, alert_id, user, "acknowledge", request)


@router.post("/{alert_id}/resolve")
async def resolve(
    alert_id: int, request: Request, body: AlertResolve | None = None, db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict:
    return await _transition(db, alert_id, user, "resolve", request, body.resolution if body else None)


async def _get_alert(db: AsyncSession, alert_id: int) -> Alert:
    alert = await db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Uyarı bulunamadı")
    return alert


async def _notes(db: AsyncSession, alert_id: int) -> list[dict[str, Any]]:
    rows = await db.scalars(select(AlertNote).where(AlertNote.alert_id == alert_id).order_by(AlertNote.ts, AlertNote.id))
    return [note_out(note) for note in rows]


@router.get("/{alert_id}/evidence")
async def evidence(
    alert_id: int, db: AsyncSession = Depends(get_db), _: User = Depends(get_current_user)
) -> dict[str, Any]:
    """What was measured and recorded on the host around the alert: the reason it opened, shown as data."""
    alert = await _get_alert(db, alert_id)
    host = await db.get(Host, alert.host_id)
    now = utcnow()
    window = insights.evidence_window(alert.first_seen, alert.last_seen, alert.resolved_at, now)

    metric = insights.metric_for(
        alert.rule_key, await automation.host_thresholds(db, alert.host_id, await get_thresholds(db))
    )
    if metric:
        rows = await db.execute(
            select(MetricSample.ts, getattr(MetricSample, metric["column"]))
            .where(MetricSample.host_id == alert.host_id, MetricSample.ts >= window["metric_start"],
                   MetricSample.ts <= window["metric_end"])
            .order_by(MetricSample.ts)
        )
        nullable = metric["column"] in {"cpu", "mem", "net_sent_rate"}
        points = [(ts, None if nullable and value == -1 else value) for ts, value in rows]
        metric = {**metric, "points": insights.downsample(points),
                  "opened": alert.first_seen, "closed": alert.resolved_at}

    events = await db.scalars(
        select(Event)
        .where(Event.host_id == alert.host_id, Event.ts >= window["event_start"], Event.ts <= window["event_end"])
        .order_by(Event.ts, Event.id).limit(100)
    )
    related = await db.scalars(
        select(Alert)
        .where(Alert.host_id == alert.host_id, Alert.id != alert.id, Alert.first_seen <= window["event_end"],
               or_(Alert.resolved_at.is_(None), Alert.resolved_at >= window["event_start"]))
        .order_by(Alert.first_seen).limit(50)
    )
    rule = rules.find_rule(alert.rule_key)
    return {
        "alert": alert_out(alert, host),
        "rule": {"key": rule.key, "title": rule.title, "description": rule.description, "kind": rule.kind,
                 "tactics": [{"id": tactic, "name": rules.TACTICS[tactic]} for tactic in rules.tactics_for(rule.key)]}
        if rule else None,
        "metric": metric,
        "window": {"start": window["event_start"], "end": window["event_end"]},
        "events": [event_out(event) for event in events],
        "related": [alert_out(item, host) for item in related],
        "notes": await _notes(db, alert.id),
        "playbook": playbooks.for_rule(alert.rule_key),
    }


@router.get("/{alert_id}/notes")
async def list_notes(
    alert_id: int, db: AsyncSession = Depends(get_db), _: User = Depends(get_current_user)
) -> list[dict[str, Any]]:
    await _get_alert(db, alert_id)
    return await _notes(db, alert_id)


@router.post("/{alert_id}/notes", status_code=status.HTTP_201_CREATED)
async def add_note(
    alert_id: int, body: NoteCreate, request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    """Record what the operator found; the note stays with the alert and is part of its report."""
    alert = await _get_alert(db, alert_id)
    note = AlertNote(alert_id=alert.id, username=user.username, text=body.text)
    db.add(note)
    db.add(Event(
        host_id=alert.host_id, category="alert", severity="info", message=f"Uyarıya inceleme notu eklendi: {alert.title}",
        details={"rule": alert.rule_key, "user": user.username},
    ))
    await audit.record(db, user.username, "alert.note", alert.rule_key, {"alert_id": alert.id, "host_id": alert.host_id}, request)
    await db.commit()
    await hub.broadcast({"type": "alert", "host_id": alert.host_id})
    return note_out(note)

"""How a team works with Sentinel: the rota, notes, grouped alerts, case reviews, the banner and the state of the installation."""

import platform
import shutil
import sys
from datetime import date, datetime, timedelta
from pathlib import Path as FilePath
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import Field, field_validator, model_validator
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from .. import __version__, alerting, audit, clock, duty, policy, readiness, rules, telemetry, upkeep
from ..asset_models import CaseEvidence, HostAsset
from ..automation_models import CaseTask, SecondFactor
from ..config import get_settings, published_secrets
from ..db import get_db
from ..deps import get_current_user, require_admin
from ..models import Alert, Host, User, utcnow
from ..notifier import CHANNELS, announce, syslog
from ..schemas import ApiModel
from ..shipper import shipper
from ..team_models import CaseReview, HostNote
from ..workbench_models import CaseAlert, CaseNote
from . import governance as governance_api
from . import workbench as cases
from .automation import Minute, Offset
from .stewardship import _save

router = APIRouter(prefix="/api", tags=["teamwork"], dependencies=[Depends(get_current_user)])

ACTIVE = ("open", "acknowledged")
NAME = cases.NAME


# Alerts by rule --------------------------------------------------------------------------------------

GROUP_ROWS = 2000


@router.get("/workbench/alert-groups")
async def alert_groups(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """The active alerts by the rule that raised them: fifty computers with one cause are one line."""
    rows = (await db.execute(
        select(Alert.id, Alert.rule_key, Alert.title, Alert.severity, Alert.status, Alert.first_seen, Alert.last_seen,
               Alert.assigned_to, Alert.host_id, NAME)
        .join(Host, Host.id == Alert.host_id).where(Alert.status.in_(ACTIVE)).order_by(Alert.last_seen.desc()).limit(GROUP_ROWS + 1)
    )).all()
    groups: dict[str, dict[str, Any]] = {}
    for alert_id, rule_key, title, severity, state, first, last, owner, host_id, name in rows[:GROUP_ROWS]:
        rule, family = rules.find_rule(rule_key), rules.rule_family(rule_key)
        # Rules people wrote share one family and are told apart by their title.
        own = family in ("evt.custom", "ioc", "evt.ioc") or rule is None
        group = groups.setdefault(rule_key if own else family, {
            "key": rule_key if own else family, "title": title if own or rule is None else rule.title, "severity": severity,
            "alerts": 0, "open": 0, "unowned": 0, "first_seen": first, "last_seen": last, "hosts": {}, "ids": [],
        })
        group["alerts"] += 1
        group["open"] += state == "open"
        group["unowned"] += owner is None
        group["severity"] = max(group["severity"], severity, key=lambda item: alerting.RANK.get(item, 0))
        group["first_seen"], group["last_seen"] = min(group["first_seen"], first), max(group["last_seen"], last)
        group["hosts"][host_id] = name
        group["ids"].append(alert_id)
    found = []
    for group in groups.values():
        hosts = sorted(group["hosts"].items(), key=lambda pair: pair[1].casefold())
        found.append({**group, "hosts": [{"host_id": key, "name": name} for key, name in hosts]})
    found.sort(key=lambda item: (-alerting.RANK.get(item["severity"], 0), -len(item["hosts"]), item["title"]))
    return {"groups": found, "alerts": min(len(rows), GROUP_ROWS), "truncated": len(rows) > GROUP_ROWS}


# Cases: merging and reviewing ---------------------------------------------------------------------------


class MergeBody(ApiModel):
    source_id: int = Field(ge=1, le=2**31 - 1)


@router.post("/cases/{case_id}/merge")
async def merge_case(
    case_id: cases.CaseId, body: MergeBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    """Bring everything of another case into this one and close the other. Nothing is lost: a file both hold stays in both."""
    if body.source_id == case_id:
        raise HTTPException(422, "Bir vaka kendisiyle birleştirilemez")
    # Locked in a fixed order: merging A into B and B into A at once must not wait for each other.
    locked = {key: await cases._case(db, key, lock=True) for key in sorted((case_id, body.source_id))}
    target, source = locked[case_id], locked[body.source_id]
    if "closed" in (target.status, source.status):
        raise HTTPException(status.HTTP_409_CONFLICT, "Kapatılmış bir vaka birleştirilemez")
    alert_ids = list(await db.scalars(select(CaseAlert.alert_id).where(CaseAlert.case_id == source.id)))
    added = await cases._link(db, target.id, alert_ids, user.username)
    for model in (CaseNote, CaseTask):
        await db.execute(update(model).where(model.case_id == source.id).values(case_id=target.id))
    present = select(CaseEvidence.sha256).where(CaseEvidence.case_id == target.id)
    await db.execute(
        update(CaseEvidence).where(CaseEvidence.case_id == source.id, CaseEvidence.sha256.not_in(present)).values(case_id=target.id)
        .execution_options(synchronize_session=False)
    )
    now = utcnow()
    db.add(CaseNote(case_id=target.id, ts=now, username=user.username, text=f"Vaka #{source.id} bu vakayla birleştirildi: {source.title}"))
    source.status, source.closed_at, source.closed_by, source.updated_at = "closed", now, user.username, now
    source.resolution = f"Vaka #{target.id} ile birleştirildi."
    target.updated_at = now
    if alerting.RANK[source.severity] > alerting.RANK[target.severity]:
        target.severity = source.severity
    await audit.record(
        db, user.username, "case.merge", target.title, {"case_id": target.id, "source_id": source.id, "alert_ids": added}, request
    )
    await db.commit()
    await cases._announce()
    return await cases._case_detail(db, target)


ReviewText = Annotated[str, Field(max_length=4000)]


class ReviewBody(ApiModel):
    root_cause: ReviewText = ""
    impact: ReviewText = ""
    went_well: ReviewText = ""
    improve: ReviewText = ""

    @model_validator(mode="after")
    def _something(self) -> "ReviewBody":
        for key in ReviewBody.model_fields:
            setattr(self, key, getattr(self, key).strip())
        if not (self.root_cause or self.impact or self.went_well or self.improve):
            raise ValueError("En az bir alanı doldurun")
        return self


@router.put("/cases/{case_id}/review")
async def save_review(
    case_id: cases.CaseId, body: ReviewBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    """What was learned. It is written once the case is closed, when the whole course of events is known."""
    item = await cases._case(db, case_id, lock=True)
    if item.status != "closed":
        raise HTTPException(status.HTTP_409_CONFLICT, "Değerlendirme, vaka kapatıldıktan sonra yazılır")
    review = await db.get(CaseReview, case_id) or CaseReview(case_id=case_id)
    for key, value in body.model_dump().items():
        setattr(review, key, value)
    review.updated_by, review.updated_at = user.username, utcnow()
    db.add(review)
    await audit.record(db, user.username, "case.review", item.title, {"case_id": item.id}, request)
    await db.commit()
    await cases._announce()
    return await cases._case_detail(db, item)


# The logbook of a computer --------------------------------------------------------------------------------

NOTE_ROWS = 200


class HostNoteBody(ApiModel):
    text: str = Field(min_length=1, max_length=2000)

    @field_validator("text")
    @classmethod
    def _written(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Not boş olamaz")
        return value.strip()


def _note_out(note: HostNote) -> dict[str, Any]:
    return {"id": note.id, "ts": note.ts, "username": note.username, "text": note.text}


@router.get("/hosts/{host_id}/notes")
async def host_notes(host_id: str, db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    rows = await db.scalars(select(HostNote).where(HostNote.host_id == host_id).order_by(HostNote.id.desc()).limit(NOTE_ROWS))
    return [_note_out(note) for note in rows]


@router.post("/hosts/{host_id}/notes", status_code=status.HTTP_201_CREATED)
async def add_host_note(
    host_id: str, body: HostNoteBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    host = await cases._host(db, host_id)
    note = HostNote(host_id=host.id, username=user.username, text=body.text)
    db.add(note)
    await audit.record(db, user.username, "host.note", host.hostname, {"host_id": host.id}, request)
    await db.commit()
    return _note_out(note)


@router.delete("/hosts/{host_id}/notes/{note_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_host_note(
    host_id: str, note_id: Annotated[int, Path(ge=1, le=2**63 - 1)], request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> None:
    host = await cases._host(db, host_id)
    gone = await db.scalar(delete(HostNote).where(HostNote.id == note_id, HostNote.host_id == host_id).returning(HostNote.username))
    if gone is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not bulunamadı")
    await audit.record(db, user.username, "host.note_delete", host.hostname, {"host_id": host.id, "written_by": gone}, request)
    await db.commit()


# The usual day of a computer ----------------------------------------------------------------------------------

HOURLY = {"cpu": "cpu", "mem": "mem", "sent": "net_sent_rate", "recv": "net_recv_rate", "processes": "process_count"}


@router.get("/hosts/{host_id}/hourly")
async def hourly(
    host_id: str, metric: Literal["cpu", "mem", "sent", "recv", "processes"] = "cpu",
    tz_offset: int = Query(default=180, ge=-840, le=840), db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """A measurement by the hour of the day: what was usual on earlier days, and today beside it."""
    host = await cases._host(db, host_id)
    now = utcnow()
    today = clock.midnight(now, tz_offset)
    zone = policy.current("timezone")["name"]
    # The column comes from the table above, never from a request. -1 marks a reading that was not available.
    column = f"nullif({HOURLY[metric]}, -1)"
    moment = "ts AT TIME ZONE :zone" if zone else "(ts AT TIME ZONE 'UTC') + make_interval(mins => CAST(:tz AS integer))"
    rows = (await db.execute(
        text(f"""
            SELECT CAST(extract(hour FROM {moment}) AS integer) AS hour,
                   avg({column}) FILTER (WHERE ts < :today) AS usual,
                   percentile_cont(0.95) WITHIN GROUP (ORDER BY {column}) FILTER (WHERE ts < :today) AS high,
                   count({column}) FILTER (WHERE ts < :today) AS samples,
                   avg({column}) FILTER (WHERE ts >= :today) AS today
              FROM metric_samples WHERE host_id = :host AND ts >= :since GROUP BY 1
        """),  # noqa: S608
        {"today": today, "since": today - timedelta(days=28), "host": host.id, **({"zone": zone} if zone else {"tz": tz_offset})},
    )).mappings().all()
    days = await db.scalar(
        text("SELECT count(DISTINCT CAST(ts AS date)) FROM metric_samples WHERE host_id = :host AND ts >= :since AND ts < :today"),
        {"today": today, "since": today - timedelta(days=28), "host": host.id},
    ) or 0
    by_hour = {row["hour"]: row for row in rows}

    def number(value: Any) -> float | None:
        return None if value is None else round(float(value), 1)

    return {"metric": metric, "days": days, "hours": [
        {"hour": hour, "usual": number(row["usual"]), "high": number(row["high"]), "today": number(row["today"]), "samples": row["samples"]}
        if (row := by_hour.get(hour)) else {"hour": hour, "usual": None, "high": None, "today": None, "samples": 0}
        for hour in range(24)
    ]}


# Time zone, rota, weekly report and banner ----------------------------------------------------------------------


class ZoneBody(ApiModel):
    name: str = Field(max_length=64)

    @field_validator("name")
    @classmethod
    def _known(cls, value: str) -> str:
        if value and value not in clock.names():
            raise ValueError("Bilinmeyen saat dilimi")
        return value


def _zone_out() -> dict[str, Any]:
    name = policy.current("timezone")["name"]
    return {"name": name, "now": clock.local(utcnow(), 0).isoformat() if name else None}


@router.get("/settings/timezone")
async def read_zone() -> dict[str, Any]:
    return {**_zone_out(), "names": sorted(clock.names())}


@router.put("/settings/timezone")
async def save_zone(
    body: ZoneBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    await _save(db, "timezone", body.model_dump(), user, request)
    return _zone_out()


class OncallBody(ApiModel):
    enabled: bool
    members: list[Annotated[str, Field(max_length=64)]] = Field(max_length=50)
    start: date
    days: int = Field(ge=1, le=28)
    minute: Minute
    utc_offset: Offset
    severity: Literal["low", "medium", "high", "critical"]

    @model_validator(mode="after")
    def _staffed(self) -> "OncallBody":
        if self.enabled and not self.members:
            raise ValueError("Nöbet listesine en az bir yönetici ekleyin")
        return self


def _oncall_out() -> dict[str, Any]:
    value, now = policy.current("oncall"), utcnow()
    return {"settings": value, "on_duty": duty.on_duty(value, now), "schedule": duty.schedule(value, now)}


@router.get("/settings/oncall")
async def read_oncall() -> dict[str, Any]:
    return _oncall_out()


@router.put("/settings/oncall")
async def save_oncall(
    body: OncallBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    known = set(await db.scalars(select(User.username).where(User.role == "admin", User.username.in_(body.members))))
    unknown = sorted(set(body.members) - known)
    if unknown:
        raise HTTPException(422, "Yönetici hesabı değil: " + ", ".join(unknown))
    await _save(db, "oncall", body.model_dump(mode="json"), user, request)
    return _oncall_out()


class WeeklyBody(ApiModel):
    enabled: bool
    weekday: int = Field(ge=1, le=7)
    minute: Minute
    utc_offset: Offset


@router.get("/settings/weekly")
async def read_weekly(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    return {"settings": policy.current("weekly"), "text": duty.weekly_text(await governance_api.executive(7, db))}


@router.put("/settings/weekly")
async def save_weekly(
    body: WeeklyBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    return await _save(db, "weekly", body.model_dump(), user, request)


async def send_due_weekly(db: AsyncSession) -> bool:
    """Called by the housekeeping loop: queue the weekly report once its day and hour have come."""
    day = duty.weekly_due(policy.current("weekly"), policy.current("weekly_state").get("day"), utcnow())
    if day is None or not any(channel.enabled for channel in CHANNELS.values()):
        return False
    report = await governance_api.executive(7, db)
    await policy.store(db, "weekly_state", {"day": day})
    await db.commit()
    policy.remember("weekly_state", {"day": day})
    announce({"text": duty.weekly_text(report), "source": "sentinel", "type": "weekly", "day": day})
    return True


class AnnouncementBody(ApiModel):
    text: str = Field(max_length=300)
    tone: Literal["info", "warning"] = "info"
    # Zero keeps the banner until it is removed.
    hours: int = Field(default=24, ge=0, le=24 * 30)


@router.get("/announcement")
async def read_announcement() -> dict[str, Any] | None:
    value = policy.current("announcement")
    if not value["text"] or (value["until"] and datetime.fromisoformat(value["until"]) <= utcnow()):
        return None
    return value


@router.put("/announcement")
async def save_announcement(
    body: AnnouncementBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any] | None:
    """The line everyone sees at the top of the panel. An empty text removes it."""
    now = utcnow()
    await _save(db, "announcement", {
        "text": body.text.strip(), "tone": body.tone, "by": user.username, "ts": now.isoformat(),
        "until": (now + timedelta(hours=body.hours)).isoformat() if body.hours else None,
    }, user, request)
    return await read_announcement()


# The state of the installation -------------------------------------------------------------------------------------


def _free_bytes() -> int | None:
    """Free space where the backups go; the database may be on another computer."""
    folder = upkeep.directory()
    place = next((path for path in (folder, *folder.parents) if path.exists()), None) if folder else FilePath.cwd()
    try:
        return shutil.disk_usage(place).free if place else None
    except OSError:
        return None


async def _facts(db: AsyncSession, request: Request) -> dict[str, Any]:
    settings, state, now = get_settings(), policy.current("upkeep_state"), utcnow()
    admins, protected = (await db.execute(
        select(func.count(), func.count(SecondFactor.confirmed_at)).select_from(User)
        .outerjoin(SecondFactor, SecondFactor.user_id == User.id).where(User.role == "admin")
    )).one()
    hosts, silent = (await db.execute(
        select(func.count(), func.count().filter(func.coalesce(Host.last_seen, Host.enrolled_at) < now - timedelta(days=30)))
        .select_from(Host)
    )).one()
    address = request.client.host if request.client else ""
    rules_now = policy.current("upkeep")
    return {
        "published_secrets": published_secrets(settings),
        "https": request.url.scheme == "https", "local": address in ("127.0.0.1", "::1"),
        "admins": admins, "admins_2fa": protected, "network": policy.current("network")["enabled"],
        "channels": {name: {"enabled": channel.enabled, "last_error": channel.last_error} for name, channel in CHANNELS.items()},
        "webhook_signed": bool(settings.webhook_secret), "syslog_protocol": syslog.settings.syslog_protocol,
        "escalation": policy.current("alerting")["escalate_minutes"] > 0,
        "last_backup": state.get("backup"), "last_seal": state.get("seal"),
        "daily_backup": rules_now["backup"], "daily_seal": rules_now["seal"], "free_bytes": _free_bytes(),
        "hosts": hosts, "silent": silent,
        "outdated": await db.scalar(select(func.count()).select_from(Alert).where(
            Alert.rule_key == "agent.outdated", Alert.status.in_(ACTIVE))) or 0,
        "assets": await db.scalar(select(func.count()).select_from(HostAsset).where(HostAsset.owner != "")) or 0,
    }


async def _readiness(db: AsyncSession, request: Request) -> dict[str, Any]:
    checks = readiness.evaluate(await _facts(db, request), utcnow())
    return {
        "score": readiness.score(checks), "checks": [vars(check) for check in checks],
        "counts": {state: sum(check.state == state for check in checks) for state in readiness.WEIGHT},
    }


@router.get("/system/readiness")
async def read_readiness(request: Request, db: AsyncSession = Depends(get_db), _: User = Depends(require_admin)) -> dict[str, Any]:
    return await _readiness(db, request)


# The policies that hold numbers and switches only.
SHOWN_POLICIES = ("alerting", "upkeep", "retention", "sla", "digest", "weekly", "timezone", "access")


@router.get("/system/support")
async def support_bundle(request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)) -> Response:
    """What someone who helps needs to know about the installation. It names no computer, person, address or secret."""
    # A plain row count of every table; the names come from the database itself.
    tables = (await db.execute(text(
        "SELECT relname, reltuples::bigint, pg_total_relation_size(oid) FROM pg_class "
        "WHERE relkind = 'r' AND relnamespace = current_schema()::regnamespace ORDER BY relname"
    ))).all()
    severities = dict((await db.execute(
        select(Alert.severity, func.count()).where(Alert.status.in_(ACTIVE)).group_by(Alert.severity)
    )).tuples().all())
    state = await _readiness(db, request)
    document = {
        "format": 1, "created_at": utcnow().isoformat(), "version": __version__,
        "python": sys.version.split()[0], "platform": platform.platform(),
        "database": {
            "version": await db.scalar(text("SHOW server_version")),
            "bytes": await db.scalar(text("SELECT pg_database_size(current_database())")),
            "tables": [{"name": name, "rows": max(0, rows), "bytes": size} for name, rows, size in tables],
        },
        "uptime_seconds": round(telemetry.time.time() - telemetry.started_at),
        "ingest": telemetry.ingest_stats(), "requests": telemetry.requests_summary(),
        "elasticsearch": {key: value for key, value in shipper.status().items() if key != "last_error"},
        "channels": {name: {"enabled": channel.enabled, "sent": channel.sent, "failed": channel.failed, "queued": len(channel.queue)}
                     for name, channel in CHANNELS.items()},
        "policies": {key: policy.current(key) for key in SHOWN_POLICIES},
        "network_restricted": policy.current("network")["enabled"], "active_alerts": severities,
        # Without the sentence of each check: the one about channels may repeat an address.
        "readiness": {"score": state["score"], "checks": {check["key"]: check["state"] for check in state["checks"]}},
    }
    await audit.record(db, user.username, "system.support", "", None, request)
    await db.commit()
    return JSONResponse(document, headers={"Content-Disposition": 'attachment; filename="sentinel-destek.json"'})

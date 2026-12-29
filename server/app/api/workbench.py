"""Investigation workbench: host tags, cases, traces, inventories, activity, outages and handover."""

import ipaddress
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response, status
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import Field, field_validator
from sqlalchemy import case, delete, func, or_, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, automation, exports, playbooks, policy, sanitize, workbench
from ..asset_models import CaseEvidence
from ..automation_models import CaseTask
from ..config import get_settings
from ..db import get_db
from ..deps import get_current_user, require_admin
from ..hub import hub
from ..models import Alert, AlertNote, Event, Host, Snapshot, User, utcnow
from ..schemas import ApiModel
from ..serializers import alert_out, event_out
from ..team_models import CaseReview
from ..thresholds import get_thresholds
from ..workbench_models import Case, CaseAlert, CaseNote, HostTag

router = APIRouter(prefix="/api", tags=["workbench"], dependencies=[Depends(get_current_user)])

NAME = func.coalesce(func.nullif(Host.display_name, ""), Host.hostname)
ACTIVE = ("open", "acknowledged")
SEVERITY_ORDER = case({"critical": 0, "high": 1, "medium": 2, "low": 3}, value=Alert.severity, else_=4)

TAG_ROWS = 20000
CASE_ALERT_ROWS = 500
CASE_NOTE_ROWS = 500
TRACE_EVENTS = 100
TRACE_ALERTS = 50
TRACE_GROUPS = 5000
OUTAGE_LIMIT = 2000
HANDOVER_ROWS = 50
HANDOVER_HOSTS = 100
HANDOVER_NOTES = 30

SEVERITY_PATTERN = "^(low|medium|high|critical)$"
STATUS_PATTERN = "^(open|investigating|closed)$"

CaseId = Annotated[int, Path(ge=1, le=2**31 - 1)]
AlertId = Annotated[int, Field(ge=1, le=2**63 - 1)]

HEATMAP_SQL = text("""
    SELECT CAST(extract(isodow FROM local) AS integer) AS day, CAST(extract(hour FROM local) AS integer) AS hour,
           count(*) AS n
      FROM (
        SELECT (ts AT TIME ZONE 'UTC') + make_interval(mins => CAST(:tz AS integer)) AS local
          FROM events
         WHERE ts >= :since
           AND (CAST(:category AS text) IS NULL OR category = CAST(:category AS text))
           AND (CAST(:severity AS text) IS NULL OR severity = CAST(:severity AS text))
           AND (CAST(:host_id AS text) IS NULL OR host_id = CAST(:host_id AS text))
      ) shifted
     GROUP BY 1, 2
""")


async def _host(db: AsyncSession, host_id: str, *, lock: bool = False) -> Host:
    host = await db.get(Host, host_id, with_for_update=lock or None)
    if not host:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Bilgisayar bulunamadı")
    return host


def _escape(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _retention() -> int:
    return policy.current("retention")["events_days"]


# Tags -------------------------------------------------------------------------


class TagsUpdate(ApiModel):
    tags: list[Annotated[str, Field(max_length=64)]] = Field(max_length=50)


@router.get("/workbench/tags")
async def tags(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    rows = (await db.execute(
        select(HostTag.host_id, HostTag.tag).order_by(HostTag.host_id, HostTag.tag).limit(TAG_ROWS + 1)
    )).all()
    hosts: dict[str, list[str]] = {}
    counts: dict[str, int] = {}
    for host_id, tag in rows[:TAG_ROWS]:
        hosts.setdefault(host_id, []).append(tag)
        counts[tag] = counts.get(tag, 0) + 1
    return {
        "tags": [{"tag": tag, "hosts": counts[tag]} for tag in sorted(counts)],
        "hosts": hosts,
        "truncated": len(rows) > TAG_ROWS,
    }


@router.put("/hosts/{host_id}/tags")
async def set_tags(
    host_id: str, body: TagsUpdate, request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> list[str]:
    """Replace the tags of a host."""
    try:
        wanted = workbench.normalize_tags(body.tags)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    # The lock puts two writers of one host in line, so neither inserts what the other just did.
    host = await _host(db, host_id, lock=True)
    current = set(await db.scalars(select(HostTag.tag).where(HostTag.host_id == host_id)))
    added = sorted(set(wanted) - current)
    removed = sorted(current - set(wanted))
    if removed:
        await db.execute(delete(HostTag).where(HostTag.host_id == host_id, HostTag.tag.in_(removed)))
    db.add_all(HostTag(host_id=host_id, tag=tag, created_by=user.username) for tag in added)
    await audit.record(db, user.username, "host.tags", host.hostname, {"added": added, "removed": removed}, request)
    await db.commit()
    automation.invalidate()
    await hub.broadcast({"type": "host", "host_id": host_id})
    return wanted


# Cases ------------------------------------------------------------------------


def _stripped(value: Any) -> Any:
    return value.strip() if isinstance(value, str) else value


class CaseCreate(ApiModel):
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=4000)
    severity: str = Field(pattern=SEVERITY_PATTERN)
    alert_ids: list[AlertId] = Field(default_factory=list, max_length=100)

    _strip = field_validator("title", "description", mode="before")(_stripped)


class CaseUpdate(ApiModel):
    title: str | None = Field(default=None, min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    severity: str | None = Field(default=None, pattern=SEVERITY_PATTERN)
    status: str | None = Field(default=None, pattern=STATUS_PATTERN)
    owner: str | None = Field(default=None, max_length=64)
    resolution: str | None = Field(default=None, max_length=4000)

    _strip = field_validator("title", "description", "owner", "resolution", mode="before")(_stripped)


class CaseAlerts(ApiModel):
    alert_ids: list[AlertId] = Field(min_length=1, max_length=100)


class CaseNoteCreate(ApiModel):
    text: str = Field(min_length=1, max_length=2000)

    _strip = field_validator("text", mode="before")(_stripped)


def _case_out(item: Case) -> dict[str, Any]:
    return {
        "id": item.id, "title": item.title, "description": item.description, "severity": item.severity,
        "status": item.status, "owner": item.owner, "created_by": item.created_by, "created_at": item.created_at,
        "updated_at": item.updated_at, "closed_at": item.closed_at, "closed_by": item.closed_by,
        "resolution": item.resolution,
    }


def _case_note_out(note: CaseNote) -> dict[str, Any]:
    return {"id": note.id, "ts": note.ts, "username": note.username, "text": note.text}


async def _case(db: AsyncSession, case_id: int, *, lock: bool = False) -> Case:
    item = await db.get(Case, case_id, with_for_update=lock or None)
    if not item:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Vaka bulunamadı")
    return item


async def _case_counts(db: AsyncSession, case_ids: list[int]) -> dict[int, dict[str, int]]:
    rows = await db.execute(
        select(
            CaseAlert.case_id, func.count(), func.count(func.distinct(Alert.host_id)),
            func.count().filter(Alert.status.in_(ACTIVE)),
        )
        .join(Alert, Alert.id == CaseAlert.alert_id)
        .where(CaseAlert.case_id.in_(case_ids))
        .group_by(CaseAlert.case_id)
    )
    return {
        case_id: {"alert_count": alerts, "host_count": hosts, "active_alerts": active}
        for case_id, alerts, hosts, active in rows
    }


def _task_out(task: CaseTask) -> dict[str, Any]:
    return {
        "id": task.id, "text": task.text, "done": task.done, "done_by": task.done_by, "done_at": task.done_at,
        "created_by": task.created_by, "created_at": task.created_at,
    }


def _evidence_out(item: CaseEvidence) -> dict[str, Any]:
    return {
        "id": item.id, "name": item.name, "size": item.size, "sha256": item.sha256, "note": item.note,
        "added_by": item.added_by, "added_at": item.added_at,
    }


def _review_out(item: CaseReview | None) -> dict[str, Any] | None:
    names = ("root_cause", "impact", "went_well", "improve", "updated_by", "updated_at")
    return {name: getattr(item, name) for name in names} if item else None


async def _tasks(db: AsyncSession, case_id: int) -> list[CaseTask]:
    return list(await db.scalars(select(CaseTask).where(CaseTask.case_id == case_id).order_by(CaseTask.id)))


NO_ALERTS = {"alert_count": 0, "host_count": 0, "active_alerts": 0}


async def _case_detail(db: AsyncSession, item: Case) -> dict[str, Any]:
    linked = select(CaseAlert.alert_id).where(CaseAlert.case_id == item.id)
    rows = (await db.execute(
        select(Alert, Host).join(Host, Host.id == Alert.host_id).where(Alert.id.in_(linked))
        .order_by(Alert.first_seen, Alert.id).limit(CASE_ALERT_ROWS + 1)
    )).all()
    hosts = (await db.execute(
        select(Host.id, NAME)
        .where(Host.id.in_(select(Alert.host_id).where(Alert.id.in_(linked))))
        .order_by(func.lower(NAME)).limit(CASE_ALERT_ROWS)
    )).all()
    first_seen, last_seen = (await db.execute(
        select(func.min(Alert.first_seen), func.max(Alert.last_seen)).where(Alert.id.in_(linked))
    )).one()
    notes = await db.scalars(
        select(CaseNote).where(CaseNote.case_id == item.id).order_by(CaseNote.ts.desc(), CaseNote.id.desc())
        .limit(CASE_NOTE_ROWS)
    )
    counts = await _case_counts(db, [item.id])
    return {
        **_case_out(item),
        **counts.get(item.id, NO_ALERTS),
        "alerts": [alert_out(alert, host) for alert, host in rows[:CASE_ALERT_ROWS]],
        "truncated": len(rows) > CASE_ALERT_ROWS,
        "notes": [_case_note_out(note) for note in reversed(list(notes))],
        "tasks": [_task_out(task) for task in await _tasks(db, item.id)],
        "evidence": [_evidence_out(entry) for entry in await db.scalars(
            select(CaseEvidence).where(CaseEvidence.case_id == item.id).order_by(CaseEvidence.id)
        )],
        "review": _review_out(await db.get(CaseReview, item.id, populate_existing=True)),
        "hosts": [{"host_id": host_id, "name": name} for host_id, name in hosts],
        "first_seen": first_seen,
        "last_seen": last_seen,
    }


async def _link(db: AsyncSession, case_id: int, alert_ids: list[int], username: str) -> list[int]:
    """Attach the alerts that are not attached yet and return their ids; 404 if one does not exist."""
    wanted = sorted(set(alert_ids))
    if not wanted:
        return []
    found = set(await db.scalars(select(Alert.id).where(Alert.id.in_(wanted))))
    if len(found) != len(wanted):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Uyarı bulunamadı")
    now = utcnow()
    added = await db.scalars(
        insert(CaseAlert)
        .values([{"case_id": case_id, "alert_id": key, "added_by": username, "added_at": now} for key in wanted])
        .on_conflict_do_nothing()
        .returning(CaseAlert.alert_id)
    )
    return sorted(added)


async def _announce() -> None:
    # Cases are about alerts; the panel refreshes them together.
    await hub.broadcast({"type": "alert"})


@router.get("/cases")
async def list_cases(
    status_: str | None = Query(default=None, alias="status", pattern=STATUS_PATTERN),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=1_000_000),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    conditions = [Case.status == status_] if status_ else []
    total = await db.scalar(select(func.count()).select_from(Case).where(*conditions))
    items = list(await db.scalars(
        select(Case).where(*conditions).order_by(Case.updated_at.desc(), Case.id.desc()).limit(limit).offset(offset)
    ))
    counts = await _case_counts(db, [item.id for item in items])
    return {"total": total or 0, "items": [{**_case_out(item), **counts.get(item.id, NO_ALERTS)} for item in items]}


@router.post("/cases", status_code=status.HTTP_201_CREATED)
async def create_case(
    body: CaseCreate, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    item = Case(title=body.title, description=body.description, severity=body.severity, created_by=user.username)
    db.add(item)
    await db.flush()
    linked = await _link(db, item.id, body.alert_ids, user.username)
    await audit.record(
        db, user.username, "case.create", item.title, {"case_id": item.id, "alert_ids": linked}, request
    )
    await db.commit()
    await _announce()
    return await _case_detail(db, item)


@router.get("/cases/{case_id}")
async def get_case(case_id: CaseId, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    return await _case_detail(db, await _case(db, case_id))


@router.patch("/cases/{case_id}")
async def update_case(
    case_id: CaseId, body: CaseUpdate, request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    item = await _case(db, case_id, lock=True)
    values = body.model_dump(exclude_unset=True)
    for key in ("title", "description", "severity", "status"):
        if key in values and values[key] is None:
            raise HTTPException(422, "Bu alan boş bırakılamaz")
    if "owner" in values:
        values["owner"] = values["owner"] or None
        if values["owner"] and not await db.scalar(select(User.id).where(User.username == values["owner"])):
            raise HTTPException(422, "Böyle bir kullanıcı yok")
    if "resolution" in values:
        values["resolution"] = values["resolution"] or None

    target = values.get("status", item.status)
    closing = target == "closed" and item.status != "closed"
    # Closing needs a statement written now, and a closed case keeps one.
    if (closing or (target == "closed" and "resolution" in values)) and not values.get("resolution"):
        raise HTTPException(422, "Vakayı kapatmak için sonuç açıklaması gerekli")

    changed = sorted(key for key, value in values.items() if getattr(item, key) != value)
    if not changed:
        return await _case_detail(db, item)
    reopening = item.status == "closed" and target != "closed"
    for key in changed:
        setattr(item, key, values[key])
    item.updated_at = utcnow()
    if closing:
        item.closed_at, item.closed_by = item.updated_at, user.username
    elif reopening:
        item.closed_at = item.closed_by = None
    await audit.record(db, user.username, "case.update", item.title, {"case_id": item.id, "fields": changed}, request)
    await db.commit()
    await _announce()
    return await _case_detail(db, item)


@router.post("/cases/{case_id}/alerts")
async def add_case_alerts(
    case_id: CaseId, body: CaseAlerts, request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    item = await _case(db, case_id, lock=True)
    added = await _link(db, item.id, body.alert_ids, user.username)
    if added:
        item.updated_at = utcnow()
    await audit.record(
        db, user.username, "case.alert_add", item.title, {"case_id": item.id, "alert_ids": added}, request
    )
    await db.commit()
    await _announce()
    return await _case_detail(db, item)


@router.delete("/cases/{case_id}/alerts/{alert_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_case_alert(
    case_id: CaseId, alert_id: Annotated[int, Path(ge=1, le=2**63 - 1)], request: Request,
    db: AsyncSession = Depends(get_db), user: User = Depends(require_admin),
) -> None:
    item = await _case(db, case_id, lock=True)
    removed = await db.execute(
        delete(CaseAlert).where(CaseAlert.case_id == case_id, CaseAlert.alert_id == alert_id)
    )
    if not removed.rowcount:  # type: ignore[attr-defined]
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Uyarı bu vakada değil")
    item.updated_at = utcnow()
    await audit.record(
        db, user.username, "case.alert_remove", item.title, {"case_id": item.id, "alert_id": alert_id}, request
    )
    await db.commit()
    await _announce()


@router.post("/cases/{case_id}/notes", status_code=status.HTTP_201_CREATED)
async def add_case_note(
    case_id: CaseId, body: CaseNoteCreate, request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    item = await _case(db, case_id, lock=True)
    note = CaseNote(case_id=item.id, username=user.username, text=body.text)
    db.add(note)
    item.updated_at = utcnow()
    await audit.record(db, user.username, "case.note", item.title, {"case_id": item.id}, request)
    await db.commit()
    await _announce()
    return _case_note_out(note)


# Evidence of a case -----------------------------------------------------------

EVIDENCE_LIMIT = 200


class EvidenceCreate(ApiModel):
    name: str = Field(min_length=1, max_length=255)
    size: int = Field(ge=0, le=2**53)
    sha256: str = Field(pattern="^[0-9a-f]{64}$")
    note: str = Field(default="", max_length=500)

    _strip = field_validator("name", "note", mode="before")(_stripped)


@router.post("/cases/{case_id}/evidence", status_code=status.HTTP_201_CREATED)
async def add_case_evidence(
    case_id: CaseId, body: EvidenceCreate, request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    """Record a file by the digest the browser computed. There is no way to change or remove an entry:
    the digest is worth something only because it cannot be replaced afterwards. It is also in the audit log."""
    item = await _case(db, case_id, lock=True)
    present = list(await db.scalars(select(CaseEvidence.sha256).where(CaseEvidence.case_id == case_id)))
    if body.sha256 in present:
        raise HTTPException(status.HTTP_409_CONFLICT, "Bu dosya vakada zaten kayıtlı")
    if len(present) >= EVIDENCE_LIMIT:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Bir vakada en fazla {EVIDENCE_LIMIT} delil olabilir")
    db.add(CaseEvidence(case_id=item.id, **body.model_dump(), added_by=user.username))
    return await _store_task(db, item, user, "case.evidence", body.model_dump(exclude={"note"}), request)


@router.get("/cases/{case_id}/export")
async def export_case(
    case_id: CaseId, form: Literal["md", "json"] = Query(default="md", alias="format"), db: AsyncSession = Depends(get_db)
) -> Response:
    """The whole case as one file: a readable document, or JSON for another system."""
    detail = await _case_detail(db, await _case(db, case_id))
    headers = {"Content-Disposition": f'attachment; filename="sentinel-vaka-{case_id}.{form}"'}
    if form == "json":
        return JSONResponse(jsonable_encoder({"format": 1, "created_at": utcnow(), "case": detail}), headers=headers)
    return Response(exports.case_markdown(detail, utcnow()), media_type="text/markdown; charset=utf-8", headers=headers)


# Tasks of a case --------------------------------------------------------------

CASE_TASK_LIMIT = 100
TaskId = Annotated[int, Path(ge=1, le=2**63 - 1)]


class CaseTaskCreate(ApiModel):
    text: str = Field(min_length=1, max_length=500)

    _strip = field_validator("text", mode="before")(_stripped)


class CaseTaskUpdate(ApiModel):
    done: bool


async def _task(db: AsyncSession, case_id: int, task_id: int) -> tuple[Case, CaseTask]:
    item = await _case(db, case_id, lock=True)
    task = await db.scalar(select(CaseTask).where(CaseTask.id == task_id, CaseTask.case_id == case_id))
    if not task:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Görev bulunamadı")
    return item, task


async def _store_task(db: AsyncSession, item: Case, user: User, action: str, details: dict[str, Any], request: Request) -> dict[str, Any]:
    item.updated_at = utcnow()
    await audit.record(db, user.username, action, item.title, {"case_id": item.id, **details}, request)
    await db.commit()
    await _announce()
    return await _case_detail(db, item)


async def _add_tasks(db: AsyncSession, item: Case, texts: list[str], username: str) -> int:
    """Append the steps the case does not have yet."""
    present = {task.text for task in await _tasks(db, item.id)}
    fresh = [text_ for text_ in dict.fromkeys(texts) if text_ not in present]
    if len(present) + len(fresh) > CASE_TASK_LIMIT:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Bir vakada en fazla {CASE_TASK_LIMIT} görev olabilir")
    db.add_all(CaseTask(case_id=item.id, text=text_, created_by=username) for text_ in fresh)
    await db.flush()
    return len(fresh)


@router.post("/cases/{case_id}/tasks", status_code=status.HTTP_201_CREATED)
async def add_case_task(
    case_id: CaseId, body: CaseTaskCreate, request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    item = await _case(db, case_id, lock=True)
    if not await _add_tasks(db, item, [body.text], user.username):
        raise HTTPException(status.HTTP_409_CONFLICT, "Bu görev zaten listede")
    return await _store_task(db, item, user, "case.task_add", {"text": body.text}, request)


@router.post("/cases/{case_id}/tasks/from-playbook")
async def add_playbook_tasks(
    case_id: CaseId, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    """Turn the response guides of the alerts of the case into tasks."""
    item = await _case(db, case_id, lock=True)
    keys = await db.scalars(
        select(Alert.rule_key).join(CaseAlert, CaseAlert.alert_id == Alert.id)
        .where(CaseAlert.case_id == case_id).order_by(SEVERITY_ORDER, Alert.first_seen, Alert.id)
    )
    guides = dict.fromkeys(guide for key in keys if (guide := playbooks.find(key)))
    if not guides:
        raise HTTPException(status.HTTP_409_CONFLICT, "Önce vakaya uyarı ekleyin")
    added = await _add_tasks(db, item, [step for guide in guides for _, step in guide.steps], user.username)
    return await _store_task(db, item, user, "case.task_playbook", {"added": added}, request)


@router.patch("/cases/{case_id}/tasks/{task_id}")
async def update_case_task(
    case_id: CaseId, task_id: TaskId, body: CaseTaskUpdate, request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    item, task = await _task(db, case_id, task_id)
    if task.done == body.done:
        return await _case_detail(db, item)
    task.done = body.done
    task.done_by, task.done_at = (user.username, utcnow()) if body.done else (None, None)
    return await _store_task(db, item, user, "case.task_done" if body.done else "case.task_reopen", {"text": task.text}, request)


@router.delete("/cases/{case_id}/tasks/{task_id}")
async def delete_case_task(
    case_id: CaseId, task_id: TaskId, request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    item, task = await _task(db, case_id, task_id)
    await db.delete(task)
    return await _store_task(db, item, user, "case.task_remove", {"text": task.text}, request)


# Trace ------------------------------------------------------------------------


async def _snapshots(db: AsyncSession, kind: str) -> list[tuple[Any, ...]]:
    rows = await db.execute(
        select(Snapshot.host_id, NAME, Snapshot.ts, Snapshot.payload)
        .join(Host, Host.id == Snapshot.host_id).where(Snapshot.kind == kind)
    )
    return [tuple(row) for row in rows]


async def _trace_events(db: AsyncSession, conditions: list[Any]) -> dict[str, Any]:
    """The latest matching events, and every host that has one."""
    rows = (await db.execute(
        select(Event, NAME).join(Host, Host.id == Event.host_id).where(*conditions)
        .order_by(Event.ts.desc(), Event.id.desc()).limit(TRACE_EVENTS + 1)
    )).all()
    hosts = await db.execute(
        select(Host.id, NAME).where(Host.id.in_(select(Event.host_id).where(*conditions)))
    )
    return {
        "events": [event_out(event, name) for event, name in rows[:TRACE_EVENTS]],
        "events_truncated": len(rows) > TRACE_EVENTS,
        "event_hosts": [(host_id, name) for host_id, name in hosts],
    }


async def _auth_rows(db: AsyncSession, since: datetime, condition: Any) -> list[tuple[Any, ...]]:
    user, address = Event.details["user"].astext, Event.details["address"].astext
    rows = await db.execute(
        select(Event.host_id, NAME, user, address, func.count(), func.max(Event.ts))
        .join(Host, Host.id == Event.host_id)
        .where(Event.ts >= since, Event.category == "log", Event.details["kind"].astext == "auth_failure", condition)
        .group_by(Event.host_id, NAME, user, address)
        .order_by(func.count().desc()).limit(TRACE_GROUPS)
    )
    return [tuple(row) for row in rows]


def _distinct_hosts(*sources: list[tuple[str, str]]) -> list[dict[str, str]]:
    found = {host_id: name for source in sources for host_id, name in source}
    return [
        {"host_id": host_id, "name": name}
        for host_id, name in sorted(found.items(), key=lambda item: item[1].lower())
    ]


def _pairs(rows: list[dict[str, Any]]) -> list[tuple[str, str]]:
    return [(row["host_id"], row["name"]) for row in rows]


@router.get("/workbench/trace/user")
async def trace_user(
    name: str = Query(min_length=1, max_length=128),
    hours: int = Query(default=24, ge=1, le=336),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """What one account did across the fleet: now, from the latest reports, and in the stored events."""
    name = sanitize.text(name, 128).strip()
    if not name:
        raise HTTPException(422, "Kullanıcı adı girin")
    since = utcnow() - timedelta(hours=hours)
    behind_domain = "%" + _escape("\\" + name.lower())

    def matches(column: Any) -> Any:
        return or_(func.lower(column) == name.lower(), func.lower(column).like(behind_domain, escape="\\"))

    sessions = workbench.sessions_matching(await _snapshots(db, "sessions"), user=name)
    processes = workbench.processes_of(await _snapshots(db, "processes"), name)
    auth = workbench.auth_summary(await _auth_rows(db, since, matches(Event.details["user"].astext)))
    events = await _trace_events(db, [
        Event.ts >= since,
        or_(matches(Event.details["user"].astext), matches(Event.details["member"].astext)),
    ])
    return {
        "name": name, "hours": hours, "retention_days": _retention(),
        "sessions_now": sessions,
        "processes_now": processes,
        "auth": {key: auth[key] for key in ("failures", "by_host", "by_address", "last")},
        "events": events["events"], "events_truncated": events["events_truncated"],
        "hosts": _distinct_hosts(_pairs(sessions), _pairs(processes), _pairs(auth["by_host"]), events["event_hosts"]),
    }


@router.get("/workbench/trace/address")
async def trace_address(
    ip: str = Query(min_length=2, max_length=64),
    hours: int = Query(default=24, ge=1, le=336),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """What one address did across the fleet, and which hosts are connected to it now."""
    address = workbench.normalize_address(ip)
    if address is None:
        raise HTTPException(422, "Geçerli bir IP adresi girin")
    since = utcnow() - timedelta(hours=hours)
    spellings = sorted({ip.strip().lower(), address})
    thresholds = await get_thresholds(db)

    def matches(key: str) -> Any:
        return func.lower(Event.details[key].astext).in_(spellings)

    own = (await db.execute(
        select(Host.id, NAME).where(func.lower(Host.ip_address).in_(spellings)).order_by(func.lower(NAME))
    )).all()
    connections, truncated = workbench.connections_to(await _snapshots(db, "connections"), address)
    sessions = workbench.sessions_matching(await _snapshots(db, "sessions"), address=address)
    auth = workbench.auth_summary(await _auth_rows(db, since, matches("address")))
    events = await _trace_events(db, [Event.ts >= since, or_(matches("address"), matches("origin"), matches("ip"))])
    alerts = (await db.execute(
        select(Alert, Host).join(Host, Host.id == Alert.host_id)
        .where(or_(
            func.lower(Alert.details["address"].astext).in_(spellings),
            *(func.lower(Alert.rule_key).like("%" + _escape(":" + item), escape="\\") for item in spellings),
        ))
        .order_by(Alert.last_seen.desc()).limit(TRACE_ALERTS)
    )).all()
    return {
        "ip": address, "hours": hours, "retention_days": _retention(),
        "internal": ipaddress.ip_address(address).is_private,
        "blocked": any(
            workbench.normalize_address(item) == address for item in thresholds["blocked_addresses"]
        ),
        "hosts_with_address": [{"host_id": host_id, "name": name} for host_id, name in own],
        "connections_now": connections, "connections_truncated": truncated,
        "sessions_now": sessions,
        "auth": {key: auth[key] for key in ("failures", "by_host", "users", "last")},
        "events": events["events"], "events_truncated": events["events_truncated"],
        "alerts": [alert_out(alert, host) for alert, host in alerts],
    }


# Inventories ------------------------------------------------------------------


async def _category_rows(db: AsyncSession, category: str, days: int) -> tuple[list[tuple[Any, ...]], bool]:
    rows = (await db.execute(
        select(Event.host_id, NAME, Event.ts, Event.details).join(Host, Host.id == Event.host_id)
        .where(Event.ts >= utcnow() - timedelta(days=days), Event.category == category)
        .order_by(Event.ts.desc(), Event.id.desc()).limit(workbench.EVENT_LIMIT + 1)
    )).all()
    return [tuple(row) for row in rows[: workbench.EVENT_LIMIT]], len(rows) > workbench.EVENT_LIMIT


@router.get("/workbench/usb")
async def usb(days: int = Query(default=7, ge=1, le=90), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    rows, truncated = await _category_rows(db, "usb", days)
    return {
        "days": days, "retention_days": _retention(), "events": len(rows), "truncated": truncated,
        **workbench.usb_inventory(rows),
    }


@router.get("/workbench/integrity")
async def integrity(days: int = Query(default=7, ge=1, le=90), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    rows, truncated = await _category_rows(db, "integrity", days)
    return {
        "days": days, "retention_days": _retention(), "events": len(rows), "truncated": truncated,
        **workbench.integrity_summary(rows),
    }


# Activity and outages ----------------------------------------------------------


@router.get("/workbench/heatmap")
async def heatmap(
    days: int = Query(default=7, ge=1, le=30),
    tz_offset: int = Query(default=0, ge=-840, le=840),
    category: str | None = Query(default=None, max_length=32),
    severity: str | None = Query(default=None, pattern="^(info|low|medium|high|critical)$"),
    host_id: str | None = Query(default=None, max_length=32),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """When the events happen, by weekday and hour in the time zone of the viewer."""
    if host_id:
        await _host(db, host_id)
    rows = await db.execute(HEATMAP_SQL, {
        "since": utcnow() - timedelta(days=days), "tz": tz_offset,
        "category": sanitize.text(category, 32) if category else None,
        "severity": severity, "host_id": host_id or None,
    })
    return {
        "days": days, "tz_offset": tz_offset, "retention_days": _retention(),
        **workbench.heatmap([tuple(row) for row in rows]),
    }


@router.get("/workbench/outages")
async def outages(
    days: int = Query(default=30, ge=1, le=365),
    host_id: str | None = Query(default=None, max_length=32),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    if host_id:
        await _host(db, host_id)
    now = utcnow()
    conditions = [
        Alert.rule_key == "agent.offline",
        or_(Alert.first_seen >= now - timedelta(days=days), Alert.status != "resolved"),
    ]
    if host_id:
        conditions.append(Alert.host_id == host_id)
    rows = (await db.execute(
        select(Alert.id, Alert.host_id, NAME, Alert.details, Alert.first_seen, Alert.resolved_at, Alert.status)
        .join(Host, Host.id == Alert.host_id).where(*conditions)
        .order_by(Alert.first_seen.desc()).limit(OUTAGE_LIMIT + 1)
    )).all()
    return {
        "days": days, "truncated": len(rows) > OUTAGE_LIMIT,
        **workbench.outages([tuple(row) for row in rows[:OUTAGE_LIMIT]], now),
    }


# Shift handover ---------------------------------------------------------------


async def _counts(db: AsyncSession, column: Any, *conditions: Any) -> dict[Any, int]:
    rows = await db.execute(select(column, func.count()).where(*conditions).group_by(column))
    return {key: count for key, count in rows}


@router.get("/workbench/handover")
async def handover(hours: int = Query(default=8, ge=1, le=72), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """What happened in the last shift, what is still open and who did what."""
    end = utcnow()
    start = end - timedelta(hours=hours)

    opened = await _counts(db, Alert.severity, Alert.first_seen >= start)
    acknowledged = await _counts(db, Alert.acknowledged_by, Alert.acknowledged_at >= start)
    resolved = await _counts(db, Alert.resolved_by, Alert.resolved_at >= start)
    by_system = resolved.pop("sistem", 0)
    by_operator = sum(resolved.values())
    open_total = await db.scalar(select(func.count()).select_from(Alert).where(Alert.status.in_(ACTIVE))) or 0
    still_open = await db.execute(
        select(Alert, Host).join(Host, Host.id == Alert.host_id).where(Alert.status.in_(ACTIVE))
        .order_by(SEVERITY_ORDER, Alert.last_seen.desc()).limit(HANDOVER_ROWS)
    )

    online_since = end - timedelta(seconds=get_settings().offline_after_seconds)
    total_hosts, online = (await db.execute(
        select(func.count(), func.count().filter(Host.last_seen >= online_since)).select_from(Host)
    )).one()
    went_offline = await db.execute(
        select(Alert.id, Alert.host_id, NAME, Alert.first_seen).join(Host, Host.id == Alert.host_id)
        .where(Alert.rule_key == "agent.offline", Alert.status.in_(ACTIVE), Alert.first_seen >= start)
        .order_by(Alert.first_seen.desc()).limit(HANDOVER_HOSTS)
    )
    new_hosts = await db.execute(
        select(Host.id, NAME, Host.enrolled_at).where(Host.enrolled_at >= start)
        .order_by(Host.enrolled_at.desc()).limit(HANDOVER_HOSTS)
    )

    note_counts = await _counts(db, AlertNote.username, AlertNote.ts >= start)
    notes = await db.execute(
        select(AlertNote, Alert.title, Alert.host_id, NAME)
        .join(Alert, Alert.id == AlertNote.alert_id).join(Host, Host.id == Alert.host_id)
        .where(AlertNote.ts >= start).order_by(AlertNote.ts.desc(), AlertNote.id.desc()).limit(HANDOVER_NOTES)
    )

    severities = await _counts(db, Event.severity, Event.ts >= start)
    categories = (await db.execute(
        select(Event.category, func.count()).where(Event.ts >= start)
        .group_by(Event.category).order_by(func.count().desc(), Event.category).limit(5)
    )).all()

    cases = await db.scalars(
        select(Case).where(Case.status != "closed").order_by(Case.updated_at.desc()).limit(HANDOVER_ROWS)
    )
    return {
        "hours": hours, "start": start, "end": end, "generated_at": end,
        "alerts": {
            "opened": sum(opened.values()), "opened_by_severity": opened,
            "acknowledged": sum(acknowledged.values()), "resolved": by_system + by_operator,
            "resolved_by_system": by_system, "resolved_by_operator": by_operator,
            "open_total": open_total,
            "still_open": [alert_out(alert, host) for alert, host in still_open],
        },
        "hosts": {
            "total": total_hosts, "online": online,
            "went_offline": [
                {"alert_id": alert_id, "host_id": host_id, "name": name, "since": since}
                for alert_id, host_id, name, since in went_offline
            ],
            "new": [{"host_id": host_id, "name": name, "enrolled_at": at} for host_id, name, at in new_hosts],
        },
        "operators": workbench.operator_activity(
            {key: n for key, n in acknowledged.items() if key}, {key: n for key, n in resolved.items() if key},
            note_counts,
        ),
        "notes": [
            {"id": note.id, "ts": note.ts, "username": note.username, "text": note.text, "alert_id": note.alert_id,
             "title": title, "host_id": host_id, "hostname": name}
            for note, title, host_id, name in notes
        ],
        "events": {
            "total": sum(severities.values()), "by_severity": severities,
            "top_categories": [{"category": category, "count": count} for category, count in categories],
        },
        "cases": [
            {"id": item.id, "title": item.title, "severity": item.severity, "status": item.status, "owner": item.owner}
            for item in cases
        ],
    }

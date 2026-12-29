"""Custom rules, indicators, threshold profiles, maintenance plans and the backup of all of them."""

from datetime import datetime, timedelta, timezone
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, status
from pydantic import Field, ValidationError, field_validator, model_validator
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .. import __version__, audit, automation, policy, software_policy, thresholds, workbench
from ..automation_models import CustomRule, Indicator, MaintenancePlan, SoftwareRule, ThresholdProfile
from ..db import get_db
from ..deps import get_current_user, require_admin
from ..hub import hub
from ..models import Alert, Host, User, utcnow
from ..schemas import ApiModel
from ..workbench_models import HostTag
from .assurance import SoftwareRuleBody, policy_changed

router = APIRouter(prefix="/api/automation", tags=["automation"], dependencies=[Depends(get_current_user)])

RowId = Annotated[int, Path(ge=1, le=2**31 - 1)]
SeverityName = Literal["low", "medium", "high", "critical"]
MAX_RULES = 100
MAX_INDICATORS = 10_000
BACKUP_FORMAT = 1


def _tag(value: str) -> str:
    return workbench.normalize_tags([value])[0] if value.strip() else ""


class RuleBody(ApiModel):
    name: str = Field(min_length=3, max_length=120)
    description: str = Field(default="", max_length=500)
    severity: SeverityName = "medium"
    category: str = Field(default="", max_length=32, pattern="^[a-z_]*$")
    contains: str = Field(default="", max_length=200)
    username: str = Field(default="", max_length=128)
    tag: str = Field(default="", max_length=64)
    threshold: int = Field(default=1, ge=1, le=1000)
    window_minutes: int = Field(default=10, ge=1, le=1440)
    enabled: bool = True

    @field_validator("name", "description", "contains", "username", mode="before")
    @classmethod
    def _strip(cls, value: Any) -> Any:
        return value.strip() if isinstance(value, str) else value

    _normal_tag = field_validator("tag")(_tag)

    @model_validator(mode="after")
    def _selective(self) -> "RuleBody":
        if self.category == "alert":
            raise ValueError("Uyarı kayıtları üzerinde kural çalıştırılamaz")
        if not (self.category or self.contains or self.username):
            raise ValueError("Kategori, ifade veya kullanıcı koşullarından en az biri gerekli")
        return self


class IndicatorBody(ApiModel):
    kind: Literal["ip", "process", "user", "sha256"]
    value: str = Field(min_length=1, max_length=200)
    severity: SeverityName = "high"
    note: str = Field(default="", max_length=500)
    expires_at: datetime | None = None

    @field_validator("expires_at")
    @classmethod
    def _zoned(cls, value: datetime | None) -> datetime | None:
        return value.replace(tzinfo=timezone.utc) if value and value.tzinfo is None else value

    @model_validator(mode="after")
    def _normal(self) -> "IndicatorBody":
        self.value = automation.normalize_indicator(self.kind, self.value)
        return self


class IndicatorImport(ApiModel):
    text: str = Field(min_length=1, max_length=500_000)
    severity: SeverityName = "high"
    days: int | None = Field(default=None, ge=1, le=3650)


class ProfileBody(ApiModel):
    overrides: dict[str, float] = Field(min_length=1)

    @field_validator("overrides")
    @classmethod
    def _known(cls, value: dict[str, float]) -> dict[str, Any]:
        unknown = sorted(set(value) - set(automation.PROFILE_KEYS))
        if unknown:
            raise ValueError("Profilde kullanılamayan eşik: " + ", ".join(unknown))
        return thresholds.validate(value)


class PlanBody(ApiModel):
    name: str = Field(min_length=3, max_length=120)
    tag: str = Field(default="", max_length=64)
    days: list[Annotated[int, Field(ge=1, le=7)]] = Field(min_length=1, max_length=7)
    start_minute: int = Field(ge=0, le=1439)
    duration_minutes: int = Field(ge=15, le=1440)
    utc_offset: int = Field(default=0, ge=-840, le=840)
    enabled: bool = True

    _normal_tag = field_validator("tag")(_tag)

    @field_validator("days")
    @classmethod
    def _ordered(cls, value: list[int]) -> list[int]:
        return sorted(set(value))


def _problem(exc: ValidationError) -> str:
    """The first problem of a body in words, for the messages that were written for people."""
    return str(exc.errors()[0]["msg"]).removeprefix("Value error, ")


async def _unique(db: AsyncSession) -> None:
    """Write the named row now, so that a name in use is answered as such before anything else is recorded."""
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Bu ad zaten kullanılıyor") from exc


async def _changed(db: AsyncSession, kind: str = "host") -> None:
    """Store the change, forget what is in memory and let the open panels read again."""
    await db.commit()
    automation.invalidate()
    await hub.broadcast({"type": kind})


async def _row(db: AsyncSession, model: Any, key: Any, message: str) -> Any:
    item = await db.get(model, key, with_for_update=True)
    if not item:
        raise HTTPException(status.HTTP_404_NOT_FOUND, message)
    return item


# Custom rules -----------------------------------------------------------------------

RULE_FIELDS = tuple(RuleBody.model_fields)


def _rule_out(rule: CustomRule) -> dict[str, Any]:
    return {"id": rule.id, "created_by": rule.created_by, "created_at": rule.created_at,
            **{key: getattr(rule, key) for key in RULE_FIELDS}}


@router.get("/rules")
async def list_rules(db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    counts = {
        key: (active, recent) for key, active, recent in await db.execute(
            select(Alert.rule_key, func.count().filter(Alert.status != "resolved"),
                   func.count().filter(Alert.first_seen >= utcnow() - timedelta(days=30)))
            .where(Alert.rule_key.startswith("evt.custom:")).group_by(Alert.rule_key)
        )
    }
    rules = await db.scalars(select(CustomRule).order_by(func.lower(CustomRule.name)))
    result = []
    for rule in rules:
        active, recent = counts.get(f"evt.custom:{rule.id}", (0, 0))
        result.append({**_rule_out(rule), "active_alerts": active, "alerts_30d": recent})
    return result


@router.post("/rules", status_code=status.HTTP_201_CREATED)
async def create_rule(
    body: RuleBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    if (await db.scalar(select(func.count()).select_from(CustomRule)) or 0) >= MAX_RULES:
        raise HTTPException(status.HTTP_409_CONFLICT, f"En fazla {MAX_RULES} özel kural tanımlanabilir")
    rule = CustomRule(**body.model_dump(), created_by=user.username)
    db.add(rule)
    await _unique(db)
    await audit.record(db, user.username, "rule.create", rule.name, body.model_dump(), request)
    await _changed(db, "alert")
    return _rule_out(rule)


@router.put("/rules/{rule_id}")
async def update_rule(
    rule_id: RowId, body: RuleBody, request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    rule = await _row(db, CustomRule, rule_id, "Kural bulunamadı")
    for key, value in body.model_dump().items():
        setattr(rule, key, value)
    await _unique(db)
    await audit.record(db, user.username, "rule.update", body.name, {"rule_id": rule_id, **body.model_dump()}, request)
    await _changed(db, "alert")
    return _rule_out(rule)


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_rule(
    rule_id: RowId, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> None:
    rule = await _row(db, CustomRule, rule_id, "Kural bulunamadı")
    await audit.record(db, user.username, "rule.delete", rule.name, {"rule_id": rule_id}, request)
    await db.delete(rule)
    await _changed(db, "alert")


@router.post("/rules/preview")
async def preview_rule(
    body: RuleBody, days: int = Query(default=7, ge=1, le=90), db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
) -> dict[str, Any]:
    """Try a rule on the stored events before it is saved."""
    return await automation.preview(db, automation.rule_view(CustomRule(id=0, **body.model_dump())), days)


# Indicators ---------------------------------------------------------------------------


@router.get("/indicators")
async def list_indicators(
    kind: str | None = Query(default=None, max_length=16), q: str = Query(default="", max_length=200),
    limit: int = Query(default=50, ge=1, le=500), offset: int = Query(default=0, ge=0, le=1_000_000),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    conditions: list[Any] = []
    if kind:
        conditions.append(Indicator.kind == kind)
    if q.strip():
        needle = q.strip().lower()
        conditions.append(func.lower(Indicator.value).contains(needle, autoescape=True)
                          | func.lower(Indicator.note).contains(needle, autoescape=True))
    total = await db.scalar(select(func.count()).select_from(Indicator).where(*conditions)) or 0
    items = list(await db.scalars(
        select(Indicator).where(*conditions).order_by(Indicator.created_at.desc(), Indicator.id.desc()).limit(limit).offset(offset)
    ))
    # The value is the last part of the rule key of every alert an indicator raised.
    tail = func.regexp_replace(Alert.rule_key, "^(evt[.])?ioc[.][a-z0-9]+:", "")
    values = [item.value for item in items]
    alerts = dict((await db.execute(
        select(tail, func.count()).where(Alert.rule_key.op("~")("^(evt[.])?ioc[.]"), tail.in_(values)).group_by(tail)
    )).all()) if values else {}
    now = utcnow()
    return {
        "total": total,
        "items": [
            {"id": item.id, "kind": item.kind, "value": item.value, "severity": item.severity, "note": item.note,
             "expires_at": item.expires_at, "expired": item.expires_at is not None and item.expires_at <= now,
             "created_by": item.created_by, "created_at": item.created_at, "alerts": alerts.get(item.value, 0)}
            for item in items
        ],
    }


async def _add_indicators(db: AsyncSession, items: list[dict[str, Any]], username: str) -> int:
    """Insert indicators, leaving out the ones that exist, and return how many are new."""
    if not items:
        return 0
    existing = await db.scalar(select(func.count()).select_from(Indicator)) or 0
    if existing + len(items) > MAX_INDICATORS:
        raise HTTPException(status.HTTP_409_CONFLICT, f"En fazla {MAX_INDICATORS} gösterge saklanabilir")
    now = utcnow()
    added = 0
    for start in range(0, len(items), 1000):
        rows = await db.scalars(
            insert(Indicator)
            .values([{**item, "created_by": username, "created_at": now} for item in items[start:start + 1000]])
            .on_conflict_do_nothing(constraint="uq_indicators_kind_value").returning(Indicator.id)
        )
        added += len(rows.all())
    return added


@router.post("/indicators", status_code=status.HTTP_201_CREATED)
async def create_indicator(
    body: IndicatorBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    if not await _add_indicators(db, [body.model_dump()], user.username):
        raise HTTPException(status.HTTP_409_CONFLICT, "Bu gösterge zaten listede")
    await audit.record(db, user.username, "indicator.create", body.value, {"kind": body.kind, "severity": body.severity}, request)
    await _changed(db)
    return {"kind": body.kind, "value": body.value}


@router.post("/indicators/import")
async def import_indicators(
    body: IndicatorImport, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    """Add many indicators at once from a list with one per line."""
    parsed, rejected = automation.parse_indicators(body.text)
    expires = utcnow() + timedelta(days=body.days) if body.days else None
    added = await _add_indicators(db, [
        {"kind": kind, "value": value, "note": note, "severity": body.severity, "expires_at": expires}
        for kind, value, note in parsed
    ], user.username)
    await audit.record(db, user.username, "indicator.import", f"{added} gösterge", {"added": added, "rejected": len(rejected)}, request)
    await _changed(db)
    return {"added": added, "existing": len(parsed) - added, "rejected": rejected[:100], "rejected_count": len(rejected)}


@router.delete("/indicators/{indicator_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_indicator(
    indicator_id: RowId, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> None:
    item = await _row(db, Indicator, indicator_id, "Gösterge bulunamadı")
    await audit.record(db, user.username, "indicator.delete", item.value, {"kind": item.kind}, request)
    await db.delete(item)
    await _changed(db)


@router.get("/indicators/scan")
async def scan_indicators(days: int = Query(default=7, ge=1, le=90), db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Search the stored data of the whole fleet for the indicators."""
    return await automation.scan(db, days)


# Threshold profiles ---------------------------------------------------------------------


async def _tag_counts(db: AsyncSession) -> dict[str, int]:
    return dict((await db.execute(select(HostTag.tag, func.count()).group_by(HostTag.tag))).all())


@router.get("/profiles")
async def list_profiles(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    counts = await _tag_counts(db)
    general = await thresholds.get_thresholds(db)
    profiles = await db.scalars(select(ThresholdProfile).order_by(ThresholdProfile.tag))
    return {
        "keys": list(automation.PROFILE_KEYS), "general": {key: general[key] for key in automation.PROFILE_KEYS},
        "profiles": [
            {"tag": item.tag, "overrides": item.overrides, "hosts": counts.get(item.tag, 0),
             "updated_by": item.updated_by, "updated_at": item.updated_at}
            for item in profiles
        ],
    }


@router.put("/profiles/{tag}")
async def save_profile(
    tag: str, body: ProfileBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    try:
        name = workbench.normalize_tags([tag])[0]
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    values = {"overrides": body.overrides, "updated_by": user.username, "updated_at": utcnow()}
    await db.execute(
        insert(ThresholdProfile).values(tag=name, **values)
        .on_conflict_do_update(index_elements=[ThresholdProfile.tag], set_=values)
    )
    await audit.record(db, user.username, "profile.save", name, dict(body.overrides), request)
    await _changed(db)
    return {"tag": name, "overrides": body.overrides}


@router.delete("/profiles/{tag}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_profile(
    tag: str, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> None:
    item = await _row(db, ThresholdProfile, tag, "Profil bulunamadı")
    await audit.record(db, user.username, "profile.delete", item.tag, None, request)
    await db.delete(item)
    await _changed(db)


# Maintenance plans -------------------------------------------------------------------------

PLAN_FIELDS = tuple(PlanBody.model_fields)


def _plan_out(plan: MaintenancePlan, hosts: int) -> dict[str, Any]:
    view, now = automation.plan_view(plan), utcnow()
    window = automation.plan_window(view, now) if plan.enabled else None
    return {
        "id": plan.id, "created_by": plan.created_by, "created_at": plan.created_at, "hosts": hosts,
        **{key: getattr(plan, key) for key in PLAN_FIELDS},
        "active_until": window[1] if window else None,
        "next_start": automation.next_window(view, now) if plan.enabled else None,
    }


async def _plan_hosts(db: AsyncSession, tag: str) -> int:
    source = select(func.count()).select_from(HostTag).where(HostTag.tag == tag) if tag else select(func.count()).select_from(Host)
    return await db.scalar(source) or 0


@router.get("/plans")
async def list_plans(db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    plans = await db.scalars(select(MaintenancePlan).order_by(func.lower(MaintenancePlan.name)))
    return [_plan_out(plan, await _plan_hosts(db, plan.tag)) for plan in list(plans)]


@router.post("/plans", status_code=status.HTTP_201_CREATED)
async def create_plan(
    body: PlanBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    plan = MaintenancePlan(**body.model_dump(), created_by=user.username)
    db.add(plan)
    await _unique(db)
    await audit.record(db, user.username, "plan.create", plan.name, body.model_dump(), request)
    await _changed(db)
    return _plan_out(plan, await _plan_hosts(db, plan.tag))


@router.put("/plans/{plan_id}")
async def update_plan(
    plan_id: RowId, body: PlanBody, request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    plan = await _row(db, MaintenancePlan, plan_id, "Bakım planı bulunamadı")
    for key, value in body.model_dump().items():
        setattr(plan, key, value)
    await _unique(db)
    await audit.record(db, user.username, "plan.update", body.name, {"plan_id": plan_id, **body.model_dump()}, request)
    await _changed(db)
    return _plan_out(plan, await _plan_hosts(db, plan.tag))


@router.delete("/plans/{plan_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_plan(
    plan_id: RowId, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> None:
    plan = await _row(db, MaintenancePlan, plan_id, "Bakım planı bulunamadı")
    await audit.record(db, user.username, "plan.delete", plan.name, {"plan_id": plan_id}, request)
    await db.delete(plan)
    await _changed(db)


# Backup ---------------------------------------------------------------------------------------


class SlaTarget(ApiModel):
    ack: int = Field(ge=1, le=525_600)
    resolve: int = Field(ge=1, le=525_600)

    @model_validator(mode="after")
    def _in_order(self) -> "SlaTarget":
        if self.resolve < self.ack:
            raise ValueError("Kapatma hedefi, incelemeye alma hedefinden kısa olamaz")
        return self


class SlaBody(ApiModel):
    critical: SlaTarget
    high: SlaTarget
    medium: SlaTarget
    low: SlaTarget


Minute = Annotated[int, Field(ge=0, le=1439)]
Offset = Annotated[int, Field(ge=-840, le=840)]


class AlertingBody(ApiModel):
    quiet: bool
    quiet_start: Minute
    quiet_end: Minute
    utc_offset: Offset
    # Zero switches the reminder off.
    escalate_minutes: int = Field(ge=0, le=10080)
    escalate_severity: Literal["low", "medium", "high", "critical"]
    auto_case: Literal["off", "high", "critical"]

    @model_validator(mode="after")
    def _period(self) -> "AlertingBody":
        if self.quiet and self.quiet_start == self.quiet_end:
            raise ValueError("Sessiz saatlerin başlangıcı ve bitişi aynı olamaz")
        return self


class Backup(ApiModel):
    format: Literal[1]
    thresholds: dict[str, Any] = Field(default_factory=dict)
    sla: SlaBody | None = None
    alerting: AlertingBody | None = None
    rules: list[RuleBody] = Field(default_factory=list, max_length=MAX_RULES)
    indicators: list[IndicatorBody] = Field(default_factory=list, max_length=MAX_INDICATORS)
    profiles: dict[str, ProfileBody] = Field(default_factory=dict)
    plans: list[PlanBody] = Field(default_factory=list, max_length=500)
    software: list[SoftwareRuleBody] = Field(default_factory=list, max_length=software_policy.MAX_RULES)


@router.get("/backup")
async def export_backup(
    request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    """The settings of this installation as one document. It holds no accounts, keys or collected data."""
    rules = await db.scalars(select(CustomRule).order_by(CustomRule.id))
    indicators = await db.scalars(select(Indicator).order_by(Indicator.id))
    profiles = await db.scalars(select(ThresholdProfile).order_by(ThresholdProfile.tag))
    plans = await db.scalars(select(MaintenancePlan).order_by(MaintenancePlan.id))
    programs = await db.scalars(select(SoftwareRule).order_by(SoftwareRule.id))
    document = {
        "format": BACKUP_FORMAT, "version": __version__, "created_at": utcnow(),
        "thresholds": await thresholds.get_thresholds(db), "sla": policy.current("sla"),
        "alerting": policy.current("alerting"),
        "rules": [{key: getattr(item, key) for key in RULE_FIELDS} for item in rules],
        "indicators": [{key: getattr(item, key) for key in IndicatorBody.model_fields} for item in indicators],
        "profiles": {item.tag: {"overrides": item.overrides} for item in profiles},
        "plans": [{key: getattr(item, key) for key in PLAN_FIELDS} for item in plans],
        "software": [{key: getattr(item, key) for key in SoftwareRuleBody.model_fields} for item in programs],
    }
    await audit.record(db, user.username, "settings.export", "", None, request)
    await db.commit()
    return document


@router.post("/backup")
async def import_backup(
    document: dict[str, Any], request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    """Bring in a backup. Entries of the same name are replaced, others are kept; it is applied whole or not at all."""
    try:
        backup = Backup.model_validate(document)
        limits = thresholds.validate(backup.thresholds)
        profiles = {workbench.normalize_tags([tag])[0]: body for tag, body in backup.profiles.items()}
    except ValidationError as exc:
        raise HTTPException(422, f"Yedek dosyası geçersiz: {_problem(exc)}") from exc
    except (TypeError, ValueError) as exc:
        raise HTTPException(422, f"Yedek dosyası geçersiz: {exc}") from exc

    now = utcnow()
    named: tuple[tuple[Any, list[Any]], ...] = ((CustomRule, list(backup.rules)), (MaintenancePlan, list(backup.plans)))
    for model, bodies in named:
        for body in bodies:
            values = body.model_dump()
            await db.execute(
                insert(model).values(**values, created_by=user.username, created_at=now)
                .on_conflict_do_update(index_elements=[model.name], set_=values)
            )
    for tag, body in profiles.items():
        values = {"overrides": body.overrides, "updated_by": user.username, "updated_at": now}
        await db.execute(
            insert(ThresholdProfile).values(tag=tag, **values)
            .on_conflict_do_update(index_elements=[ThresholdProfile.tag], set_=values)
        )
    for item in backup.software:
        values = item.model_dump()
        await db.execute(
            insert(SoftwareRule).values(**values, created_by=user.username, created_at=now)
            .on_conflict_do_update(constraint="uq_software_rules_kind_pattern", set_=values)
        )
    added = await _add_indicators(db, [item.model_dump() for item in backup.indicators], user.username)
    if backup.sla:
        await policy.store(db, "sla", backup.sla.model_dump())
    if backup.alerting:
        await policy.store(db, "alerting", backup.alerting.model_dump())
    counts = {
        "rules": len(backup.rules), "plans": len(backup.plans), "profiles": len(profiles), "indicators": added,
        "software": len(backup.software), "thresholds": len(limits), "sla": backup.sla is not None,
    }
    await audit.record(db, user.username, "settings.import", "", counts, request)
    if limits:
        # Commits together with everything above.
        await thresholds.save_thresholds(db, {**await thresholds.get_thresholds(db), **limits})
    await _changed(db)
    if backup.sla:
        policy.remember("sla", backup.sla.model_dump())
    if backup.alerting:
        policy.remember("alerting", backup.alerting.model_dump())
    if backup.software:
        await policy_changed(db)
    return counts

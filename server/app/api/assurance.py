"""Software policy, exports for other tools, the audit seal, the access policy and personal data."""

import re
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response, status
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import Field, field_validator, model_validator
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, exports, passwords, policy, privacy, software_policy
from ..automation_models import Indicator, MaintenancePlan, SecondFactor, SoftwareRule
from ..db import get_db
from ..deps import factor_enabled, get_current_user, require_admin
from ..hub import hub
from ..models import Host, Snapshot, User, utcnow
from ..notifier import notify
from ..schemas import ApiModel
from ..serializers import alert_out
from .access import signed_in
from .admin import lock_admins, lock_user
from .reports import csv_response
from .rules import matrix_columns

router = APIRouter(prefix="/api", tags=["assurance"], dependencies=[Depends(get_current_user)])

RowId = Annotated[int, Path(ge=1, le=2**31 - 1)]
NAME = func.coalesce(func.nullif(Host.display_name, ""), Host.hostname)


def _attachment(content: Any, filename: str, media_type: str = "application/json") -> Response:
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
    if isinstance(content, str):
        return Response(content, media_type=media_type, headers=headers)
    return JSONResponse(jsonable_encoder(content), media_type=media_type, headers=headers)


# Software policy ----------------------------------------------------------------------------


class SoftwareRuleBody(ApiModel):
    kind: Literal["forbidden", "minimum"]
    pattern: str = Field(min_length=2, max_length=200)
    minimum: str = Field(default="", max_length=80)
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    note: str = Field(default="", max_length=500)
    enabled: bool = True

    @field_validator("pattern", "minimum", "note", mode="before")
    @classmethod
    def _strip(cls, value: Any) -> Any:
        return value.strip() if isinstance(value, str) else value

    @model_validator(mode="after")
    def _complete(self) -> "SoftwareRuleBody":
        if len(self.pattern.replace("*", "").strip()) < 2:
            raise ValueError("Program adı yıldız dışında en az iki karakter içermeli")
        if self.kind == "forbidden":
            self.minimum = ""
        elif not software_policy.version_key(self.minimum):
            raise ValueError("En düşük sürüm bir sayı içermeli, örneğin 3.0.8")
        return self


RULE_FIELDS = tuple(SoftwareRuleBody.model_fields)


async def policy_changed(db: AsyncSession) -> None:
    """Store the change and check the programs that are already known against it."""
    await db.commit()
    for host, alert in await software_policy.apply_to_fleet(db):
        notify(alert_out(alert, host))
    await hub.broadcast({"type": "alert"})


async def _store_rule(db: AsyncSession) -> None:
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Bu program için aynı türde bir kural zaten var") from exc


async def _rule_row(db: AsyncSession, rule_id: int) -> SoftwareRule:
    rule = await db.get(SoftwareRule, rule_id, with_for_update=True)
    if rule is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Yazılım kuralı bulunamadı")
    return rule


@router.get("/software/policy")
async def list_software_rules(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """The rules, each with the computers that break it now."""
    rules = list(await db.scalars(select(SoftwareRule).order_by(func.lower(SoftwareRule.pattern), SoftwareRule.id)))
    fleet = (await db.execute(
        select(Snapshot.host_id, NAME, Snapshot.payload).join(Host, Host.id == Snapshot.host_id)
        .where(Snapshot.kind == "software").order_by(func.lower(NAME))
    )).all() if rules else []
    result = []
    for rule in rules:
        view = software_policy.rule_view(rule)
        broken = [
            {"host_id": host_id, "name": name, "programs": found[:software_policy.SHOWN_PROGRAMS]}
            for host_id, name, programs in fleet if (found := software_policy.violations(view, programs))
        ]
        result.append({
            "id": rule.id, "created_by": rule.created_by, "created_at": rule.created_at,
            **{key: getattr(rule, key) for key in RULE_FIELDS}, "host_count": len(broken), "hosts": broken[:100],
        })
    return {"rules": result, "limit": software_policy.MAX_RULES}


@router.post("/software/policy", status_code=status.HTTP_201_CREATED)
async def create_software_rule(
    body: SoftwareRuleBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    if (await db.scalar(select(func.count()).select_from(SoftwareRule)) or 0) >= software_policy.MAX_RULES:
        raise HTTPException(status.HTTP_409_CONFLICT, f"En fazla {software_policy.MAX_RULES} yazılım kuralı tanımlanabilir")
    rule = SoftwareRule(**body.model_dump(), created_by=user.username)
    db.add(rule)
    await _store_rule(db)
    await audit.record(db, user.username, "software.create", rule.pattern, body.model_dump(), request)
    await policy_changed(db)
    return {"id": rule.id, **body.model_dump()}


@router.put("/software/policy/{rule_id}")
async def update_software_rule(
    rule_id: RowId, body: SoftwareRuleBody, request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    rule = await _rule_row(db, rule_id)
    for key, value in body.model_dump().items():
        setattr(rule, key, value)
    await _store_rule(db)
    await audit.record(db, user.username, "software.update", body.pattern, {"rule_id": rule_id, **body.model_dump()}, request)
    await policy_changed(db)
    return {"id": rule_id, **body.model_dump()}


@router.delete("/software/policy/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_software_rule(
    rule_id: RowId, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> None:
    rule = await _rule_row(db, rule_id)
    await audit.record(db, user.username, "software.delete", rule.pattern, {"rule_id": rule_id, "kind": rule.kind}, request)
    await db.delete(rule)
    await policy_changed(db)


# Exports --------------------------------------------------------------------------------------


@router.get("/hosts/{host_id}/sbom")
async def host_sbom(host_id: str, db: AsyncSession = Depends(get_db)) -> Response:
    """The installed programs of a computer as a CycloneDX software bill of materials."""
    host = await db.get(Host, host_id)
    if host is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Bilgisayar bulunamadı")
    snapshot = await db.scalar(select(Snapshot).where(Snapshot.host_id == host_id, Snapshot.kind == "software"))
    if snapshot is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Bu bilgisayar henüz yazılım listesi bildirmedi")
    name = host.display_name or host.hostname
    document = exports.cyclonedx(
        {"id": host.id, "name": name, "os_name": host.os_name, "os_version": host.os_version}, list(snapshot.payload), snapshot.ts,
    )
    # A header holds ASCII only; the name inside the document stays as it is.
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", host.hostname).strip("-.") or "bilgisayar"
    return _attachment(document, f"sbom-{safe}.cdx.json", "application/vnd.cyclonedx+json; version=1.6")


@router.get("/mitre/layer")
async def mitre_layer(
    measure: Literal["rules", "active", "recent"] = "rules", db: AsyncSession = Depends(get_db)
) -> Response:
    """The rule catalogue as a layer file for the MITRE ATT&CK Navigator."""
    return _attachment(exports.navigator_layer(await matrix_columns(db), measure, utcnow()), f"sentinel-attack-{measure}.json")


@router.get("/automation/indicators/export")
async def export_indicators(
    form: Literal["csv", "stix"] = Query(default="csv", alias="format"), db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
) -> Response:
    """The indicator list for other tools. STIX carries the ones that are in force, CSV the whole list."""
    rows = list(await db.scalars(select(Indicator).order_by(Indicator.id)))
    if form == "csv":
        return csv_response(
            "sentinel-gostergeler.csv", ["Tür", "Değer", "Önem", "Not", "Geçerlilik Sonu", "Ekleyen", "Eklenme"],
            [[row.kind, row.value, row.severity, row.note, row.expires_at.isoformat() if row.expires_at else "", row.created_by,
              row.created_at.isoformat()] for row in rows],
        )
    now = utcnow()
    bundle = exports.stix_bundle([
        {key: getattr(row, key) for key in ("kind", "value", "severity", "note", "expires_at", "created_at")}
        for row in rows if row.expires_at is None or row.expires_at > now
    ])
    return _attachment(bundle, "sentinel-gostergeler.stix.json", "application/stix+json; version=2.1")


@router.get("/automation/plans.ics")
async def export_plans(db: AsyncSession = Depends(get_db)) -> Response:
    """The enabled maintenance plans as a file every calendar application opens."""
    plans = await db.scalars(select(MaintenancePlan).where(MaintenancePlan.enabled).order_by(MaintenancePlan.id))
    text = exports.calendar([
        {key: getattr(plan, key) for key in ("id", "name", "tag", "days", "start_minute", "duration_minutes", "utc_offset")}
        for plan in plans
    ], utcnow())
    return _attachment(text, "sentinel-bakim.ics", "text/calendar; charset=utf-8")


# Audit seal ---------------------------------------------------------------------------------------


class SealBody(ApiModel):
    format: Literal[1]
    last_id: int = Field(ge=1, le=2**63 - 1)
    entries: int = Field(ge=1)
    head: str = Field(pattern="^[0-9a-f]{64}$")


@router.post("/audit/seal")
async def create_seal(
    request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    """The end of the audit log as it stands now, to be kept outside the server."""
    # Recorded first, so that the seal also covers the entry about itself.
    await audit.record(db, user.username, "audit.seal", "", None, request)
    seal = await audit.seal(db)
    await db.commit()
    return seal


@router.post("/audit/seal/verify")
async def check_seal(body: SealBody, db: AsyncSession = Depends(get_db), _: User = Depends(require_admin)) -> dict[str, Any]:
    """Compare the log with a seal taken earlier: it must still contain everything the seal covers."""
    return await audit.verify_seal(db, body.last_id, body.entries, body.head)


# Access policy --------------------------------------------------------------------------------------


class AccessBody(ApiModel):
    min_length: int = Field(ge=passwords.MINIMUM_LENGTH, le=64)
    mixed: bool
    block_common: bool
    admin_2fa: bool


@router.get("/settings/access")
async def read_access() -> dict[str, Any]:
    return policy.current("access")


@router.put("/settings/access")
async def save_access(
    body: AccessBody, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
) -> dict[str, Any]:
    if body.admin_2fa and not await factor_enabled(db, user.id):
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Zorunlu kılmadan önce kendi hesabınızda iki adımlı doğrulamayı açın (Hesabım sekmesi)"
        )
    value = body.model_dump()
    await policy.store(db, "access", value)
    await audit.record(db, user.username, "settings.access", "", value, request)
    await db.commit()
    policy.remember("access", value)
    return value


# Personal data ---------------------------------------------------------------------------------------


@router.get("/privacy/inventory")
async def privacy_inventory(db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    """What the system stores about people, why and for how long."""
    return await privacy.inventory(db, policy.current("retention"))


@router.get("/auth/data")
async def own_data(user: User = Depends(signed_in), db: AsyncSession = Depends(get_db)) -> Response:
    """Everything stored under the own account."""
    return _attachment({"created_at": utcnow(), **await privacy.account_data(db, user)}, f"sentinel-veri-{user.username}.json")


@router.get("/users/{user_id}/data")
async def user_data(
    user_id: RowId, request: Request, db: AsyncSession = Depends(get_db), admin: User = Depends(require_admin)
) -> Response:
    """The same for another account, for a person who asks an administrator for it."""
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Kullanıcı bulunamadı")
    document = {"created_at": utcnow(), **await privacy.account_data(db, user)}
    await audit.record(db, admin.username, "user.data_export", user.username, None, request)
    await db.commit()
    return _attachment(document, f"sentinel-veri-{user.username}.json")


@router.post("/users/{user_id}/anonymize")
async def anonymize_user(
    user_id: RowId, request: Request, db: AsyncSession = Depends(get_db), admin: User = Depends(require_admin)
) -> dict[str, Any]:
    """Delete an account and replace its name in alerts, notes and cases. The audit log keeps the name."""
    admins = await lock_admins(db, admin)
    user = await lock_user(db, user_id)
    if user.id == admin.id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Kendi hesabınızı silemezsiniz")
    if user.role == "admin" and admins <= 1:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Son yönetici hesabı silinemez")
    username = user.username
    replacement, changed = await privacy.anonymize(db, username)
    await db.execute(delete(SecondFactor).where(SecondFactor.user_id == user.id))
    await db.delete(user)
    # The replacement stays out of the log: beside the name it would undo what was just done.
    await audit.record(db, admin.username, "user.anonymize", username, {"changed": changed}, request)
    await db.commit()
    await hub.end_sessions(username)
    return {"replacement": replacement, "changed": changed}

import hmac
from typing import Any

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Request, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import delete, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from .. import __version__, audit, passwords, policy, telemetry
from ..automation_models import SecondFactor
from ..config import get_settings
from ..db import get_db
from ..deps import get_current_user, require_admin
from ..hub import hub
from ..models import Alert, Event, Host, MetricSample, User, utcnow
from ..notifier import mailer, notifier
from ..schemas import UserCreate, UserUpdate
from ..security import hash_password
from ..serializers import host_status, user_out
from ..shipper import shipper
from ..team_models import PanelSession
from ..thresholds import get_thresholds, save_thresholds

router = APIRouter(prefix="/api", tags=["admin"])


@router.get("/system")
async def system_info(_: User = Depends(get_current_user)) -> dict[str, Any]:
    settings = get_settings()
    return {
        "version": __version__,
        "kibana_url": settings.kibana_url,
        "grafana_url": settings.grafana_url,
        "retention_days": policy.current("retention")["events_days"],
        "offline_after_seconds": settings.offline_after_seconds,
        "elasticsearch": shipper.status(),
        "webhook": notifier.status(),
        "mail": mailer.status(),
        "metrics_enabled": bool(settings.metrics_token),
        "timezone": policy.current("timezone")["name"],
    }


@router.get("/system/health")
async def system_health(db: AsyncSession = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    """The server measuring itself: how fast reports are handled, what the database holds, how late agents are."""
    settings = get_settings()
    now = utcnow()
    rows = {}
    for name, model in (("hosts", Host), ("metric_samples", MetricSample), ("events", Event), ("alerts", Alert)):
        rows[name] = await db.scalar(select(func.count()).select_from(model)) or 0
    hosts = list(await db.scalars(select(Host)))
    versions: dict[str, int] = {}
    for host in hosts:
        versions[host.agent_version] = versions.get(host.agent_version, 0) + 1
    common = max(versions, key=lambda version: versions[version]) if versions else ""
    agents = [
        {"host_id": host.id, "hostname": host.display_name or host.hostname, "agent_version": host.agent_version,
         "last_seen": host.last_seen, "status": host_status(host),
         "lag_seconds": round((now - host.last_seen).total_seconds()) if host.last_seen else None}
        for host in hosts
    ]
    agents.sort(key=lambda agent: -1 if agent["lag_seconds"] is None else agent["lag_seconds"], reverse=True)
    return {
        "version": __version__,
        "uptime_seconds": round(telemetry.time.time() - telemetry.started_at),
        "ingest": telemetry.ingest_stats(),
        "requests": telemetry.requests_summary(),
        "rejected_oversize": telemetry.rejected_oversize_total,
        "duplicate_events": telemetry.duplicate_events_total,
        "cache_hit_ratio": telemetry.cache_hit_ratio(),
        "live_sessions": len(hub.clients),
        "database": {
            "size_bytes": await db.scalar(text("SELECT pg_database_size(current_database())")),
            "rows": rows,
            "oldest_sample": await db.scalar(select(func.min(MetricSample.ts))),
        },
        "retention_days": policy.current("retention")["events_days"],
        "offline_after_seconds": settings.offline_after_seconds,
        "agents": agents,
        "agent_versions": versions,
        "outdated_agents": sum(1 for host in hosts if host.agent_version != common),
    }


@router.get("/settings/enrollment")
async def enrollment(_: User = Depends(require_admin)) -> dict[str, str]:
    return {"enrollment_key": get_settings().enrollment_key}


@router.get("/settings/thresholds")
async def read_thresholds(db: AsyncSession = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    return await get_thresholds(db)


@router.put("/settings/thresholds")
async def write_thresholds(
    request: Request,
    values: dict[str, Any] = Body(...),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    try:
        before = dict(await get_thresholds(db))
        saved = await save_thresholds(db, values)
        changed = {key: {"old": before.get(key), "new": value} for key, value in saved.items() if before.get(key) != value}
        if changed:
            await audit.record(db, user.username, "settings.thresholds", ", ".join(sorted(changed)), changed, request)
            await db.commit()
        return saved
    except (TypeError, ValueError) as exc:
        raise HTTPException(422, str(exc)) from exc


@router.get("/users")
async def list_users(db: AsyncSession = Depends(get_db), _: User = Depends(require_admin)) -> list[dict[str, Any]]:
    users = await db.scalars(select(User).order_by(User.username))
    protected = set(await db.scalars(select(SecondFactor.user_id).where(SecondFactor.confirmed_at.is_not(None))))
    return [{**user_out(user), "two_factor": user.id in protected} for user in users]


def _check_password(password: str, username: str) -> None:
    reason = passwords.problem(password, username, policy.current("access"))
    if reason:
        raise HTTPException(422, reason)


@router.post("/users", status_code=status.HTTP_201_CREATED)
async def create_user(
    body: UserCreate, request: Request, db: AsyncSession = Depends(get_db), admin: User = Depends(require_admin)
) -> dict[str, Any]:
    if await db.scalar(select(User).where(User.username == body.username)):
        raise HTTPException(status.HTTP_409_CONFLICT, "Bu kullanıcı adı zaten kayıtlı")
    _check_password(body.password, body.username)
    user = User(
        username=body.username, full_name=body.full_name.strip(),
        password_hash=hash_password(body.password), role=body.role,
    )
    db.add(user)
    await audit.record(db, admin.username, "user.create", user.username, {"role": user.role}, request)
    await db.commit()
    return user_out(user)


async def lock_admins(db: AsyncSession, admin: User) -> int:
    """Lock the administrator accounts and count them, so that two changes cannot each remove the other's last one.

    The caller is checked again under the lock: an administrator demoted or deleted in the meantime
    no longer decides about others.
    """
    rows = await db.scalars(
        select(User).where(User.role == "admin").order_by(User.id)
        .with_for_update().execution_options(populate_existing=True)
    )
    ids = [user.id for user in rows]
    if admin.id not in ids:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Bu işlem için yönetici yetkisi gerekli")
    return len(ids)


async def lock_user(db: AsyncSession, user_id: int) -> User:
    user = await db.scalar(
        select(User).where(User.id == user_id).with_for_update().execution_options(populate_existing=True)
    )
    if not user:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Kullanıcı bulunamadı")
    return user


@router.patch("/users/{user_id}")
async def update_user(
    user_id: int, body: UserUpdate, request: Request, db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict[str, Any]:
    """Change the role or name of an account, or set a new password, which ends its sessions."""
    admins = await lock_admins(db, admin)
    user = await lock_user(db, user_id)
    changed: list[str] = []
    if body.role is not None and body.role != user.role:
        if user.id == admin.id:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Kendi yetkinizi değiştiremezsiniz")
        if user.role == "admin" and admins <= 1:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Son yöneticinin yetkisi kaldırılamaz")
        user.role = body.role
        changed.append("role")
    if body.full_name is not None and body.full_name.strip() != user.full_name:
        user.full_name = body.full_name.strip()
        changed.append("full_name")
    if body.password is not None:
        _check_password(body.password, user.username)
        user.password_hash = hash_password(body.password)
        user.token_version = (user.token_version or 0) + 1
        await db.execute(delete(PanelSession).where(PanelSession.user_id == user.id))
        changed.append("password")
    if changed:
        details: dict[str, Any] = {"changed": changed}
        if "role" in changed:
            details["role"] = user.role
        await audit.record(db, admin.username, "user.update", user.username, details, request)
    await db.commit()
    if "password" in changed:
        await hub.end_sessions(user.username)
    return user_out(user)


@router.post("/users/{user_id}/revoke-sessions", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_sessions(
    user_id: int, request: Request, db: AsyncSession = Depends(get_db), admin: User = Depends(require_admin)
) -> None:
    """End every open session of an account. Its password stays valid."""
    user = await lock_user(db, user_id)
    user.token_version = (user.token_version or 0) + 1
    await db.execute(delete(PanelSession).where(PanelSession.user_id == user.id))
    await audit.record(db, admin.username, "user.sessions_revoked", user.username, None, request)
    await db.commit()
    await hub.end_sessions(user.username)


@router.delete("/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_user(
    user_id: int, request: Request, db: AsyncSession = Depends(get_db), admin: User = Depends(require_admin)
) -> None:
    admins = await lock_admins(db, admin)
    user = await lock_user(db, user_id)
    if user.id == admin.id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Kendi hesabınızı silemezsiniz")
    if user.role == "admin" and admins <= 1:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Son yönetici hesabı silinemez")
    username = user.username
    await audit.record(db, admin.username, "user.delete", user.username, {"role": user.role}, request)
    await db.delete(user)
    await db.commit()
    await hub.end_sessions(username)


@router.get("/metrics", response_class=PlainTextResponse, include_in_schema=False)
async def prometheus_metrics(
    authorization: str | None = Header(default=None), db: AsyncSession = Depends(get_db)
) -> PlainTextResponse:
    """Fleet and server figures in the Prometheus text format, for an external monitoring system."""
    token = get_settings().metrics_token
    if not token:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Ölçüm uç noktası etkin değil")
    presented = authorization[7:].strip() if authorization and authorization.lower().startswith("bearer ") else ""
    if not hmac.compare_digest(presented.encode(), token.encode()):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Ölçüm anahtarı geçersiz")

    hosts = list(await db.scalars(select(Host)))
    online = sum(1 for host in hosts if host_status(host) == "online")
    gauges: list[tuple[str, str, dict[str, str], float]] = [
        ("sentinel_hosts", "Enrolled hosts by connection state.", {"state": "online"}, online),
        ("sentinel_hosts", "Enrolled hosts by connection state.", {"state": "offline"}, len(hosts) - online),
        ("sentinel_host_risk_score_max", "Highest risk score in the fleet.", {}, max((h.risk_score for h in hosts), default=0)),
    ]
    counts = dict((await db.execute(
        select(Alert.severity, func.count()).where(Alert.status != "resolved").group_by(Alert.severity)
    )).all())
    for severity in ("critical", "high", "medium", "low"):
        gauges.append(("sentinel_alerts_active", "Active alerts by severity.", {"severity": severity}, counts.get(severity, 0)))
    gauges.append(("sentinel_shipper_queue", "Documents waiting to be sent to Elasticsearch.", {}, len(shipper.queue)))
    gauges.append(("sentinel_scrape_timestamp_seconds", "Server time of this scrape.", {}, utcnow().timestamp()))
    return PlainTextResponse(telemetry.render(gauges), media_type="text/plain; version=0.0.4; charset=utf-8")

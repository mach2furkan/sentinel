import asyncio
import logging
import time
from contextlib import asynccontextmanager, suppress
from datetime import timedelta

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import delete, func, select, text
from sqlalchemy.exc import DataError

from . import __version__, alerting, duty, mutes, network, policy, schema, upkeep
from .api import (
    access,
    admin,
    agent,
    alerts,
    assurance,
    auth,
    automation,
    estate,
    events,
    fleet,
    governance,
    hosts,
    ops,
    overview,
    pulse,
    reports,
    respond,
    rules,
    search,
    stewardship,
    teamwork,
    trust,
    workbench,
)
from .config import get_settings, published_secrets
from .db import SessionLocal, engine
from .detection import Finding, apply_findings
from .hub import hub
from .middleware import RequestGuard
from .models import Event, Host, MetricSample, ProcessSample, User, utcnow
from .notifier import CHANNELS, announce, announce_quiet, notify, notify_outage
from .security import decode_access_token, hash_password
from .serializers import alert_out
from .shipper import shipper
from .team_models import BlockedAgent, PanelSession
from .web import mount_web

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
# The HTTP client logs every address it calls, and the address of a chat webhook carries its secret.
logging.getLogger("httpx").setLevel(logging.WARNING)
log = logging.getLogger("sentinel")

OFFLINE_CHECK_SECONDS = 30
RETENTION_CHECK_SECONDS = 3600
LIVE_PROTOCOL = "sentinel"


async def seed_admin() -> None:
    settings = get_settings()
    async with SessionLocal() as db:
        if await db.scalar(select(func.count()).select_from(User)):
            return
        db.add(User(
            username=settings.admin_username,
            full_name=settings.admin_full_name,
            password_hash=hash_password(settings.admin_password),
            role="admin",
        ))
        await db.commit()
        log.info("Yönetici hesabı oluşturuldu: %s", settings.admin_username)


async def mark_offline_hosts() -> None:
    """Open an alert for every host whose agent stopped reporting."""
    cutoff = utcnow() - timedelta(seconds=get_settings().offline_after_seconds)
    changed = []
    documents: list[dict] = []
    async with SessionLocal() as db:
        fleet_size = await db.scalar(select(func.count()).select_from(Host)) or 0
        # The silence of an agent an administrator blocked is no news.
        blocked = select(BlockedAgent.machine_id)
        silent = list(await db.scalars(select(Host.id).where(Host.last_seen < cutoff, Host.machine_id.not_in(blocked))))
        for host_id in silent:
            # A report can arrive between the query above and this point. The row is locked and its
            # condition checked again, so a host that has just reported is not marked as offline, and
            # a report that arrives from here on waits for this decision and then closes the alert.
            host = await db.scalar(
                select(Host).where(Host.id == host_id, Host.last_seen < cutoff)
                .with_for_update().execution_options(populate_existing=True)
            )
            if host is None:
                continue
            finding = Finding(
                "agent.offline", "agent", "high", "Ajan ile bağlantı kesildi",
                f"Bilgisayardan {get_settings().offline_after_seconds} saniyedir veri alınamıyor.",
                {"last_seen": host.last_seen.isoformat() if host.last_seen else None},
            )
            created, _ = await apply_findings(db, host, await mutes.drop_muted(db, host.id, [finding]), [])
            await alerting.open_cases(db, host, created)
            # Committed per host: the lock is released before the next host is looked at.
            await db.commit()
            if created:
                changed.append(host.id)
            documents += [alert_out(alert, host) for alert in created]
    if duty.is_outage(len(documents), fleet_size):
        notify_outage(documents, duty.outage_message([str(item["hostname"]) for item in documents], fleet_size))
    else:
        for document in documents:
            notify(document)
    for host_id in changed:
        await hub.broadcast({"type": "alert", "host_id": host_id})


async def follow_up_alerts() -> None:
    """Send what waited for the end of the quiet hours and announce alerts nobody has taken up."""
    now = utcnow()
    async with SessionLocal() as db:
        summary = await alerting.quiet_summary(db, now)
        if summary is not None:
            await db.commit()
            announce_quiet(summary)
        message, hosts = await alerting.escalate(db, now)
        await db.commit()
    if message:
        announce(message)
    for host_id in hosts:
        await hub.broadcast({"type": "alert", "host_id": host_id})


async def purge_old_data() -> None:
    keep = policy.current("retention")
    metrics_end, events_end = (utcnow() - timedelta(days=keep[key]) for key in ("metrics_days", "events_days"))
    async with SessionLocal() as db:
        await db.execute(delete(MetricSample).where(MetricSample.ts < metrics_end))
        await db.execute(delete(ProcessSample).where(ProcessSample.ts < metrics_end))
        await db.execute(delete(Event).where(Event.ts < events_end))
        await governance.purge_closed_alerts(db, keep["alerts_days"])
        await mutes.purge_expired(db)
        await db.execute(delete(PanelSession).where(PanelSession.expires_at < utcnow()))
        await db.commit()


async def housekeeping() -> None:
    elapsed = RETENTION_CHECK_SECONDS
    started = time.monotonic()
    while True:
        try:
            # A server that was stopped has heard from no agent meanwhile. Each gets the usual time to
            # report again before its silence counts; otherwise every start would announce the whole fleet.
            if time.monotonic() - started >= get_settings().offline_after_seconds:
                await mark_offline_hosts()
            if elapsed >= RETENTION_CHECK_SECONDS:
                await purge_old_data()
                elapsed = 0
            async with SessionLocal() as db:
                await governance.send_due_digest(db)
                await teamwork.send_due_weekly(db)
            await follow_up_alerts()
            await upkeep.start_due(utcnow())
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - the loop must survive transient database errors
            log.exception("Bakım görevi başarısız")
        await asyncio.sleep(OFFLINE_CHECK_SECONDS)
        elapsed += OFFLINE_CHECK_SECONDS


@asynccontextmanager
async def lifespan(_: FastAPI):
    async with engine.begin() as connection:
        await connection.run_sync(schema.upgrade)
    await seed_admin()
    async with SessionLocal() as db:
        await policy.load(db)
    for name in published_secrets(get_settings()):
        log.warning("%s herkesin bildiği örnek değerde bırakılmış. Sunucuyu ağa açmadan önce değiştirin.", name)
    shipper.start()
    for channel in CHANNELS.values():
        channel.start()
    task = asyncio.create_task(housekeeping())
    yield
    task.cancel()
    with suppress(asyncio.CancelledError):
        await task
    await upkeep.stop()
    await shipper.stop()
    for channel in CHANNELS.values():
        await channel.stop()
    await engine.dispose()


app = FastAPI(title="Sentinel", version=__version__, lifespan=lifespan, docs_url="/api/docs", openapi_url="/api/openapi.json")

origins = [origin.strip() for origin in get_settings().cors_origins.split(",") if origin.strip()]
if origins:
    app.add_middleware(
        CORSMiddleware, allow_origins=origins, allow_methods=["*"], allow_headers=["*"], allow_credentials=False
    )

app.add_middleware(RequestGuard, max_body_bytes=get_settings().max_body_bytes)

for module in (auth, agent, hosts, alerts, events, overview, admin, reports, rules, fleet, pulse, ops, respond, workbench,
               automation, governance, access, assurance, estate, stewardship, teamwork, trust, search):
    app.include_router(module.router)


@app.exception_handler(DataError)
async def unstorable_value(_: Request, exc: DataError) -> JSONResponse:
    """A value the database cannot take (a NUL character in a filter, a number beyond the column range).

    Request bodies are normalized before they reach a query (see sanitize.py); this covers what arrives
    in the address of a request. It is the caller's error, so it is answered as one instead of as a fault.
    """
    log.info("Veritabanının kabul etmediği istek değeri: %s", str(exc.orig)[:200])
    return JSONResponse({"detail": "İstek geçersiz bir değer içeriyor"}, status_code=400)


@app.get("/api/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@app.get("/api/ready")
async def ready() -> JSONResponse:
    """Whether the server can do its work now, for load balancers and container checks.

    /api/health says that the process runs; this also asks the database. It names no internals.
    """
    try:
        async with asyncio.timeout(3):
            async with SessionLocal() as db:
                await db.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001 - any failure means the same to the caller
        log.warning("Hazır olma denetimi başarısız: veritabanına ulaşılamıyor", exc_info=True)
        return JSONResponse({"status": "unavailable", "database": "unreachable"}, status_code=503)
    return JSONResponse({"status": "ready", "database": "ok", "version": __version__})


@app.websocket("/api/ws")
async def live_updates(websocket: WebSocket) -> None:
    """Pushes changes to an open panel.

    A browser cannot set headers on a WebSocket. The session token is therefore offered as the second
    subprotocol, after the name of the channel: in the address it would end up in the access logs.
    """
    offered = websocket.scope.get("subprotocols") or []
    token = offered[1] if len(offered) == 2 and offered[0] == LIVE_PROTOCOL else ""
    claims = decode_access_token(token)
    address = websocket.client.host if websocket.client else ""
    if not network.allowed(address, policy.current("network")):
        await websocket.close(code=4403)
        return
    if not claims or not await respond.session_is_current(token):
        await websocket.close(code=4401)
        return
    await hub.connect(websocket, str(claims.get("sub")), LIVE_PROTOCOL)
    try:
        # Checked again now that the connection is listed: sessions ended in between did not find it there.
        if not await respond.session_is_current(token):
            await websocket.close(code=4401)
            return
        # The channel lasts no longer than the session that opened it.
        async with asyncio.timeout(max(0.0, claims["exp"] - time.time())):
            while True:
                await websocket.receive_text()
    except TimeoutError:
        await websocket.close(code=4401)
    except WebSocketDisconnect:
        pass
    finally:
        hub.disconnect(websocket)


# Registered last: the panel route matches every path the API does not claim.
if get_settings().web_dir:
    mount_web(app, get_settings().web_dir)

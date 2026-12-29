import hmac
from datetime import datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from .. import __version__, alerting, automation, detection, mutes, ops, respond, sanitize, software, software_policy, telemetry
from ..config import get_settings
from ..db import get_db
from ..deps import get_agent_host
from ..history import history_cache
from ..hub import hub
from ..models import Alert, Baseline, Event, Host, MetricSample, ProcessSample, Snapshot, utcnow
from ..notifier import notify
from ..schemas import EnrollRequest, IngestPayload, SystemInfo
from ..security import hash_token, new_agent_token
from ..serializers import alert_out, event_out, host_summary
from ..shipper import shipper
from ..team_models import BlockedAgent, EnrollmentKey
from ..thresholds import get_thresholds
from ..workbench_models import HostTag

router = APIRouter(prefix="/api/agent", tags=["agent"])

SEVERITIES = {"info", "low", "medium", "high", "critical"}
# The newest events of a report that are pushed to the open panels as they are; the rest is read on demand.
LIVE_EVENTS_PER_REPORT = 40


def _apply_system(host: Host, system: SystemInfo, request: Request) -> None:
    for name in ("hostname", "os_name", "os_version", "arch", "cpu_model", "cpu_cores", "memory_total", "agent_version"):
        value = getattr(system, name)
        if value:
            setattr(host, name, value)
    host.ip_address = system.ip_address or (request.client.host if request.client else "")


def _reading(metrics: dict[str, Any], key: str) -> float:
    # Existing PostgreSQL columns are NOT NULL. Reserve -1 for unavailable
    # nonnegative readings and map it to null at each query/export boundary.
    value = sanitize.optional_number(metrics.get(key))
    return value if value is not None and value >= 0 else -1.0


def _num(source: dict[str, Any], key: str) -> float:
    return sanitize.number(source.get(key))


def _event_document(host: Host, event: Event) -> dict[str, Any]:
    return {
        "@timestamp": event.ts.isoformat(),
        "host_id": host.id,
        "hostname": host.display_name or host.hostname,
        "category": event.category,
        "severity": event.severity,
        "message": event.message,
        "details": event.details or {},
    }


@router.post("/enroll")
async def enroll(body: EnrollRequest, request: Request, db: AsyncSession = Depends(get_db)) -> dict[str, str]:
    host = await db.scalar(select(Host).where(Host.machine_id == body.machine_id))
    is_new = host is None
    key: EnrollmentKey | None = None
    if not hmac.compare_digest(body.enrollment_key.encode(), get_settings().enrollment_key.encode()):
        # Locked, so that two computers cannot share the last use of a key.
        key = await db.scalar(
            select(EnrollmentKey).where(EnrollmentKey.key_hash == hash_token(body.enrollment_key)).with_for_update()
        )
        if key is None:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Kayıt anahtarı geçersiz")
        if key.expires_at <= utcnow():
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Kayıt anahtarının süresi dolmuş")
        # A computer that comes back is not a new one.
        if is_new and key.max_uses is not None and key.uses >= key.max_uses:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Kayıt anahtarının kullanım sayısı dolmuş")
    if await db.get(BlockedAgent, body.machine_id):
        # Not 403: an agent gives up on that. It keeps asking on this one and returns once the block is lifted.
        raise HTTPException(status.HTTP_423_LOCKED, "Bu bilgisayarın ajanı yönetici tarafından engellendi")

    token = new_agent_token()
    if host is None:
        host = Host(machine_id=body.machine_id, hostname=body.system.hostname or "bilinmiyor", token_hash="")
        db.add(host)
    host.token_hash = hash_token(token)
    host.last_seen = utcnow()
    _apply_system(host, body.system, request)
    await db.flush()
    if key is not None and is_new:
        key.uses += 1
        if key.tag:
            db.add(HostTag(host_id=host.id, tag=key.tag, created_by=key.created_by))

    event = Event(
        host_id=host.id, category="agent", severity="info",
        message="Ajan sisteme kaydedildi" if is_new else "Ajan yeniden kaydedildi",
        details={"agent_version": body.system.agent_version, "ip": host.ip_address, **({"key": key.name} if key else {})},
    )
    db.add(event)
    await db.commit()
    if key is not None and key.tag:
        automation.invalidate()
    shipper.enqueue("events", _event_document(host, event))
    await hub.broadcast({"type": "host", "host_id": host.id})
    return {"host_id": host.id, "token": token}


@router.post("/ingest")
async def ingest(
    payload: IngestPayload,
    request: Request,
    host: Host = Depends(get_agent_host),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    now = utcnow()
    thresholds = await automation.host_thresholds(db, host.id, await get_thresholds(db))
    indicators = await automation.matcher_for(db)
    findings: list[detection.Finding] = []
    prefixes: list[str] = []
    events: list[Event] = []

    reported_before = host.last_seen
    host.last_seen = now
    if payload.system:
        finding = detection.hostname_finding(host.hostname, payload.system.hostname)
        if finding:
            findings.append(finding)
        _apply_system(host, payload.system, request)
        finding = detection.agent_version_finding(host.agent_version, __version__)
        if finding:
            findings.append(finding)
        prefixes.append("agent.outdated")
    # Writing the host row takes its lock until the commit at the end. Two reports of one host (a report
    # sent again while the first attempt is still being handled) are therefore processed one after the
    # other, and the second one sees everything the first one stored: its alerts and its events.
    await db.flush()
    await detection.resolve_rule(db, host.id, "agent.offline")

    if payload.sent_at is not None and payload.sent_at.tzinfo is not None:
        finding = detection.clock_finding(payload.sent_at, now, thresholds)
        if finding:
            findings.append(finding)
        prefixes.append("agent.clock")

    metrics = payload.metrics
    sample: MetricSample | None = None
    if metrics is not None:
        history = await history_cache.series(db, host.id, now)
        disks = metrics["disks"]
        gpu = metrics["gpu"] or {}
        sample = MetricSample(
            host_id=host.id,
            ts=now,
            cpu=_reading(metrics, "cpu_percent"),
            mem=_reading(metrics, "mem_percent"),
            swap=_num(metrics, "swap_percent"),
            disk=max((_num(d, "percent") for d in disks), default=0.0),
            disk_read_rate=_reading(metrics, "disk_read_rate"),
            disk_write_rate=_reading(metrics, "disk_write_rate"),
            net_sent_rate=_reading(metrics, "net_sent_rate"),
            net_recv_rate=_reading(metrics, "net_recv_rate"),
            temperature=metrics["temperature_c"],
            gpu=sanitize.optional_number(gpu.get("util_percent")),
            process_count=sanitize.integer(metrics.get("process_count")),
            connection_count=sanitize.integer(metrics.get("connection_count")),
        )
        db.add(sample)
        finding = detection.reboot_finding(host.last_metrics, metrics)
        if finding:
            findings.append(finding)
        elif detection.uptime_jumped(host.last_metrics, metrics, now - reported_before if reported_before else None):
            restart = await detection.last_restart(db, host.id, now)
            finding = detection.duplicate_agent_finding(restart, metrics, now)
            if finding:
                findings.append(finding)
        host.last_metrics = metrics
        findings += detection.performance_findings(metrics, history, thresholds)
        findings += detection.trend_findings(metrics, history, now, thresholds)
        prefixes += ["perf.", "anomaly.", "trend."]
        shipper.enqueue("metrics", {
            "@timestamp": now.isoformat(),
            "host_id": host.id,
            "hostname": host.display_name or host.hostname,
            "cpu": None if sample.cpu == -1 else sample.cpu,
            "mem": None if sample.mem == -1 else sample.mem, "swap": sample.swap, "disk": sample.disk,
            "net_sent_rate": None if sample.net_sent_rate == -1 else sample.net_sent_rate,
            "net_recv_rate": None if sample.net_recv_rate == -1 else sample.net_recv_rate,
            "disk_read_rate": None if sample.disk_read_rate == -1 else sample.disk_read_rate,
            "disk_write_rate": None if sample.disk_write_rate == -1 else sample.disk_write_rate,
            "temperature": sample.temperature, "gpu": sample.gpu,
            "process_count": sample.process_count, "connection_count": sample.connection_count,
        })

    async def save_snapshot(kind: str, data: Any) -> None:
        stmt = insert(Snapshot).values(host_id=host.id, kind=kind, ts=now, payload=data)
        await db.execute(stmt.on_conflict_do_update(
            index_elements=[Snapshot.host_id, Snapshot.kind], set_={"ts": now, "payload": data}
        ))

    if payload.processes is not None:
        await save_snapshot("processes", payload.processes)
        if ops.process_sampler.due(host.id, now):
            db.add_all(
                ProcessSample(host_id=host.id, ts=now, name=top["name"], cpu=top["cpu"], mem=top["mem"], instances=top["instances"])
                for top in ops.top_processes(payload.processes)
            )
        found = detection.process_findings(payload.processes, thresholds)
        findings += found
        findings += automation.process_matches(indicators, payload.processes)
        prefixes += ["proc.", "ioc.process"]
        # Only a host that runs something malicious asks whether other hosts run it too.
        candidates = detection.outbreak_candidates(found)
        if candidates:
            others = await detection.load_outbreak_hosts(db, host.id, candidates)
            findings += detection.outbreak_findings(found, others, thresholds)
        prefixes.append("corr.outbreak")

    if payload.connections is not None:
        listening = payload.listening or []
        previous_sockets = await db.scalar(
            select(Snapshot.payload).where(Snapshot.host_id == host.id, Snapshot.kind == "connections")
        )
        findings += detection.new_listener_findings(
            previous_sockets.get("listening") if isinstance(previous_sockets, dict) else None, listening
        )
        await save_snapshot("connections", {"connections": payload.connections, "listening": listening})
        cpu = sanitize.optional_number((metrics or host.last_metrics or {}).get("cpu_percent"))
        findings += detection.network_findings(payload.connections, listening, thresholds, cpu)
        findings += automation.connection_matches(indicators, payload.connections)
        prefixes += ["net.", "ioc.ip"]
        if payload.processes is not None:
            findings += detection.dropper_findings(payload.processes, payload.connections)
            prefixes.append("corr.dropper")

    if payload.security is not None:
        previous = await db.scalar(select(Snapshot).where(Snapshot.host_id == host.id, Snapshot.kind == "security"))
        findings += detection.security_findings(payload.security, thresholds)
        earlier = previous.payload if previous and isinstance(previous.payload, dict) else None
        findings += detection.startup_findings(earlier, payload.security)
        await save_snapshot("security", payload.security)
        prefixes.append("sec.")

    if payload.connections is not None or payload.security is not None:
        baseline = await db.get(Baseline, host.id)
        findings += detection.drift_findings(
            baseline.payload if baseline else None,
            payload.listening if payload.connections is not None else None, payload.security,
        )
        # Evaluated without a baseline as well: deleting it closes the alerts it caused. An audit that
        # holds no autostart list says nothing about the entries.
        if payload.connections is not None:
            prefixes.append("drift.listening")
        if payload.security is not None and (baseline is None or "startup_items" in payload.security):
            prefixes.append("drift.startup")

    if payload.accounts is not None:
        accounts = respond.clean_accounts(payload.accounts)
        earlier_accounts = await db.scalar(
            select(Snapshot.payload).where(Snapshot.host_id == host.id, Snapshot.kind == "accounts")
        )
        if earlier_accounts is not None:
            changes, found = respond.account_changes(earlier_accounts, accounts)
            findings += found
            appeared = [finding.rule_key for finding in found]
            if appeared:
                findings += detection.account_wave_findings(found, await detection.load_account_wave(db, host.id, appeared), thresholds)
            for change in changes:
                event = Event(host_id=host.id, ts=now, category="account", **change)
                db.add(event)
                events.append(event)
        await save_snapshot("accounts", accounts)

    if payload.agent_status is not None:
        agent_status = respond.clean_agent_status(payload.agent_status)
        findings += respond.collector_findings(agent_status)
        await save_snapshot("agent_status", agent_status)
        prefixes.append("agent.collector")

    opened_sessions: list[dict[str, Any]] = []
    if payload.sessions is not None:
        sessions = ops.clean_sessions(payload.sessions)
        earlier_sessions = await db.scalar(
            select(Snapshot.payload).where(Snapshot.host_id == host.id, Snapshot.kind == "sessions")
        )
        # The first report only sets the reference: the sign-ins it lists were not opened just now.
        if earlier_sessions is not None:
            opened_sessions, closed = ops.session_changes(earlier_sessions, sessions)
            for label, changed in (("Oturum açıldı", opened_sessions), ("Oturum kapandı", closed)):
                for session in changed:
                    where = f" ({session['origin']})" if ops.is_remote(session) else ""
                    event = Event(
                        host_id=host.id, ts=now, category="session", severity="info",
                        message=f"{label}: {session['user']}{where}",
                        details={**session, "remote": ops.is_remote(session)},
                    )
                    db.add(event)
                    events.append(event)
        await save_snapshot("sessions", sessions)
        # Only a host with a remote session asks where else its users are signed in.
        if any(ops.is_remote(session) for session in sessions):
            online_since = now - timedelta(seconds=get_settings().offline_after_seconds)
            findings += detection.session_spread_findings(
                host.display_name or host.hostname, sessions,
                await detection.load_other_sessions(db, host.id, online_since), thresholds,
            )
        findings += automation.session_matches(indicators, sessions)
        prefixes += ["corr.session", "ioc.user", "ioc.origin"]

    if payload.software is not None:
        programs = software.clean(payload.software)
        earlier_programs = await db.scalar(
            select(Snapshot.payload).where(Snapshot.host_id == host.id, Snapshot.kind == "software")
        )
        # Like the sign-ins: the first list is the reference, not a series of installations.
        if earlier_programs is not None:
            changed_programs = software.changes(earlier_programs, programs)
            for change in changed_programs:
                event = Event(host_id=host.id, ts=now, category="software", **change)
                db.add(event)
                events.append(event)
            installed = [str(c["details"]["name"]) for c in changed_programs if c["details"].get("action") == "installed"]
            if installed:
                wave = await detection.load_software_wave(db, host.id, installed, int(thresholds["software_wave_hours"]))
                findings += detection.software_wave_findings(installed, wave, thresholds)
        await save_snapshot("software", programs)
        findings += software_policy.findings(await software_policy.active_rules(db), programs)
        prefixes.append(software_policy.PREFIX)

    # Events of a report that was already stored are recognized by their identifiers and left out,
    # together with the alerts they would raise or count a second time.
    identifiers = [item.id for item in payload.events if item.id]
    known: set[str] = set()
    if identifiers:
        known = set(await db.scalars(
            select(Event.uid).where(Event.host_id == host.id, Event.uid.in_(identifiers))
        ))
    duplicates = 0

    last_auth_failure: dict[str, Any] | None = None
    integrity_changes = 0
    fresh: list[tuple[str, dict[str, Any]]] = []
    for item in payload.events:
        if item.id:
            if item.id in known:
                duplicates += 1
                continue
            known.add(item.id)
        severity = item.severity if item.severity in SEVERITIES else "info"
        event = Event(
            host_id=host.id, ts=sanitize.event_time(item.ts, now), category=item.category, severity=severity,
            message=item.message, details=item.details, uid=item.id,
        )
        db.add(event)
        events.append(event)
        fresh.append((item.message, item.details or {}))
        finding = detection.event_finding(item.category, severity, item.message, item.details)
        if finding:
            findings.append(finding)
        if item.category == "integrity":
            integrity_changes += 1
        if item.category == "log":
            finding = detection.privilege_finding(item.message, item.details or {}, thresholds)
            if finding:
                findings.append(finding)
        if item.category == "log" and (item.details or {}).get("kind") == "auth_failure":
            last_auth_failure = item.details

    finding = detection.integrity_burst_finding(integrity_changes, thresholds)
    if finding:
        findings.append(finding)

    if last_auth_failure is not None:
        # The query flushes the session first, so the records added above are counted too.
        longest = max(int(thresholds["failed_login_window_minutes"]), int(thresholds["failed_login_slow_window_minutes"]))
        rows = await detection.load_auth_failures(db, host.id, longest)
        summary = detection.summarize_auth_failures(rows, now, thresholds)
        if summary["address"] and not last_auth_failure.get("address"):
            last_auth_failure = {**last_auth_failure, "address": summary["address"]}
        finding = detection.auth_failure_finding(
            summary["burst"], last_auth_failure, thresholds, summary["sustained"], summary["users"]
        )
        if finding:
            findings.append(finding)
        # The same address seen on other hosts: each of them may be below its own limits.
        address = str(last_auth_failure.get("address") or "")
        distributed = None
        if address:
            hosts_hit, attempts = await detection.load_address_failures(
                db, address, int(thresholds["failed_login_slow_window_minutes"])
            )
            distributed = detection.distributed_auth_finding(address, hosts_hit, attempts, thresholds)
            if distributed:
                findings.append(distributed)
        # One account tried on many hosts from changing addresses: no single address stands out then.
        account = str(last_auth_failure.get("user") or "").strip()[:128]
        if account and distributed is None:
            finding = detection.targeted_account_finding(
                account, *await detection.load_account_failures(db, account, int(thresholds["failed_login_slow_window_minutes"])),
                thresholds,
            )
            if finding:
                findings.append(finding)

    if opened_sessions:
        # After the events: the failures that led to a sign-in may arrive in the same report.
        failures = await detection.load_auth_failures(db, host.id, int(thresholds["failed_login_slow_window_minutes"]))
        findings += detection.success_after_failures(opened_sessions, failures, thresholds)
        oldest, known_origins = await detection.load_session_origins(db, host.id, opened_sessions, now)
        findings += detection.new_origin_findings(opened_sessions, known_origins, oldest, now, thresholds)

    findings += automation.event_matches(indicators, fresh)
    findings += await automation.custom_findings(db, host.id, events)
    findings = await mutes.drop_muted(db, host.id, findings)
    chain_muted = await mutes.in_maintenance(db, host.id) or mutes.is_muted(await mutes.active_mutes(db), host.id, "corr.chain", now)
    created, alert_events = await detection.apply_findings(
        db, host, findings, prefixes, None if chain_muted else thresholds
    )
    events += alert_events
    await alerting.open_cases(db, host, created)
    await db.commit()
    if sample is not None:
        history_cache.record(host.id, sample)

    for event in events:
        shipper.enqueue("events", _event_document(host, event))

    open_alerts = await db.scalar(
        select(func.count()).select_from(Alert).where(Alert.host_id == host.id, Alert.status == "open")
    )
    message: dict[str, Any] = {"type": "host", "host_id": host.id, "host": host_summary(host, open_alerts or 0)}
    if sample is not None:
        # The reading itself, so that live views draw it without asking for it.
        message["sample"] = {
            "t": now,
            "cpu": None if sample.cpu == -1 else sample.cpu,
            "mem": None if sample.mem == -1 else sample.mem,
            "recv": None if sample.net_recv_rate == -1 else sample.net_recv_rate,
            "sent": None if sample.net_sent_rate == -1 else sample.net_sent_rate,
        }
    await hub.broadcast(message)
    for alert in created:
        document = alert_out(alert, host)
        telemetry.alerts_opened_total[alert.severity] += 1
        notify(document)
        await hub.broadcast({"type": "alert", "host_id": host.id, "alert": document})
    if events:
        name = host.display_name or host.hostname
        await hub.broadcast({
            "type": "events", "host_id": host.id, "count": len(events),
            "items": [event_out(event, name) for event in events[-LIVE_EVENTS_PER_REPORT:]],
        })

    telemetry.duplicate_events_total += duplicates
    return {"status": "ok", "server_time": datetime.now().astimezone().isoformat(), "duplicates": duplicates}

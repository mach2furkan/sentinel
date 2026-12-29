from typing import Any

from . import automation
from .config import get_settings
from .models import Alert, AlertNote, AuditEntry, Event, Host, Mute, User, utcnow
from .rules import mitre_for


def host_status(host: Host) -> str:
    if host.last_seen is None:
        return "offline"
    age = (utcnow() - host.last_seen).total_seconds()
    return "online" if age <= get_settings().offline_after_seconds else "offline"


def in_maintenance(host: Host) -> bool:
    return host.maintenance_until is not None and host.maintenance_until > utcnow()


def host_summary(host: Host, open_alerts: int = 0) -> dict[str, Any]:
    metrics = host.last_metrics or {}
    disks = metrics.get("disks") or []
    return {
        "id": host.id,
        "hostname": host.hostname,
        "display_name": host.display_name or host.hostname,
        "description": host.description,
        "os_name": host.os_name,
        "os_version": host.os_version,
        "ip_address": host.ip_address,
        "agent_version": host.agent_version,
        "status": host_status(host),
        "last_seen": host.last_seen,
        "enrolled_at": host.enrolled_at,
        "risk_score": host.risk_score,
        "open_alerts": open_alerts,
        "cpu": metrics.get("cpu_percent"),
        "mem": metrics.get("mem_percent"),
        "disk": max((d.get("percent") or 0 for d in disks), default=None),
        "maintenance_until": host.maintenance_until if in_maintenance(host) else None,
        # End of the weekly plan whose window is open (see automation.py); it is ended by editing the plan.
        "planned_until": automation.cached_planned_until(host.id),
    }


def host_detail(host: Host, open_alerts: int = 0) -> dict[str, Any]:
    return {
        **host_summary(host, open_alerts),
        "arch": host.arch,
        "cpu_model": host.cpu_model,
        "cpu_cores": host.cpu_cores,
        "memory_total": host.memory_total,
        "metrics": host.last_metrics,
        "maintenance_reason": host.maintenance_reason if in_maintenance(host) else None,
        "maintenance_by": host.maintenance_by if in_maintenance(host) else None,
    }


def alert_out(alert: Alert, host: Host | None = None) -> dict[str, Any]:
    return {
        "id": alert.id,
        "host_id": alert.host_id,
        "hostname": (host.display_name or host.hostname) if host else None,
        "rule_key": alert.rule_key,
        "category": alert.category,
        "severity": alert.severity,
        "title": alert.title,
        "description": alert.description,
        "details": alert.details,
        "mitre": mitre_for(alert.rule_key),
        "status": alert.status,
        "count": alert.count,
        "first_seen": alert.first_seen,
        "last_seen": alert.last_seen,
        "acknowledged_by": alert.acknowledged_by,
        "acknowledged_at": alert.acknowledged_at,
        "resolved_at": alert.resolved_at,
        "resolved_by": alert.resolved_by,
        "assigned_to": alert.assigned_to,
        "resolution": alert.resolution,
        "escalated_at": alert.escalated_at,
    }


def note_out(note: AlertNote) -> dict[str, Any]:
    return {"id": note.id, "ts": note.ts, "username": note.username, "text": note.text}


def event_out(event: Event, hostname: str | None = None) -> dict[str, Any]:
    return {
        "id": event.id,
        "host_id": event.host_id,
        "hostname": hostname,
        "ts": event.ts,
        "category": event.category,
        "severity": event.severity,
        "message": event.message,
        "details": event.details,
    }


def user_out(user: User) -> dict[str, Any]:
    return {
        "id": user.id,
        "username": user.username,
        "full_name": user.full_name,
        "role": user.role,
        "created_at": user.created_at,
        "last_login": user.last_login,
    }


def mute_out(mute: Mute, hostname: str | None = None) -> dict[str, Any]:
    return {
        "id": mute.id,
        "host_id": mute.host_id,
        "hostname": hostname,
        "rule_prefix": mute.rule_prefix,
        "until": mute.until,
        "reason": mute.reason,
        "created_by": mute.created_by,
        "created_at": mute.created_at,
    }


def audit_out(entry: AuditEntry) -> dict[str, Any]:
    return {
        "id": entry.id,
        "ts": entry.ts,
        "username": entry.username,
        "action": entry.action,
        "target": entry.target,
        "details": entry.details,
        "address": entry.address,
    }

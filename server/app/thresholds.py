import math
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from .models import Setting

KEY = "thresholds"

DEFAULTS: dict[str, Any] = {
    "cpu_percent": 90,
    "memory_percent": 90,
    "disk_percent": 90,
    "temperature_c": 85,
    "gpu_temperature_c": 90,
    "swap_percent": 80,
    "battery_percent": 15,
    "uptime_days": 60,
    "sustained_samples": 3,
    "zscore": 3.0,
    "baseline_min_samples": 60,
    "connection_count": 500,
    "scan_hosts": 20,
    "sweep_ports": 15,
    "integrity_burst": 10,
    "chain_tactics": 3,
    "outbreak_hosts": 3,
    "definitions_age_days": 7,
    "update_age_days": 45,
    "failed_logins": 8,
    "failed_login_window_minutes": 10,
    "failed_logins_slow": 10,
    "failed_login_slow_window_minutes": 60,
    "distributed_login_hosts": 3,
    "distributed_login_attempts": 6,
    "success_after_failures": 5,
    "session_learning_hours": 72,
    "session_spread_hosts": 3,
    "software_wave_hosts": 3,
    "software_wave_hours": 24,
    "trend_horizon_minutes": 60,
    "trend_min_r2": 0.8,
    "disk_forecast_hours": 24,
    "clock_skew_seconds": 300,
    "suspicious_ports": [23, 1337, 4444, 5554, 6667, 9001, 31337],
    "risky_listening_ports": [21, 23, 3389, 5900],
    "mining_ports": [3333, 5555, 7777, 14444, 45700],
    "blocked_addresses": [],
    "remote_access_tools": [
        "ammyy",
        "anydesk",
        "atera",
        "logmein",
        "ngrok",
        "rustdesk",
        "screenconnect",
        "splashtop",
        "teamviewer",
    ],
    "suspicious_processes": [
        "mimikatz",
        "lazagne",
        "meterpreter",
        "xmrig",
        "ncat",
        "netcat",
        "nc.exe",
        "psexec",
        "procdump",
        "keylogger",
    ],
    "sensitive_commands": [
        "/etc/shadow",
        "/etc/sudoers",
        "authorized_keys",
        "auditctl",
        "chmod +s",
        "chmod 777",
        "chmod u+s",
        "history -c",
        "insmod",
        "iptables -f",
        "nc -e",
        "passwd",
        "setenforce 0",
        "ufw disable",
        "useradd",
        "userdel",
        "usermod",
        "visudo",
    ],
}

_cache: dict[str, Any] | None = None


async def get_thresholds(db: AsyncSession) -> dict[str, Any]:
    global _cache
    if _cache is None:
        row = await db.scalar(select(Setting).where(Setting.key == KEY))
        _cache = {**DEFAULTS, **(row.value if row else {})}
    return _cache


def validate(values: dict[str, Any]) -> dict[str, Any]:
    """Keep only known keys and coerce them to the type of the default."""
    clean: dict[str, Any] = {}
    for key, default in DEFAULTS.items():
        if key not in values:
            continue
        value = values[key]
        if isinstance(default, list):
            if not isinstance(value, list):
                raise ValueError(f"{key}: liste bekleniyor")
            if default and isinstance(default[0], int):
                clean[key] = sorted({int(v) for v in value if 0 < int(v) < 65536})
            else:
                clean[key] = sorted({str(v).strip().lower() for v in value if str(v).strip()})
        else:
            number = float(value)
            if not math.isfinite(number) or number <= 0:
                raise ValueError(f"{key}: pozitif bir değer olmalı")
            clean[key] = number if isinstance(default, float) else int(number)
    return clean


async def save_thresholds(db: AsyncSession, values: dict[str, Any]) -> dict[str, Any]:
    global _cache
    merged = {**DEFAULTS, **validate(values)}
    stmt = insert(Setting).values(key=KEY, value=merged)
    await db.execute(stmt.on_conflict_do_update(index_elements=[Setting.key], set_={"value": merged}))
    await db.commit()
    _cache = merged
    return merged

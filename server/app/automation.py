"""What operators teach the server: their own rules, indicators, threshold profiles and maintenance plans.

All of it is consulted on every report, so it is read from the database once and kept in memory until
something changes. The functions that decide take plain values and are tested without a database.
"""

import ipaddress
import re
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from . import clock, sanitize, workbench
from .automation_models import CustomRule, Indicator, MaintenancePlan, ThresholdProfile
from .detection import Finding
from .models import Event, Host, ProcessSample, Snapshot, utcnow
from .workbench_models import HostTag

INDICATOR_KINDS = ("ip", "process", "user", "sha256")
# Thresholds a profile may replace: limits that differ with the job of a computer. Lists of names and
# ports and the correlation rules, which look at several hosts together, stay the same everywhere.
PROFILE_KEYS = (
    "cpu_percent", "memory_percent", "disk_percent", "swap_percent", "temperature_c", "gpu_temperature_c",
    "battery_percent", "uptime_days", "connection_count", "failed_logins", "failed_logins_slow",
    "definitions_age_days", "update_age_days",
)
ADDRESS_KEYS = ("address", "origin", "ip")
SCAN_GROUPS = 20_000
PREVIEW_EVENTS = 20_000


@dataclass(frozen=True)
class RuleView:
    id: int
    name: str
    description: str
    severity: str
    category: str
    contains: str
    username: str
    tag: str
    threshold: int
    window_minutes: int


@dataclass(frozen=True)
class IndicatorView:
    id: int
    kind: str
    value: str
    severity: str
    note: str
    expires_at: datetime | None


@dataclass(frozen=True)
class PlanView:
    id: int
    name: str
    tag: str
    days: tuple[int, ...]
    start_minute: int
    duration_minutes: int
    utc_offset: int


@dataclass(frozen=True)
class State:
    tags: dict[str, frozenset[str]]
    profiles: tuple[tuple[str, dict[str, Any]], ...]
    plans: tuple[PlanView, ...]
    rules: tuple[RuleView, ...]
    indicators: tuple[IndicatorView, ...]

    def tags_of(self, host_id: str) -> frozenset[str]:
        return self.tags.get(host_id, frozenset())


_state: State | None = None
# Raised by every change, so that a read that was under way while something changed is not kept.
_generation = 0


def invalidate() -> None:
    global _state, _generation
    _state = None
    _generation += 1


def rule_view(rule: Any) -> RuleView:
    return RuleView(
        rule.id or 0, rule.name, rule.description, rule.severity, rule.category, rule.contains, rule.username,
        rule.tag, rule.threshold, rule.window_minutes,
    )


async def load(db: AsyncSession) -> State:
    global _state
    if _state is not None:
        return _state
    started = _generation
    tags: dict[str, set[str]] = {}
    for host_id, tag in await db.execute(select(HostTag.host_id, HostTag.tag)):
        tags.setdefault(host_id, set()).add(tag)
    profiles = await db.scalars(select(ThresholdProfile).order_by(ThresholdProfile.tag))
    plans = await db.scalars(select(MaintenancePlan).where(MaintenancePlan.enabled).order_by(MaintenancePlan.id))
    rules = await db.scalars(select(CustomRule).where(CustomRule.enabled).order_by(CustomRule.id))
    indicators = await db.scalars(select(Indicator).order_by(Indicator.id))
    found = State(
        tags={host_id: frozenset(names) for host_id, names in tags.items()},
        profiles=tuple((profile.tag, dict(profile.overrides)) for profile in profiles),
        plans=tuple(plan_view(plan) for plan in plans),
        rules=tuple(rule_view(rule) for rule in rules),
        indicators=tuple(
            IndicatorView(item.id, item.kind, item.value, item.severity, item.note, item.expires_at) for item in indicators
        ),
    )
    if started == _generation:
        _state = found
    return found


# Threshold profiles ---------------------------------------------------------------


def apply_profiles(
    thresholds: dict[str, Any], profiles: tuple[tuple[str, dict[str, Any]], ...], tags: frozenset[str]
) -> dict[str, Any]:
    """The thresholds of a host. When several of its tags set the same value, the first tag by name decides."""
    overrides: dict[str, Any] = {}
    for tag, values in profiles:
        if tag in tags:
            overrides = {**values, **overrides}
    return {**thresholds, **overrides} if overrides else thresholds


async def host_thresholds(db: AsyncSession, host_id: str, thresholds: dict[str, Any]) -> dict[str, Any]:
    state = await load(db)
    return apply_profiles(thresholds, state.profiles, state.tags_of(host_id))


async def limits_by_host(db: AsyncSession, thresholds: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The thresholds of every host that differs from the general ones."""
    state = await load(db)
    if not state.profiles:
        return {}
    found = {host_id: apply_profiles(thresholds, state.profiles, tags) for host_id, tags in state.tags.items()}
    return {host_id: limits for host_id, limits in found.items() if limits is not thresholds}


# Maintenance plans ------------------------------------------------------------------


def plan_view(plan: Any) -> PlanView:
    return PlanView(
        plan.id or 0, plan.name, plan.tag, tuple(plan.days), plan.start_minute, plan.duration_minutes, plan.utc_offset,
    )


def plan_window(plan: PlanView, now: datetime) -> tuple[datetime, datetime] | None:
    """The window of a plan that is open at a moment. A window can run past midnight into the next day."""
    today = clock.midnight(now, plan.utc_offset)
    for midnight in (today, today - timedelta(days=1)):
        # In UTC from here on, so that a window keeps its length in the night the clocks change.
        start = clock.utc(midnight + timedelta(minutes=plan.start_minute))
        end = start + timedelta(minutes=plan.duration_minutes)
        if midnight.isoweekday() in plan.days and start <= now < end:
            return start, end
    return None


def next_window(plan: PlanView, now: datetime) -> datetime | None:
    today = clock.midnight(now, plan.utc_offset)
    for ahead in range(8):
        midnight = today + timedelta(days=ahead)
        start = midnight + timedelta(minutes=plan.start_minute)
        if midnight.isoweekday() in plan.days and start > now:
            return start
    return None


def planned_until(state: State, host_id: str, now: datetime) -> datetime | None:
    """The end of the planned window a host is in, the latest one when several are open."""
    tags = state.tags_of(host_id)
    ends = [
        window[1] for plan in state.plans if (not plan.tag or plan.tag in tags)
        for window in [plan_window(plan, now)] if window
    ]
    return max(ends, default=None)


async def in_planned_maintenance(db: AsyncSession, host_id: str) -> bool:
    state = await load(db)
    return bool(state.plans) and planned_until(state, host_id, utcnow()) is not None


def cached_planned_until(host_id: str) -> datetime | None:
    """For serializers, which have no database at hand: the answer from memory, None when nothing is loaded."""
    return planned_until(_state, host_id, utcnow()) if _state is not None and _state.plans else None


# Custom rules -------------------------------------------------------------------------


def _like(value: str) -> str:
    return "%" + value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def rule_conditions(rule: RuleView) -> list[Any]:
    """The conditions of a rule as a query. The same ones serve the live check and the trial on past events."""
    # Alerts are written as events too; a rule that matched them would feed itself.
    conditions: list[Any] = [Event.category != "alert"]
    if rule.category:
        conditions.append(Event.category == rule.category)
    if rule.contains:
        conditions.append(Event.message.ilike(_like(rule.contains), escape="\\"))
    if rule.username:
        name = func.lower(Event.details["user"].astext)
        wanted = rule.username.lower()
        conditions.append(or_(name == wanted, name.like(_like("\\" + wanted)[0:-1], escape="\\")))
    return conditions


def custom_finding(rule: RuleView, count: int, message: str) -> Finding:
    if rule.threshold > 1:
        text = f"Son {rule.window_minutes} dakikada koşullara uyan {count} olay kaydedildi (eşik {rule.threshold}). Son kayıt: {message}"
    else:
        text = message
    return Finding(
        f"evt.custom:{rule.id}", "custom", rule.severity, rule.name, text[:2000],
        {"rule_name": rule.name, "count": count, "threshold": rule.threshold, "window_minutes": rule.window_minutes},
    )


async def custom_findings(db: AsyncSession, host_id: str, events: list[Event]) -> list[Finding]:
    """The rules the events of this report satisfy, alone or together with the ones before them."""
    state = await load(db)
    rules = [rule for rule in state.rules if not rule.tag or rule.tag in state.tags_of(host_id)]
    if not rules or not events:
        return []
    await db.flush()
    ids = [event.id for event in events]
    findings = []
    for rule in rules:
        conditions = rule_conditions(rule)
        latest = (await db.execute(
            select(Event.ts, Event.message).where(Event.id.in_(ids), *conditions).order_by(Event.ts.desc(), Event.id.desc()).limit(1)
        )).first()
        if latest is None:
            continue
        # Counted back from the event itself: records delivered late are judged by when they happened.
        count = await db.scalar(select(func.count()).select_from(Event).where(
            Event.host_id == host_id, Event.ts > latest.ts - timedelta(minutes=rule.window_minutes),
            Event.ts <= latest.ts, *conditions,
        )) or 0
        if count >= rule.threshold:
            findings.append(custom_finding(rule, count, latest.message))
    return findings


def episodes(stamps: list[datetime], threshold: int, window: timedelta) -> int:
    """How many times a rule would have fired on one host, given the times of the matching events in order."""
    recent: deque[datetime] = deque()
    fired = 0
    active = False
    for stamp in stamps:
        while recent and recent[0] <= stamp - window:
            recent.popleft()
        if not recent or len(recent) < threshold - 1:
            active = False
        recent.append(stamp)
        if len(recent) >= threshold and not active:
            fired += 1
            active = True
    return fired


async def preview(db: AsyncSession, rule: RuleView, days: int) -> dict[str, Any]:
    """What a rule would have found in the stored events. Nothing is opened or changed."""
    state = await load(db)
    conditions = [Event.ts >= utcnow() - timedelta(days=days), *rule_conditions(rule)]
    if rule.tag:
        conditions.append(Event.host_id.in_([host_id for host_id, tags in state.tags.items() if rule.tag in tags]))
    name = func.coalesce(func.nullif(Host.display_name, ""), Host.hostname)
    rows = (await db.execute(
        select(Event.host_id, name, Event.ts, Event.message).join(Host, Host.id == Event.host_id)
        .where(*conditions).order_by(Event.ts.desc(), Event.id.desc()).limit(PREVIEW_EVENTS + 1)
    )).all()
    truncated = len(rows) > PREVIEW_EVENTS
    rows = rows[:PREVIEW_EVENTS]
    hosts: dict[str, dict[str, Any]] = {}
    for host_id, hostname, ts, _ in rows:
        hosts.setdefault(host_id, {"host_id": host_id, "name": hostname, "stamps": []})["stamps"].append(ts)
    window = timedelta(minutes=rule.window_minutes)
    result = [
        {"host_id": item["host_id"], "name": item["name"], "events": len(item["stamps"]),
         "alerts": episodes(sorted(item["stamps"]), rule.threshold, window)}
        for item in hosts.values()
    ]
    result.sort(key=lambda item: (-item["alerts"], -item["events"], item["name"].lower()))
    return {
        "days": days, "events": len(rows), "alerts": sum(item["alerts"] for item in result), "hosts": result[:50],
        "truncated": truncated,
        "samples": [{"ts": ts, "hostname": hostname, "message": message} for _, hostname, ts, message in rows[:5]],
    }


# Indicators ------------------------------------------------------------------------------


def _program(value: Any) -> str:
    """A program name for comparison: without directory, letter case and the Windows extension."""
    return re.split(r"[\\/]", str(value or "").strip().lower())[-1].removesuffix(".exe")


def normalize_indicator(kind: str, value: str) -> str:
    """The form an indicator is stored and compared in. ValueError explains what is wrong with it."""
    value = value.strip()
    if kind == "ip":
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise ValueError("geçerli bir IP adresi veya ağ değil") from None
        if network.num_addresses == 1:
            return str(workbench.normalize_address(str(network.network_address)))
        if network.prefixlen < (8 if network.version == 4 else 16):
            raise ValueError("ağ çok geniş")
        return str(network)
    if kind == "sha256":
        if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
            raise ValueError("SHA-256 özeti 64 onaltılık karakter olmalı")
        return value.lower()
    if kind == "process":
        name = _program(value)
        if not 2 <= len(name) <= 128:
            raise ValueError("süreç adı 2 ile 128 karakter arasında olmalı")
        return name
    if kind == "user":
        if not 2 <= len(value) <= 128:
            raise ValueError("hesap adı 2 ile 128 karakter arasında olmalı")
        return value.lower()
    raise ValueError("bilinmeyen gösterge türü")


KIND_ALIASES = {
    "ip": "ip", "adres": "ip", "process": "process", "surec": "process", "süreç": "process",
    "user": "user", "hesap": "user", "sha256": "sha256", "ozet": "sha256", "özet": "sha256",
}


def parse_indicators(source: str) -> tuple[list[tuple[str, str, str]], list[dict[str, Any]]]:
    """(kind, value, note) of every line, and the lines that could not be read with the reason.

    A line is a value, optionally followed by a comma and a note. Addresses and digests are recognized
    by their form; a process or an account is written with its kind in front: "süreç: mimikatz".
    """
    items: dict[tuple[str, str], str] = {}
    rejected: list[dict[str, Any]] = []
    for number, raw in enumerate(source.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        body, _, note = line.partition(",")
        body = body.strip()
        prefix, colon, rest = body.partition(":")
        kind = KIND_ALIASES.get(prefix.strip().lower()) if colon else None
        value = rest if kind else body
        if kind is None:
            kind = "sha256" if re.fullmatch(r"[0-9a-fA-F]{64}", body) else "ip"
        try:
            items.setdefault((kind, normalize_indicator(kind, value)), note.strip()[:500])
        except ValueError as exc:
            rejected.append({"line": number, "text": line[:120], "reason": str(exc)})
    return [(kind, value, note) for (kind, value), note in items.items()], rejected


class Matcher:
    """The indicators that are in force, arranged for looking values up."""

    def __init__(self, indicators: tuple[IndicatorView, ...], now: datetime) -> None:
        self.addresses: dict[str, IndicatorView] = {}
        self.networks: list[tuple[Any, IndicatorView]] = []
        self.others: dict[tuple[str, str], IndicatorView] = {}
        for item in indicators:
            if item.expires_at is not None and item.expires_at <= now:
                continue
            if item.kind != "ip":
                self.others[item.kind, item.value] = item
            elif "/" in item.value:
                self.networks.append((ipaddress.ip_network(item.value), item))
            else:
                self.addresses[item.value] = item

    def __bool__(self) -> bool:
        return bool(self.addresses or self.networks or self.others)

    def address(self, value: Any) -> IndicatorView | None:
        if not value or not (self.addresses or self.networks):
            return None
        address = workbench.normalize_address(str(value))
        if address is None:
            return None
        if address in self.addresses:
            return self.addresses[address]
        parsed = ipaddress.ip_address(address)
        return next((item for network, item in self.networks if parsed.version == network.version and parsed in network), None)

    def process(self, name: Any) -> IndicatorView | None:
        return self.others.get(("process", _program(name)))

    def user(self, name: Any) -> IndicatorView | None:
        full = str(name or "").strip().lower()
        return self.others.get(("user", full)) or self.others.get(("user", full.rsplit("\\", 1)[-1]))

    def digest(self, value: Any) -> IndicatorView | None:
        return self.others.get(("sha256", str(value or "").lower()))


def _finding(prefix: str, item: IndicatorView, title: str, text: str, details: dict[str, Any]) -> Finding:
    if item.note:
        text += f" Gösterge notu: {item.note}"
    return Finding(f"{prefix}:{item.value}", "security", item.severity, title, text, {"indicator": item.value, **details})


def _grouped(pairs: list[tuple[IndicatorView | None, dict[str, Any]]]) -> list[tuple[IndicatorView, dict[str, Any], int]]:
    """Every indicator that was met, with the first record that met it and how many did."""
    found: dict[int, tuple[IndicatorView, dict[str, Any], int]] = {}
    for item, record in pairs:
        if item is not None:
            _, first, count = found.get(item.id, (item, record, 0))
            found[item.id] = (item, first, count + 1)
    return list(found.values())


def connection_matches(matcher: Matcher, connections: list[dict[str, Any]]) -> list[Finding]:
    return [
        _finding("ioc.ip", item, "Gösterge listesindeki adrese bağlantı",
                 f"{conn.get('process') or 'Bir süreç'}, gösterge listesindeki {item.value} ile eşleşen "
                 f"{conn.get('remote_ip')} adresine bağlı.",
                 {"remote_ip": conn.get("remote_ip"), "remote_port": conn.get("remote_port"),
                  "process": conn.get("process"), "pid": conn.get("pid"), "count": count})
        for item, conn, count in _grouped([(matcher.address(conn.get("remote_ip")), conn) for conn in connections])
    ]


def process_matches(matcher: Matcher, processes: list[dict[str, Any]]) -> list[Finding]:
    return [
        _finding("ioc.process", item, f"Gösterge listesindeki süreç: {process.get('name')}",
                 f"Gösterge listesindeki {item.value} adıyla eşleşen bir süreç çalışıyor.",
                 {"name": process.get("name"), "pid": process.get("pid"), "exe": process.get("exe"),
                  "user": process.get("user"), "count": count})
        for item, process, count in _grouped([(matcher.process(entry.get("name")), entry) for entry in processes])
    ]


def session_matches(matcher: Matcher, sessions: list[dict[str, Any]]) -> list[Finding]:
    users = _grouped([(matcher.user(session.get("user")), session) for session in sessions])
    origins = _grouped([(matcher.address(session.get("origin")), session) for session in sessions])
    return [
        _finding("ioc.user", item, f"Gösterge listesindeki hesap oturum açtı: {session.get('user')}",
                 f"{session.get('user')} hesabının bu bilgisayarda açık oturumu var.",
                 {"user": session.get("user"), "origin": session.get("origin"), "count": count})
        for item, session, count in users
    ] + [
        _finding("ioc.origin", item, "Gösterge listesindeki adresten oturum",
                 f"{session.get('user')} hesabı {session.get('origin')} adresinden oturum açtı.",
                 {"user": session.get("user"), "origin": session.get("origin"), "count": count})
        for item, session, count in origins
    ]


def event_matches(matcher: Matcher, events: list[tuple[str, dict[str, Any]]]) -> list[Finding]:
    """Findings for (message, details) of the events of a report."""
    pairs: dict[str, list[tuple[IndicatorView | None, dict[str, Any]]]] = {"ip": [], "user": [], "sha256": []}
    for message, details in events:
        record = {"message": message, **details}
        pairs["ip"].append((next((hit for key in ADDRESS_KEYS if (hit := matcher.address(details.get(key)))), None), record))
        pairs["user"].append((matcher.user(details.get("user")), record))
        pairs["sha256"].append((matcher.digest(details.get("new_sha256")), record))
    titles = {
        "ip": "Olay kaydında gösterge listesindeki adres", "user": "Olay kaydında gösterge listesindeki hesap",
        "sha256": "Gösterge listesindeki dosya özeti",
    }
    return [
        _finding(f"evt.ioc.{kind}", item, titles[kind], record["message"],
                 {**{key: record.get(key) for key in ("user", "address", "path", "kind") if record.get(key)}, "count": count})
        for kind, found in pairs.items() for item, record, count in _grouped(found)
    ]


async def matcher_for(db: AsyncSession) -> Matcher:
    return Matcher((await load(db)).indicators, utcnow())


async def scan(db: AsyncSession, days: int) -> dict[str, Any]:
    """Look for the indicators in what is already stored: the last state of every host and the kept history."""
    matcher = await matcher_for(db)
    since = utcnow() - timedelta(days=days)
    name = func.coalesce(func.nullif(Host.display_name, ""), Host.hostname)
    hits: dict[tuple[int, str, str], dict[str, Any]] = {}
    truncated = False

    def note(item: IndicatorView | None, source: str, host_id: str, hostname: str, count: int, last: datetime, value: Any) -> None:
        if item is None:
            return
        hit = hits.setdefault((item.id, host_id, source), {
            "indicator_id": item.id, "kind": item.kind, "indicator": item.value, "severity": item.severity,
            "host_id": host_id, "name": hostname, "source": source, "count": 0, "last": last, "value": str(value),
        })
        hit["count"] += count
        if last >= hit["last"]:
            hit["last"], hit["value"] = last, str(value)

    if matcher:
        rows = await db.execute(
            select(Snapshot.host_id, name, Snapshot.kind, Snapshot.ts, Snapshot.payload).join(Host, Host.id == Snapshot.host_id)
            .where(Snapshot.kind.in_(("processes", "connections", "sessions")))
        )
        for host_id, hostname, kind, ts, payload in rows:
            if kind == "connections":
                for conn in sanitize.records(sanitize.mapping(payload).get("connections")):
                    note(matcher.address(conn.get("remote_ip")), "connection", host_id, hostname, 1, ts, conn.get("remote_ip"))
            for entry in sanitize.records(payload):
                if kind == "processes":
                    note(matcher.process(entry.get("name")), "process", host_id, hostname, 1, ts, entry.get("name"))
                else:
                    note(matcher.user(entry.get("user")), "session", host_id, hostname, 1, ts, entry.get("user"))
                    note(matcher.address(entry.get("origin")), "session", host_id, hostname, 1, ts, entry.get("origin"))

        history = (await db.execute(
            select(ProcessSample.host_id, name, ProcessSample.name, func.count(), func.max(ProcessSample.ts))
            .join(Host, Host.id == ProcessSample.host_id).where(ProcessSample.ts >= since)
            .group_by(ProcessSample.host_id, name, ProcessSample.name).limit(SCAN_GROUPS + 1)
        )).all()
        truncated |= len(history) > SCAN_GROUPS
        for host_id, hostname, process, count, last in history[:SCAN_GROUPS]:
            note(matcher.process(process), "history", host_id, hostname, count, last, process)

        lookups = {**dict.fromkeys(ADDRESS_KEYS, matcher.address), "user": matcher.user, "new_sha256": matcher.digest}
        for key, lookup in lookups.items():
            value = Event.details[key].astext
            groups = (await db.execute(
                select(Event.host_id, name, value, func.count(), func.max(Event.ts)).join(Host, Host.id == Event.host_id)
                .where(Event.ts >= since, Event.category != "alert", value.is_not(None), value != "")
                .group_by(Event.host_id, name, value).order_by(func.max(Event.ts).desc()).limit(SCAN_GROUPS + 1)
            )).all()
            truncated |= len(groups) > SCAN_GROUPS
            for host_id, hostname, found, count, last in groups[:SCAN_GROUPS]:
                note(lookup(found), "event", host_id, hostname, count, last, found)

    result = sorted(hits.values(), key=lambda hit: hit["last"], reverse=True)
    return {
        "days": days, "indicators": len(matcher.addresses) + len(matcher.networks) + len(matcher.others),
        "matched": len({hit["indicator_id"] for hit in result}), "hosts": len({hit["host_id"] for hit in result}),
        "hits": result[:500], "truncated": truncated or len(result) > 500,
    }

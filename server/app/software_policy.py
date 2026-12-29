"""Rules about installed programs: which ones must not be there and which version is the oldest allowed.

The rules are checked when an agent reports its programs, and on the whole fleet when a rule changes.
A violation is a state alert: it closes by itself once the program is removed or updated.
"""

import fnmatch
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from . import mutes
from .alerting import open_cases
from .automation_models import SoftwareRule
from .detection import Finding, apply_findings
from .models import Alert, Host, Snapshot

KINDS = {"forbidden": "Yasak program", "minimum": "En düşük sürüm"}
MAX_RULES = 200
PREFIX = "software."
SHOWN_PROGRAMS = 20
# Words that mark a version as earlier than the same number without them.
BEFORE_RELEASE = {"dev": -4, "alpha": -3, "beta": -2, "pre": -1, "preview": -1, "rc": -1}


def version_key(value: str) -> tuple[int, ...]:
    """The parts of a version for comparing: 1.10 is after 1.9, 1.2-rc1 before 1.2 and 1.1.1b after 1.1.1a.

    Words that say nothing about the order (a distribution or build name) are left out. A version
    without any number gives an empty key: it cannot be compared.
    """
    # Debian writes an epoch in front of a colon; it is not part of the version people know.
    text = re.sub(r"^\d+:", "", value.strip().lower())
    # "v1.2" is 1.2, and a commit identifier after a plus sign carries no order.
    text = re.sub(r"^v(?=\d)", "", text).split("+", 1)[0]
    parts: list[int] = []
    for token in re.findall(r"\d+|[a-z]+", text, flags=re.ASCII):
        if token.isdigit():
            parts.append(int(token[:18]))
        elif token in BEFORE_RELEASE:
            parts.append(BEFORE_RELEASE[token])
        elif len(token) == 1 and parts:
            parts.append(ord(token) - 96)
    if not any(character.isdigit() for character in text):
        return ()
    while parts and parts[-1] == 0:
        parts.pop()
    return tuple(parts) or (0,)


def is_older(version: str, minimum: str) -> bool | None:
    """Whether a version is below the minimum; None when one of the two cannot be compared."""
    first, second = version_key(version), version_key(minimum)
    if not first or not second:
        return None
    length = max(len(first), len(second))
    return first + (0,) * (length - len(first)) < second + (0,) * (length - len(second))


@dataclass(frozen=True)
class RuleView:
    id: int
    kind: str
    pattern: str
    minimum: str
    severity: str
    note: str


def rule_view(rule: Any) -> RuleView:
    return RuleView(rule.id or 0, rule.kind, rule.pattern, rule.minimum, rule.severity, rule.note)


def violations(rule: RuleView, programs: Iterable[dict[str, Any]]) -> list[dict[str, str]]:
    """The programs that break a rule. The name is compared as a whole; * stands for any text."""
    # Only the star is special: square brackets do occur in the names of programs.
    pattern = rule.pattern.lower().replace("[", "[[]").replace("?", "[?]")
    found = []
    for item in programs:
        name, version = str(item.get("name") or ""), str(item.get("version") or "")
        if not fnmatch.fnmatchcase(name.lower(), pattern):
            continue
        if rule.kind == "forbidden" or is_older(version, rule.minimum):
            found.append({"name": name, "version": version})
    return found


def findings(rules: Iterable[RuleView], programs: list[dict[str, Any]]) -> list[Finding]:
    found = []
    for rule in rules:
        broken = violations(rule, programs)
        if not broken:
            continue
        names = ", ".join(f"{item['name']} {item['version']}".strip() for item in broken[:SHOWN_PROGRAMS])
        if len(broken) > SHOWN_PROGRAMS:
            names += f" ve {len(broken) - SHOWN_PROGRAMS} program daha"
        forbidden = rule.kind == "forbidden"
        title = f"Yasak program kurulu: {broken[0]['name']}" if forbidden else f"Sürümü eski program: {broken[0]['name']}"
        text = f"Kurulu olmaması gereken program bulundu: {names}." if forbidden else (
            f"En düşük sürüm {rule.minimum}; kurulu olan: {names}.")
        found.append(Finding(
            f"{PREFIX}{'forbidden' if forbidden else 'outdated'}:{rule.id}", "security", rule.severity, title,
            f"{text} {rule.note}".strip(),
            {"policy": rule.pattern, "minimum": rule.minimum or None, "programs": broken[:SHOWN_PROGRAMS], "total": len(broken)},
        ))
    return found


async def active_rules(db: AsyncSession) -> list[RuleView]:
    return [rule_view(rule) for rule in await db.scalars(
        select(SoftwareRule).where(SoftwareRule.enabled).order_by(SoftwareRule.id)
    )]


async def apply_to_fleet(db: AsyncSession) -> list[tuple[Host, Alert]]:
    """Check the stored program lists again after a rule changed. Returns the alerts that were opened.

    Each host is locked and committed on its own, like a report of its agent, so the two never mix.
    """
    rules = await active_rules(db)
    opened: list[tuple[Host, Alert]] = []
    for host_id in list(await db.scalars(select(Snapshot.host_id).where(Snapshot.kind == "software"))):
        host = await db.scalar(
            select(Host).where(Host.id == host_id).with_for_update().execution_options(populate_existing=True)
        )
        programs = await db.scalar(select(Snapshot.payload).where(Snapshot.host_id == host_id, Snapshot.kind == "software"))
        if host is None or programs is None:
            await db.commit()
            continue
        found = await mutes.drop_muted(db, host.id, findings(rules, list(programs)))
        created, _ = await apply_findings(db, host, found, [PREFIX])
        await open_cases(db, host, created)
        await db.commit()
        opened += [(host, alert) for alert in created]
    return opened

"""Record of what operators did in the panel: who changed what, when and from where.

The entries form a hash chain. Each entry stores the SHA-256 digest of its own content together with
the digest of the entry before it. Changing or removing an entry therefore breaks every digest that
follows, and a check that recomputes the chain (verify) finds the first entry that no longer fits.

What this gives and what it does not. Someone with write access to the table who alters an entry, or
deletes one from the middle, is detected, unless they also recompute every later digest. The chain uses
no secret, so a person who can rewrite the whole table can produce a consistent chain again; and
removing entries from the end leaves a shorter chain that is still consistent. Both are closed only by
keeping the newest digest somewhere the database administrator cannot write to. That is what a seal
is: the position and digest of the last entry, downloaded as a file. Comparing the log with an earlier
seal (verify_seal) shows whether the entries up to that point are still the same ones.
"""

import hashlib
import json
from typing import Any

from fastapi import Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import AuditEntry, utcnow

# Key of the transaction level advisory lock that puts the writers of the chain in a single line.
CHAIN_LOCK = 0x53454E54  # "SENT"
VERIFY_BATCH = 1000


def client_address(request: Request | None) -> str:
    return request.client.host if request and request.client else ""


def _canonical(value: Any) -> Any:
    """The same value before it is stored and after it is read back.

    PostgreSQL keeps JSON numbers as decimals: a float without a fraction can come back as an integer
    of the same value. Writing such floats as integers on both sides makes the two forms equal.
    """
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, dict):
        return {str(key): _canonical(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_canonical(item) for item in value]
    return value


def digest(entry: AuditEntry) -> str:
    """SHA-256 over the previous digest and the content of the entry, in a fixed textual form."""
    content = json.dumps(
        [
            entry.prev_hash or "", entry.ts.isoformat(), entry.username, entry.action, entry.target,
            _canonical(entry.details), entry.address,
        ],
        ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str,
    )
    return hashlib.sha256(content.encode()).hexdigest()


async def record(
    db: AsyncSession, username: str, action: str, target: str = "",
    details: dict[str, Any] | None = None, request: Request | None = None,
) -> None:
    """Appends an entry to the chain. It is stored with the change it describes, in the same transaction.

    The lock is held until that transaction ends, so no other entry can take the same predecessor.
    """
    await db.execute(select(func.pg_advisory_xact_lock(CHAIN_LOCK)))
    previous = await db.scalar(select(AuditEntry.hash).order_by(AuditEntry.id.desc()).limit(1))
    entry = AuditEntry(
        ts=utcnow(), username=username[:64], action=action, target=target[:255],
        details=json.loads(json.dumps(details, default=str)) if details is not None else None,
        address=client_address(request), prev_hash=previous or "",
    )
    entry.hash = digest(entry)
    db.add(entry)
    await db.flush()


async def verify(db: AsyncSession) -> dict[str, Any]:
    """Recomputes the chain from the first entry to the last.

    Entries written before the chain existed carry no digest; they are counted and not checked. Once
    the chain has started, an entry without a digest is itself a break.
    """
    checked = unchained = last_id = 0
    head = ""
    broken: dict[str, Any] | None = None
    started = False
    while broken is None:
        batch = list(await db.scalars(
            select(AuditEntry).where(AuditEntry.id > last_id).order_by(AuditEntry.id).limit(VERIFY_BATCH)
        ))
        if not batch:
            break
        for entry in batch:
            last_id = entry.id
            if entry.hash is None and not started:
                unchained += 1
                continue
            started = True
            if entry.hash is None:
                broken = {"id": entry.id, "reason": "missing"}
            elif (entry.prev_hash or "") != head:
                # The entry does not follow the one before it: something in between was removed or added.
                broken = {"id": entry.id, "reason": "link"}
            elif digest(entry) != entry.hash:
                broken = {"id": entry.id, "reason": "content"}
            if broken:
                break
            head = entry.hash or ""
            checked += 1
    total = await db.scalar(select(func.count()).select_from(AuditEntry))
    return {
        "valid": broken is None, "entries": total or 0, "verified": checked, "unchained": unchained,
        "broken": broken, "head": head,
    }


SEAL_FORMAT = 1


async def seal(db: AsyncSession) -> dict[str, Any]:
    """The end of the log as it is now. The caller has just recorded an entry, so there is one."""
    last = await db.scalar(select(AuditEntry).order_by(AuditEntry.id.desc()).limit(1))
    if last is None:
        raise ValueError("the log is empty")
    entries = await db.scalar(select(func.count()).select_from(AuditEntry))
    return {"format": SEAL_FORMAT, "created_at": last.ts, "last_id": last.id, "entries": entries, "head": last.hash}


async def verify_seal(db: AsyncSession, last_id: int, entries: int, head: str) -> dict[str, Any]:
    """Whether the log still holds what a seal covers.

    problem is "missing" when the sealed entry is gone, "changed" when another content stands in its
    place, "count" when entries before it were added or removed and "chain" when the chain itself is broken.
    """
    chain = await verify(db)
    sealed = await db.get(AuditEntry, last_id)
    covered = await db.scalar(select(func.count()).select_from(AuditEntry).where(AuditEntry.id <= last_id)) or 0
    problem = None
    if sealed is None:
        problem = "missing"
    elif sealed.hash != head:
        problem = "changed"
    elif covered != entries:
        problem = "count"
    elif not chain["valid"]:
        problem = "chain"
    return {"valid": problem is None, "problem": problem, "covered": covered, "added": chain["entries"] - covered,
            "sealed_at": sealed.ts if sealed else None, "chain": chain}

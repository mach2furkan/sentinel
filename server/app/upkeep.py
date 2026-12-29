"""Daily work the server does for itself: sealing the audit log and backing the database up.

A seal is only worth something outside the server, so it is sent over the notification channels. A backup
goes into a directory of the server; an administrator can list and check the files in the panel but not
download them, because they hold password digests.
"""

import asyncio
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import asyncpg
from fastapi.encoders import jsonable_encoder

from . import archive, audit, policy
from .config import get_settings
from .db import SessionLocal
from .governance import digest_due
from .models import utcnow
from .notifier import announce

log = logging.getLogger("sentinel.upkeep")

# Only files with this name are ever removed; anything else in the directory belongs to someone else.
FILE_NAME = re.compile(r"sentinel-oto-\d{8}-\d{6}\.zip")
_running = asyncio.Lock()
_task: asyncio.Task | None = None


def directory() -> Path | None:
    configured = get_settings().backup_dir
    return Path(configured) if configured else None


def files() -> list[dict[str, Any]]:
    """The automatic backups, the newest first."""
    folder = directory()
    if folder is None or not folder.is_dir():
        return []
    found = [(path, path.stat()) for path in folder.iterdir() if FILE_NAME.fullmatch(path.name) and path.is_file()]
    return [
        {"name": path.name, "bytes": stat.st_size, "created_at": datetime.fromtimestamp(stat.st_mtime, timezone.utc)}
        for path, stat in sorted(found, key=lambda item: item[0].name, reverse=True)
    ]


def prune(keep: int) -> int:
    folder = directory()
    old = files()[keep:]
    for item in old:
        (folder / item["name"]).unlink(missing_ok=True)  # type: ignore[operator]
    return len(old)


async def _remember(part: str, outcome: dict[str, Any]) -> None:
    async with SessionLocal() as db:
        state = jsonable_encoder({**policy.current("upkeep_state"), part: outcome})
        await policy.store(db, "upkeep_state", state)
        await db.commit()
    policy.remember("upkeep_state", state)


async def run_backup() -> dict[str, Any]:
    """Write one backup now and remove the ones beyond the number to keep. Never raises: the outcome says how it went."""
    folder = directory()
    if folder is None:
        return {"ts": utcnow(), "ok": False, "error": "Yedek dizini tanımlı değil (SENTINEL_BACKUP_DIR)"}
    async with _running:
        now = utcnow()
        path = folder / f"sentinel-oto-{now:%Y%m%d-%H%M%S}.zip"
        outcome: dict[str, Any]
        try:
            # Compressing takes a while; a thread with a loop of its own keeps the server answering.
            manifest = await asyncio.to_thread(lambda: asyncio.run(archive.backup(get_settings().database_url, path)))
            outcome = {
                "ts": now, "ok": True, "error": None, "name": path.name, "bytes": path.stat().st_size,
                "rows": sum(entry["rows"] for entry in manifest["tables"]),
            }
            prune(policy.current("upkeep")["keep"])
        except (archive.ArchiveError, OSError, asyncpg.PostgresError) as exc:
            log.warning("Yedek alınamadı: %s", exc)
            outcome = {"ts": now, "ok": False, "error": f"Yedek alınamadı: {exc}"[:300]}
        await _remember("backup", outcome)
    return outcome


async def check_backup(name: str) -> dict[str, Any]:
    """Read a backup and compare every table with its digest."""
    folder = directory()
    if folder is None or not FILE_NAME.fullmatch(name) or not (folder / name).is_file():
        raise FileNotFoundError(name)
    try:
        manifest = await asyncio.to_thread(archive.check, folder / name)
    except archive.ArchiveError as exc:
        return {"ok": False, "error": str(exc).replace(str(folder), "").strip()}
    return {
        "ok": True, "error": None, "version": manifest["version"], "created_at": manifest["created_at"],
        "tables": len(manifest["tables"]), "rows": sum(entry["rows"] for entry in manifest["tables"]),
    }


async def send_seal() -> dict[str, Any]:
    """Seal the audit log and send the seal to every channel."""
    async with SessionLocal() as db:
        await audit.record(db, "sistem", "audit.seal", "günlük")
        seal = jsonable_encoder(await audit.seal(db))
        await db.commit()
    sent = announce({
        "text": f"İşlem kaydı mühürlendi: {seal['entries']} kayıt, son özet {seal['head']}. Bu iletiyi sunucunun dışında saklayın.",
        "source": "sentinel", "type": "seal", "seal": seal,
    })
    outcome = {"ts": utcnow(), "ok": sent > 0, "error": None if sent else "Tanımlı bildirim kanalı yok", "last_id": seal["last_id"]}
    await _remember("seal", outcome)
    return outcome


async def _daily(rules: dict[str, Any]) -> None:
    try:
        if rules["seal"]:
            await send_seal()
        if rules["backup"]:
            outcome = await run_backup()
            if not outcome["ok"]:
                announce({"text": f"Sentinel: {outcome['error']}", "source": "sentinel", "type": "upkeep"})
    except Exception:  # noqa: BLE001 - the daily work must never stop the server
        log.exception("Günlük bakım başarısız")


async def start_due(now: datetime) -> bool:
    """Called by the housekeeping loop: start the work of the day once its hour has come."""
    global _task
    rules = policy.current("upkeep")
    day = digest_due({**rules, "enabled": rules["seal"] or rules["backup"]}, policy.current("upkeep_state").get("day"), now)
    if day is None:
        return False
    # Remembered first: a backup that fails is reported and tried again the next day, not every half minute.
    await _remember("day", day)  # type: ignore[arg-type]
    _task = asyncio.create_task(_daily(rules))
    return True


async def stop() -> None:
    """Let a backup that is being written finish, so that no half file stays behind."""
    if _task is not None and not _task.done():
        await asyncio.wait([_task], timeout=60)

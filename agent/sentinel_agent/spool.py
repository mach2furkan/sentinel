"""Keeps undelivered events on disk so that they survive a restart of the agent or of the computer.

Events wait in memory while the server is unreachable. Without the spool a reboot during an outage
would lose exactly the records that matter most: what happened while nobody was watching.
"""

import json
import logging
from pathlib import Path

from .storage import write_private

log = logging.getLogger("sentinel.agent")


def save(path: Path, events: list[dict]) -> None:
    """Write the queue atomically: a crash in the middle leaves the previous file intact."""
    try:
        if not events:
            path.unlink(missing_ok=True)
            return
        write_private(path, json.dumps(events, ensure_ascii=False))
    except OSError as exc:
        log.warning("Bekleyen olaylar diske yazılamadı: %s", exc)


def load(path: Path, limit: int) -> list[dict]:
    """Events left by a previous run, newest last. A damaged file is discarded."""
    try:
        events = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        log.warning("Bekleyen olay dosyası okunamadı, yok sayılıyor: %s", exc)
        return []
    if not isinstance(events, list):
        return []
    return [event for event in events if isinstance(event, dict)][-limit:]

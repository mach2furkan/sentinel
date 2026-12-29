import hashlib
import json
import logging
from pathlib import Path

from ..storage import write_private

log = logging.getLogger("sentinel.agent")

CHUNK = 1024 * 1024
MAX_FILES_PER_DIRECTORY = 2000


def sha256_of(path: Path) -> str | None:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            while chunk := handle.read(CHUNK):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


class IntegrityMonitor:
    """Tracks SHA-256 digests of the configured files and reports every change."""

    def __init__(self, paths: list[str], state_file: Path) -> None:
        self.paths = [Path(p).expanduser() for p in paths]
        self.state_file = state_file
        self.baseline: dict[str, str] | None = self._load()

    def _load(self) -> dict[str, str] | None:
        """The reference of the previous run. A missing or damaged file means there is none yet."""
        try:
            state = json.loads(self.state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(state, dict) or not all(isinstance(digest, str) for digest in state.values()):
            return None
        return state

    def _save(self) -> None:
        try:
            write_private(self.state_file, json.dumps(self.baseline))
        except OSError as exc:
            log.warning("Bütünlük durumu kaydedilemedi: %s", exc)

    def _targets(self) -> list[Path]:
        files: list[Path] = []
        for path in self.paths:
            if path.is_dir():
                children = [p for p in sorted(path.rglob("*")) if p.is_file()]
                files.extend(children[:MAX_FILES_PER_DIRECTORY])
            else:
                files.append(path)
        return files

    def scan(self) -> list[dict]:
        known = self.baseline or {}
        current: dict[str, str] = {}
        for target in self._targets():
            digest = sha256_of(target)
            if digest:
                current[str(target)] = digest
            elif str(target) in known and target.exists():
                # Present but unreadable right now (locked, permissions changed). Reporting it as deleted
                # and as new again on the next scan would be two false alarms; the reference is kept.
                current[str(target)] = known[str(target)]

        events: list[dict] = []
        if self.baseline is None:
            events.append({
                "category": "agent",
                "severity": "info",
                "message": f"Dosya bütünlüğü referansı oluşturuldu ({len(current)} dosya)",
                "details": {"files": len(current)},
            })
        else:
            for name, digest in current.items():
                previous = self.baseline.get(name)
                if previous is None:
                    events.append(self._event(name, "created", "medium", "İzlenen konumda yeni dosya", None, digest))
                elif previous != digest:
                    events.append(self._event(name, "modified", "high", "İzlenen dosya değiştirildi", previous, digest))
            for name, digest in self.baseline.items():
                if name not in current:
                    events.append(self._event(name, "deleted", "high", "İzlenen dosya silindi", digest, None))

        if self.baseline != current:
            self.baseline = current
            self._save()
        return events

    @staticmethod
    def _event(path: str, action: str, severity: str, label: str, old: str | None, new: str | None) -> dict:
        return {
            "category": "integrity",
            "severity": severity,
            "message": f"{label}: {path}",
            "details": {"path": path, "action": action, "old_sha256": old, "new_sha256": new},
        }

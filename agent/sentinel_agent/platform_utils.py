import json
import logging
import subprocess
import sys
from typing import Any

log = logging.getLogger("sentinel.agent")

IS_WINDOWS = sys.platform == "win32"
IS_MACOS = sys.platform == "darwin"
IS_LINUX = sys.platform.startswith("linux")


def run(command: list[str], timeout: float = 15) -> str | None:
    """Run a command and return its output, or None when it is missing or fails."""
    try:
        # Keeps a console window from flashing up for every command when the agent runs as a Windows task.
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if IS_WINDOWS else 0
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout, creationflags=flags, errors="replace"
        )
    except (OSError, subprocess.SubprocessError) as exc:
        log.debug("Komut çalıştırılamadı %s: %s", command[0], exc)
        return None
    if result.returncode != 0:
        log.debug("Komut hata döndürdü %s: %s", command[0], result.stderr.strip()[:200])
        return None
    return result.stdout


def powershell_json(script: str, timeout: float = 30) -> Any:
    """Run a PowerShell pipeline and parse its output as JSON. Returns None on failure."""
    output = run(
        [
            "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
            f"$ErrorActionPreference='Stop'; {script} | ConvertTo-Json -Depth 4 -Compress",
        ],
        timeout=timeout,
    )
    if not output or not output.strip():
        return None
    try:
        return json.loads(output)
    except json.JSONDecodeError:
        return None


def powershell_records(script: str, timeout: float = 30) -> list | None:
    """Run a PowerShell pipeline that yields records. Returns None only when the command itself failed.

    Unlike powershell_json, a pipeline that ran and produced nothing gives an empty list, so the caller
    can tell "no records" from "could not be read".
    """
    output = run(
        [
            "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
            f"$ErrorActionPreference='Stop'; {script} | ConvertTo-Json -Depth 4 -Compress",
        ],
        timeout=timeout,
    )
    if output is None:
        return None
    if not output.strip():
        return []
    try:
        return as_list(json.loads(output))
    except json.JSONDecodeError:
        return None


def as_list(value: Any) -> list:
    """ConvertTo-Json emits a bare object for single element collections."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]

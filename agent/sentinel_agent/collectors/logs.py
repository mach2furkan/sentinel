"""Operating system log collection.

Reads the Windows Event Log, the systemd journal or the macOS unified log and
forwards the records that matter for security monitoring: authentication
failures, account and group changes, new services, cleared audit logs, and
entries logged at error level or above. Routine informational records stay on
the machine, which keeps the volume sent to the server bounded.

Every record becomes an event of category "log". Records with a known meaning
carry a `kind` in their details so the server can correlate them, for example
to recognize a burst of failed sign-ins.
"""

import json
import logging
import re
from datetime import datetime, timedelta, timezone

from ..platform_utils import IS_LINUX, IS_MACOS, IS_WINDOWS, as_list, powershell_records, run

log = logging.getLogger("sentinel.agent")

MESSAGE_LIMIT = 600
FIRST_SCAN_LOOKBACK = 120.0
# Records can reach the log slightly after their own timestamp; the overlap is removed by deduplication.
OVERLAP_SECONDS = 5.0
# A scan that fails leaves the window open, so the next one covers it again. The window is bounded so
# that a log source that stays unreadable for days does not end in one scan over all of that time.
MAX_LOOKBACK = 3600.0

# Windows -------------------------------------------------------------------

WINDOWS_SECURITY_IDS = (1102, 4625, 4719, 4720, 4726, 4728, 4732, 4740, 4756)

WINDOWS_SCRIPT = """
$since = [datetime]::Parse('{since}', $null, [Globalization.DateTimeStyles]::RoundtripKind);
$filters = @(
  @{{ LogName = 'Security'; Id = {security_ids}; StartTime = $since }},
  @{{ LogName = 'System'; Id = 7045; StartTime = $since }},
  @{{ LogName = 'System'; Level = 1, 2; StartTime = $since }},
  @{{ LogName = 'Application'; Level = 1, 2; StartTime = $since }}
);
$filters | ForEach-Object {{ Get-WinEvent -FilterHashtable $_ -MaxEvents {limit} -ErrorAction SilentlyContinue }} |
  Sort-Object TimeCreated |
  Select-Object LogName, Id, RecordId, Level, ProviderName,
    @{{ n = 'Time'; e = {{ $_.TimeCreated.ToUniversalTime().ToString('o') }} }},
    @{{ n = 'Message'; e = {{ if ($_.Message) {{ $_.Message.Substring(0, [Math]::Min({message_limit}, $_.Message.Length)) }} }} }},
    @{{ n = 'Data'; e = {{ @($_.Properties | Select-Object -First 24 | ForEach-Object {{ [string]$_.Value }}) }} }}
"""

# Event Log levels: 1 critical, 2 error, 3 warning, 4 information, 0 audit records.
WINDOWS_LEVELS = {1: ("critical", "medium"), 2: ("error", "low"), 3: ("warning", "info")}


def _first_line(text: str) -> str:
    return (text or "").strip().splitlines()[0].strip() if (text or "").strip() else ""


def _field(data: list, index: int) -> str:
    try:
        value = str(data[index]).strip()
    except IndexError:
        return ""
    return "" if value in ("-", "::1", "127.0.0.1") else value


def normalize_windows(record: dict) -> dict | None:
    """Map one Get-WinEvent record to an agent event."""
    try:
        event_id = int(record.get("Id") or 0)
    except (TypeError, ValueError):
        return None
    source = str(record.get("LogName") or "")
    data = [str(value) for value in as_list(record.get("Data"))]
    level, severity = WINDOWS_LEVELS.get(int(record.get("Level") or 0), ("information", "info"))
    details: dict = {
        "source": source,
        "provider": record.get("ProviderName"),
        "event_id": event_id,
        "record_id": record.get("RecordId"),
        "level": level,
    }
    message = _first_line(str(record.get("Message") or "")) or f"{source} olay kaydı {event_id}"

    if source == "Security":
        details["level"] = "audit"
        if event_id == 4625:
            user, address = _field(data, 5), _field(data, 19)
            details.update(kind="auth_failure", user=user, address=address, logon_type=_field(data, 10))
            severity = "low"
            message = f"Başarısız oturum açma denemesi: {user or 'bilinmeyen kullanıcı'}" + (f" ({address})" if address else "")
        elif event_id == 4740:
            user = _field(data, 0)
            details.update(kind="account_locked", user=user)
            severity = "medium"
            message = f"Kullanıcı hesabı kilitlendi: {user}"
        elif event_id == 4720:
            user = _field(data, 0)
            details.update(kind="account_created", user=user, actor=_field(data, 4))
            severity = "medium"
            message = f"Yeni kullanıcı hesabı oluşturuldu: {user}"
        elif event_id == 4726:
            user = _field(data, 0)
            details.update(kind="account_deleted", user=user, actor=_field(data, 4))
            severity = "low"
            message = f"Kullanıcı hesabı silindi: {user}"
        elif event_id in (4728, 4732, 4756):
            group, member = _field(data, 2), _field(data, 0) or _field(data, 1)
            details.update(kind="group_changed", group=group, member=member, actor=_field(data, 6))
            severity = "medium"
            message = f"Güvenlik grubuna üye eklendi: {group}"
        elif event_id == 1102:
            details.update(kind="audit_cleared", actor=_field(data, 1))
            severity = "high"
            message = "Güvenlik denetim günlüğü temizlendi"
        elif event_id == 4719:
            details.update(kind="audit_policy_changed", actor=_field(data, 1))
            severity = "medium"
            message = "Sistem denetim ilkesi değiştirildi"
    elif source == "System" and event_id == 7045:
        service = _field(data, 0)
        details.update(kind="service_installed", service=service, path=_field(data, 1))
        severity = "medium"
        message = f"Yeni sistem servisi kuruldu: {service}"

    return _event(record.get("Time"), severity, message, details)


def _collect_windows(since: datetime, limit: int) -> tuple[list[dict], bool]:
    script = WINDOWS_SCRIPT.format(
        since=since.isoformat(),
        security_ids=", ".join(map(str, WINDOWS_SECURITY_IDS)),
        limit=limit,
        message_limit=MESSAGE_LIMIT,
    )
    records = powershell_records(" ".join(script.split()), timeout=60)
    if records is None:
        return [], False
    return [event for event in map(normalize_windows, records) if event], True


# Unix ----------------------------------------------------------------------

FAILED_PASSWORD = re.compile(r"Failed (?:password|publickey|keyboard-interactive\S*) for (?:invalid user )?(\S+) from (\S+)")
INVALID_USER = re.compile(r"Invalid user (\S+) from (\S+)")
SUDO_COMMAND = re.compile(r"^\s*(\S+) : .*COMMAND=(.+)$")
SUDO_FAILURE = re.compile(
    r"^\s*(\S+) : .*(?:incorrect password attempt|authentication failure|a password is required|NOT in sudoers)",
    re.IGNORECASE,
)
PAM_FAILURE = re.compile(r"authentication failure;.*?\buser=(\S+)")
PAM_RHOST = re.compile(r"\brhost=(\S+)")
NEW_USER = re.compile(r"new user: name=([^,\s]+)")
GROUP_ADD = re.compile(r"add '([^']+)' to group '([^']+)'")


def classify_unix(process: str, text: str) -> tuple[str, str, dict] | None:
    """Recognize security relevant messages. Returns severity, message and details."""
    process = process.lower()
    if process.startswith("sshd"):
        match = FAILED_PASSWORD.search(text) or INVALID_USER.search(text)
        if match:
            user, address = match.groups()
            return "low", f"Başarısız oturum açma denemesi: {user} ({address})", {
                "kind": "auth_failure", "user": user, "address": address,
            }
    if process == "sudo":
        match = SUDO_FAILURE.search(text)
        if match:
            return "low", f"Başarısız yetki yükseltme denemesi: {match.group(1)}", {
                "kind": "auth_failure", "user": match.group(1),
            }
        match = SUDO_COMMAND.search(text)
        if match:
            return "info", f"Yönetici yetkisiyle komut çalıştırıldı: {match.group(1)}", {
                "kind": "privilege_use", "user": match.group(1), "command": match.group(2).strip()[:300],
            }
    match = PAM_FAILURE.search(text)
    if match:
        rhost = PAM_RHOST.search(text)
        return "low", f"Başarısız oturum açma denemesi: {match.group(1)}", {
            "kind": "auth_failure", "user": match.group(1), "address": rhost.group(1) if rhost else "",
        }
    match = NEW_USER.search(text)
    if match:
        return "medium", f"Yeni kullanıcı hesabı oluşturuldu: {match.group(1)}", {
            "kind": "account_created", "user": match.group(1),
        }
    match = GROUP_ADD.search(text)
    if match:
        return "medium", f"Güvenlik grubuna üye eklendi: {match.group(2)}", {
            "kind": "group_changed", "member": match.group(1), "group": match.group(2),
        }
    return None


# syslog priorities: 0 emergency ... 3 error, 4 warning.
JOURNAL_LEVELS = {0: ("critical", "medium"), 1: ("critical", "medium"), 2: ("critical", "medium"), 3: ("error", "low")}


def normalize_journal(entry: dict) -> dict | None:
    """Map one `journalctl -o json` entry to an agent event."""
    text = entry.get("MESSAGE")
    if not isinstance(text, str) or not text.strip():
        return None
    process = str(entry.get("SYSLOG_IDENTIFIER") or entry.get("_COMM") or "")
    try:
        priority = int(entry.get("PRIORITY", 6))
    except (TypeError, ValueError):
        priority = 6
    details: dict = {
        "source": "journal",
        "provider": process,
        "unit": entry.get("_SYSTEMD_UNIT"),
        "record_id": entry.get("__CURSOR"),
    }
    known = classify_unix(process, text)
    if known:
        severity, message, extra = known
        details.update(level="audit", **extra)
    elif priority in JOURNAL_LEVELS:
        details["level"], severity = JOURNAL_LEVELS[priority]
        message = f"{process}: {_first_line(text)}" if process else _first_line(text)
    else:
        return None
    try:
        stamp = datetime.fromtimestamp(int(entry["__REALTIME_TIMESTAMP"]) / 1_000_000, timezone.utc).isoformat()
    except (KeyError, TypeError, ValueError):
        stamp = None
    return _event(stamp, severity, message, details)


def _collect_linux(since: datetime, limit: int) -> tuple[list[dict], bool]:
    base = ["journalctl", "--no-pager", "-o", "json", "--since", f"@{int(since.timestamp())}", "-n", str(limit)]
    events: list[dict] = []
    complete = True
    for selector in (["-p", "err"], ["-t", "sshd", "-t", "sudo", "-t", "su", "-t", "useradd", "-t", "usermod", "-t", "login"]):
        output = run(base + selector, timeout=30)
        if output is None:
            complete = False
            continue
        for line in output.splitlines():
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            event = normalize_journal(entry) if isinstance(entry, dict) else None
            if event:
                events.append(event)
    return events, complete


MACOS_PREDICATE = (
    'eventType == logEvent AND (process == "sudo" OR process == "su" '
    'OR (process BEGINSWITH "sshd" AND (eventMessage CONTAINS "Failed" OR eventMessage CONTAINS "Invalid user")) '
    'OR (process == "authd" AND eventMessage CONTAINS[c] "failed to authenticate"))'
)


def normalize_macos(entry: dict) -> dict | None:
    """Map one `log show --style ndjson` entry to an agent event."""
    text = entry.get("eventMessage")
    if not isinstance(text, str) or not text.strip():
        return None
    process = str(entry.get("processImagePath") or "").rsplit("/", 1)[-1]
    details: dict = {
        "source": "unified-log",
        "provider": process,
        "record_id": entry.get("traceID"),
        "level": "audit",
    }
    known = classify_unix(process, text)
    if known:
        severity, message, extra = known
        details.update(extra)
    elif process == "authd":
        severity, message = "low", "Başarısız kimlik doğrulama denemesi"
        details["kind"] = "auth_failure"
    else:
        return None
    try:
        stamp = datetime.strptime(str(entry.get("timestamp")), "%Y-%m-%d %H:%M:%S.%f%z").isoformat()
    except ValueError:
        stamp = None
    return _event(stamp, severity, message, details)


def _collect_macos(since: datetime, limit: int) -> tuple[list[dict], bool]:
    start = since.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    output = run(
        ["/usr/bin/log", "show", "--style", "ndjson", "--start", start, "--predicate", MACOS_PREDICATE], timeout=60
    )
    if output is None:
        return [], False
    events: list[dict] = []
    for line in output.splitlines():
        if not line.startswith("{"):
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        event = normalize_macos(entry)
        if event:
            events.append(event)
    return events[-limit:], True


# Collector -----------------------------------------------------------------


def _event(stamp: str | None, severity: str, message: str, details: dict) -> dict:
    event = {
        "category": "log",
        "severity": severity,
        "message": message[:MESSAGE_LIMIT],
        "details": {key: value for key, value in details.items() if value not in (None, "")},
    }
    if stamp:
        event["ts"] = stamp
    return event


def _collect(since: datetime, limit: int) -> tuple[list[dict], bool]:
    """The records since a moment, and whether every log source could be read."""
    if IS_WINDOWS:
        return _collect_windows(since, limit)
    if IS_LINUX:
        return _collect_linux(since, limit)
    if IS_MACOS:
        return _collect_macos(since, limit)
    return [], True


class LogCollector:
    """Returns the log records written since the previous scan.

    The window of a scan starts where the last complete scan ended. A scan in which a log source could
    not be read (the command timed out or failed) does not move that point, so the next scan covers the
    same period again and the records written in between are not skipped. Records returned twice by
    overlapping windows are recognized and returned once.
    """

    def __init__(self, limit: int = 200) -> None:
        self.limit = limit
        self.last_scan: datetime | None = None
        self.seen: dict[str, datetime] = {}
        # Consecutive scans in which a source could not be read.
        self.failed_scans = 0

    def _key(self, event: dict) -> str:
        details = event["details"]
        return f"{details.get('source')}|{details.get('record_id')}|{event.get('ts')}|{event['message']}"

    def scan(self) -> list[dict]:
        now = datetime.now(timezone.utc)
        lookback = FIRST_SCAN_LOOKBACK if self.last_scan is None else (now - self.last_scan).total_seconds() + OVERLAP_SECONDS
        lookback = min(lookback, MAX_LOOKBACK)
        since = now - timedelta(seconds=lookback)

        events, complete = _collect(since, self.limit)
        if complete:
            self.last_scan = now
            self.failed_scans = 0
        else:
            self.failed_scans += 1
            if self.failed_scans == 1:
                log.warning("İşletim sistemi günlüğü okunamadı, aynı aralık sonraki taramada yeniden okunacak")

        fresh: list[dict] = []
        for event in events:
            key = self._key(event)
            if key not in self.seen:
                fresh.append(event)
            self.seen[key] = now
        # Keys older than the overlap can no longer be returned by a scan.
        horizon = now - timedelta(seconds=max(lookback, FIRST_SCAN_LOOKBACK) * 2)
        self.seen = {key: stamp for key, stamp in self.seen.items() if stamp >= horizon}
        return fresh[-self.limit:]

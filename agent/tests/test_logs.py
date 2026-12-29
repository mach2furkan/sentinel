"""Checks of the log record normalizers. They are pure functions, so they run on any platform."""

import time

from sentinel_agent.collectors.logs import (
    LogCollector,
    classify_unix,
    normalize_journal,
    normalize_macos,
    normalize_windows,
)


def windows_record(event_id: int, log: str = "Security", level: int = 0, data: list[str] | None = None, message: str = "") -> dict:
    return {
        "LogName": log, "Id": event_id, "RecordId": 9001, "Level": level, "ProviderName": "Test",
        "Time": "2026-12-03T08:00:00.0000000Z", "Message": message, "Data": data or [],
    }


def test_windows_failed_logon_carries_user_and_address():
    data = [""] * 24
    data[5], data[10], data[19] = "Administrator", "10", "203.0.113.57"
    event = normalize_windows(windows_record(4625, data=data))

    assert event["category"] == "log" and event["severity"] == "low"
    assert event["ts"] == "2026-12-03T08:00:00.0000000Z"
    assert event["details"]["kind"] == "auth_failure"
    assert (event["details"]["user"], event["details"]["address"]) == ("Administrator", "203.0.113.57")
    assert "Administrator" in event["message"]


def test_windows_security_records_are_classified():
    kinds = {
        1102: "audit_cleared", 4719: "audit_policy_changed", 4720: "account_created",
        4726: "account_deleted", 4732: "group_changed", 4740: "account_locked",
    }
    for event_id, kind in kinds.items():
        assert normalize_windows(windows_record(event_id, data=["a", "b", "c"]))["details"]["kind"] == kind

    service = normalize_windows(windows_record(7045, log="System", level=4, data=["WinRing0", r"C:\Temp\w.sys"]))
    assert service["details"]["kind"] == "service_installed"
    assert service["details"]["service"] == "WinRing0"


def test_windows_error_keeps_the_first_message_line_and_tolerates_missing_fields():
    event = normalize_windows(windows_record(51, log="System", level=2, message="Disk hatası algılandı.\r\nAyrıntı satırı"))
    assert event["message"] == "Disk hatası algılandı."
    assert event["details"]["level"] == "error" and "kind" not in event["details"]

    # A single element collection arrives as a bare string, a failed logon may carry no properties at all.
    assert normalize_windows(windows_record(4625, data=[]))["details"]["kind"] == "auth_failure"
    assert normalize_windows({"LogName": "System", "Id": 7045, "Data": "TekServis"})["details"]["service"] == "TekServis"
    assert normalize_windows({"Id": "bozuk"}) is None


def test_unix_messages_are_classified():
    severity, _, details = classify_unix("sshd", "Failed password for invalid user oracle from 198.51.100.7 port 51122 ssh2")
    assert (severity, details["kind"], details["user"], details["address"]) == ("low", "auth_failure", "oracle", "198.51.100.7")

    assert classify_unix("sudo", "  ali : 3 incorrect password attempts ; TTY=pts/0 ; COMMAND=/bin/su")[2]["kind"] == "auth_failure"
    assert classify_unix("sudo", " ali : a password is required ; PWD=/ ; USER=root ; COMMAND=/usr/bin/true")[2]["kind"] == "auth_failure"
    command = classify_unix("sudo", "  ali : TTY=pts/0 ; PWD=/home/ali ; USER=root ; COMMAND=/usr/bin/apt update")
    assert (command[0], command[2]["kind"], command[2]["command"]) == ("info", "privilege_use", "/usr/bin/apt update")

    assert classify_unix("useradd", "new user: name=destek, UID=1002, GID=1002")[2] == {"kind": "account_created", "user": "destek"}
    assert classify_unix("usermod", "add 'destek' to group 'sudo'")[2]["group"] == "sudo"
    assert classify_unix("cron", "(root) CMD (run-parts /etc/cron.hourly)") is None


def test_journal_entries_keep_errors_and_security_records_only():
    base = {"__REALTIME_TIMESTAMP": "1796284800000000", "__CURSOR": "s=abc", "_SYSTEMD_UNIT": "ssh.service"}

    failure = normalize_journal({**base, "SYSLOG_IDENTIFIER": "sshd", "PRIORITY": "6",
                                 "MESSAGE": "Failed password for root from 198.51.100.7 port 22 ssh2"})
    assert failure["details"]["kind"] == "auth_failure" and failure["ts"].startswith("2026-")

    error = normalize_journal({**base, "SYSLOG_IDENTIFIER": "kernel", "PRIORITY": "3", "MESSAGE": "I/O error, dev sda"})
    assert (error["severity"], error["details"]["level"], error["message"]) == ("low", "error", "kernel: I/O error, dev sda")

    assert normalize_journal({**base, "SYSLOG_IDENTIFIER": "cron", "PRIORITY": "6", "MESSAGE": "job started"}) is None
    # journald stores binary payloads as a list of byte values.
    assert normalize_journal({**base, "PRIORITY": "3", "MESSAGE": [72, 105]}) is None


def test_macos_entries():
    entry = {
        "processImagePath": "/usr/bin/sudo", "traceID": 42, "timestamp": "2026-12-03 10:46:23.020616+0300",
        "eventMessage": " ali : a password is required ; PWD=/Users/ali ; USER=root ; COMMAND=/usr/bin/true",
    }
    event = normalize_macos(entry)
    assert event["details"]["kind"] == "auth_failure" and event["ts"] == "2026-12-03T10:46:23.020616+03:00"
    assert normalize_macos({**entry, "eventMessage": "Reading config"}) is None


def test_collector_reports_each_record_once(monkeypatch):
    from sentinel_agent.collectors import logs

    record = {"category": "log", "severity": "low", "message": "kayıt", "ts": "t1", "details": {"source": "s", "record_id": 1}}
    other = {**record, "ts": "t2", "details": {"source": "s", "record_id": 2}}
    batches = iter([[record], [record, other], []])
    monkeypatch.setattr(logs, "_collect", lambda since, limit: (next(batches), True))

    collector = LogCollector()
    assert collector.scan() == [record]
    assert collector.scan() == [other]
    assert collector.scan() == []


def log_record(number: int) -> dict:
    return {
        "category": "log", "severity": "low", "message": f"kayıt {number}", "ts": f"t{number}",
        "details": {"source": "s", "record_id": number},
    }


def test_scan_that_could_not_read_the_log_keeps_its_window_for_the_next_one(monkeypatch):
    from sentinel_agent.collectors import logs

    windows: list = []
    answers = iter([([log_record(1)], True), ([], False), ([log_record(2)], False), ([log_record(2), log_record(3)], True), ([], True)])

    def collect(since, limit):
        windows.append(since)
        return next(answers)

    monkeypatch.setattr(logs, "_collect", collect)
    collector = LogCollector()

    assert collector.scan() == [log_record(1)]
    reference = collector.last_scan
    assert collector.scan() == [] and collector.last_scan == reference and collector.failed_scans == 1
    # What a partly failed scan did return is passed on, and not a second time when the window is read again.
    assert collector.scan() == [log_record(2)] and collector.last_scan == reference and collector.failed_scans == 2
    # The system clock of some platforms advances in steps of several milliseconds.
    time.sleep(0.05)
    assert collector.scan() == [log_record(3)] and collector.failed_scans == 0
    assert collector.last_scan > reference

    # The three scans after the first all start from the end of the first one, minus the overlap.
    expected = reference.timestamp() - logs.OVERLAP_SECONDS
    assert [abs(since.timestamp() - expected) < 1.0 for since in windows[1:4]] == [True, True, True]
    collector.scan()
    assert windows[4].timestamp() > windows[3].timestamp()


def test_window_after_a_long_gap_is_bounded(monkeypatch):
    from datetime import datetime, timedelta, timezone

    from sentinel_agent.collectors import logs

    windows: list = []
    monkeypatch.setattr(logs, "_collect", lambda since, limit: (windows.append(since), ([], True))[1])
    collector = LogCollector()
    collector.last_scan = datetime.now(timezone.utc) - timedelta(days=3)
    collector.scan()

    age = (datetime.now(timezone.utc) - windows[0]).total_seconds()
    assert abs(age - logs.MAX_LOOKBACK) < 5.0


def test_failed_command_is_told_apart_from_an_empty_log(monkeypatch):
    from datetime import datetime, timezone

    from sentinel_agent.collectors import logs

    since = datetime.now(timezone.utc)
    line = '{"MESSAGE": "Failed password for root from 203.0.113.9 port 22 ssh2", "SYSLOG_IDENTIFIER": "sshd"}'

    monkeypatch.setattr(logs, "run", lambda command, timeout=15: None)
    assert logs._collect_linux(since, 50) == ([], False)
    assert logs._collect_macos(since, 50) == ([], False)

    monkeypatch.setattr(logs, "run", lambda command, timeout=15: "")
    assert logs._collect_linux(since, 50) == ([], True)
    assert logs._collect_macos(since, 50) == ([], True)

    # One of the two journal queries fails: its records are missing, the others are still returned.
    monkeypatch.setattr(logs, "run", lambda command, timeout=15: None if "-p" in command else line)
    events, complete = logs._collect_linux(since, 50)
    assert not complete and [event["details"]["kind"] for event in events] == ["auth_failure"]

    monkeypatch.setattr(logs, "powershell_records", lambda script, timeout=30: None)
    assert logs._collect_windows(since, 50) == ([], False)
    monkeypatch.setattr(logs, "powershell_records", lambda script, timeout=30: [])
    assert logs._collect_windows(since, 50) == ([], True)
    monkeypatch.setattr(logs, "powershell_records", lambda script, timeout=30: [windows_record(4740, data=["ayse"])])
    events, complete = logs._collect_windows(since, 50)
    assert complete and events[0]["details"]["kind"] == "account_locked"

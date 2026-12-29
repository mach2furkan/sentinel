"""The reporting cycle of the agent: what is sent, and what happens to a report the server does not accept.

The collectors are the real ones and read this computer. Only the server is replaced, by a stand-in
that records the requests and answers as instructed.
"""

import json

import pytest

from sentinel_agent import __main__ as cli
from sentinel_agent import agent as agent_module
from sentinel_agent.agent import Agent
from sentinel_agent.client import ApiError
from sentinel_agent.config import load_config


class RecordingServer:
    """Stands in for ApiClient. Each queued outcome answers one request; afterwards every request succeeds."""

    def __init__(self) -> None:
        self.token: str | None = None
        self.requests: list[tuple[str, dict]] = []
        self.outcomes: list[object] = []
        self.issued = 0

    def post(self, path: str, body: dict) -> dict:
        self.requests.append((path, json.loads(json.dumps(body, default=str))))
        if path == "/api/agent/enroll":
            self.issued += 1
            return {"host_id": "h1", "token": f"anahtar-{self.issued}"}
        outcome = self.outcomes.pop(0) if self.outcomes else None
        if isinstance(outcome, Exception):
            raise outcome
        return {"status": "ok"}

    def reports(self) -> list[dict]:
        return [body for path, body in self.requests if path == "/api/agent/ingest"]


@pytest.fixture
def agent(tmp_path, monkeypatch) -> Agent:
    monkeypatch.delenv("SENTINEL_SERVER_URL", raising=False)
    monkeypatch.delenv("SENTINEL_ENROLLMENT_KEY", raising=False)
    watched = tmp_path / "izlenen.conf"
    watched.write_text("ilk içerik", encoding="utf-8")
    config = load_config(None, {
        "data_dir": tmp_path / "veri", "enrollment_key": "kayit-anahtari", "integrity_paths": [str(watched)],
        "log_collection": False,
    })
    instance = Agent(config)
    instance.client = RecordingServer()
    return instance


def event(index: int) -> dict:
    return {"category": "usb", "severity": "low", "message": f"olay {index}"}


def test_enrollment_stores_the_token_for_the_next_start(agent):
    agent.ensure_enrolled()
    assert agent.client.token == "anahtar-1"
    state = json.loads(agent.config.state_file.read_text(encoding="utf-8"))
    assert state == {"server_url": agent.config.server_url, "token": "anahtar-1"}

    path, body = agent.client.requests[0]
    assert path == "/api/agent/enroll"
    assert body["enrollment_key"] == "kayit-anahtari" and len(body["machine_id"]) == 40
    assert body["system"]["hostname"]

    agent.client.token = None
    agent.ensure_enrolled()
    assert agent.client.token == "anahtar-1" and agent.client.issued == 1


def test_token_of_another_server_is_not_reused(agent):
    agent.config.data_dir.mkdir(parents=True)
    agent.config.state_file.write_text(json.dumps({"server_url": "https://baska.sunucu", "token": "eski"}), encoding="utf-8")
    agent.ensure_enrolled()
    assert agent.client.token == "anahtar-1"


@pytest.mark.parametrize("content", ["{bozuk", "[]", '{"server_url": 5}', '{"token": ""}'])
def test_damaged_state_file_leads_to_a_new_enrollment(agent, content):
    agent.config.data_dir.mkdir(parents=True)
    agent.config.state_file.write_text(content, encoding="utf-8")
    agent.ensure_enrolled()
    assert agent.client.token == "anahtar-1"


def test_enrollment_without_a_key_stops_with_an_explanation(agent):
    agent.config.enrollment_key = ""
    with pytest.raises(SystemExit) as stop:
        agent.ensure_enrolled()
    assert "Kayıt anahtarı" in str(stop.value)


def test_rejected_enrollment_key_stops_the_agent(agent):
    def refuse(path, body):
        raise ApiError(403, "Kayıt anahtarı geçersiz")

    agent.client.post = refuse
    with pytest.raises(SystemExit):
        agent.ensure_enrolled()


def test_enrollment_waits_and_retries_while_the_server_is_unreachable(agent, monkeypatch):
    waits: list[float] = []
    attempts = {"count": 0}
    real_post = agent.client.post

    def flaky(path, body):
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise ConnectionRefusedError("bağlantı reddedildi")
        if attempts["count"] == 2:
            raise ApiError(503, "hazır değil")
        return real_post(path, body)

    agent.client.post = flaky
    monkeypatch.setattr(agent.stop_event, "wait", lambda seconds: waits.append(seconds))
    agent.ensure_enrolled()
    assert agent.client.token == "anahtar-1"
    assert waits == [5.0, 10.0]


def test_first_report_carries_system_information_and_later_ones_do_not(agent):
    agent._collect_processes()
    agent._collect_security()
    agent._add_events([event(1)])

    assert agent.report() is True
    assert agent.report() is True
    first, second = agent.client.reports()

    assert first["system"]["hostname"] and "system" not in second
    assert first["metrics"]["process_count"] > 0 and 0 <= first["metrics"]["cpu_percent"] <= 100
    assert first["processes"] and "firewall" in first["security"]
    assert [item["message"] for item in first["events"]] == ["olay 1"]
    assert first["events"][0]["ts"].endswith("+00:00") and first["sent_at"].endswith("+00:00")
    # Snapshots and events are sent once; the next report holds only what was collected since.
    assert "processes" not in second and "security" not in second and second["events"] == []


def test_unreachable_server_keeps_events_in_order_and_writes_them_to_disk(agent):
    agent._collect_processes()
    agent._add_events([event(1), event(2)])
    agent.client.outcomes = [ConnectionResetError("bağlantı koptu"), ApiError(503, "bakım")]

    assert agent.report() is False
    assert agent.failures == 1
    assert [item["message"] for item in json.loads(agent.config.spool_file.read_text(encoding="utf-8"))] == ["olay 1", "olay 2"]
    agent._add_events([event(3)])

    assert agent.report() is False
    assert agent.failures == 2

    assert agent.report() is True
    assert agent.failures == 0
    delivered = agent.client.reports()[-1]
    assert [item["message"] for item in delivered["events"]] == ["olay 1", "olay 2", "olay 3"]
    assert delivered["processes"], "the snapshot of the failed report is sent with the next one"
    assert "system" in delivered
    assert not agent.config.spool_file.exists()


def test_event_keeps_one_identifier_through_retries_the_disk_queue_and_a_restart(agent):
    agent._add_events([event(1), event(2)])
    agent.client.outcomes = [ConnectionResetError("yanıt alınamadı")]

    assert agent.report() is False
    first = [item["id"] for item in agent.client.reports()[0]["events"]]
    assert len(set(first)) == 2 and all(len(identifier) == 32 for identifier in first)
    assert [item["id"] for item in json.loads(agent.config.spool_file.read_text(encoding="utf-8"))] == first

    restarted = Agent(agent.config)
    restarted.client = RecordingServer()
    restarted._add_events([event(3)])
    assert restarted.report() is True
    sent = [item["id"] for item in restarted.client.reports()[0]["events"]]
    assert sent[:2] == first and len(set(sent)) == 3


def test_events_the_server_already_had_are_counted(agent):
    agent._add_events([event(1)])
    agent.client.post = lambda path, body: {"status": "ok", "duplicates": 1}
    assert agent.report() is True and agent.repeated_events == 1

    for answer in ({"status": "ok"}, {"duplicates": "çok"}, {"duplicates": True}, {"duplicates": -4}):
        agent.client.post = lambda path, body, answer=answer: answer
        assert agent.report() is True
    assert agent.repeated_events == 1


def test_events_collected_during_an_outage_reach_the_disk_before_the_next_attempt(agent):
    agent._add_events([event(1)])
    assert not agent.config.spool_file.exists(), "with the server reachable events wait in memory for the next report"

    agent.client.outcomes = [ConnectionRefusedError("sunucu kapalı")]
    agent.report()
    agent._add_events([event(2)])
    agent._add_events([])
    spooled = json.loads(agent.config.spool_file.read_text(encoding="utf-8"))
    assert [item["message"] for item in spooled] == ["olay 1", "olay 2"]


def test_queue_on_disk_includes_the_report_that_is_being_sent(agent):
    """A collector thread may write the queue while a slow request is still waiting for its answer."""
    agent._add_events([event(1)])
    agent.client.outcomes = [ConnectionRefusedError("sunucu kapalı")]
    agent.report()
    seen_during_request: list[list[str]] = []
    real_post = agent.client.post

    def slow_post(path, body):
        agent._add_events([event(2)])
        spooled = json.loads(agent.config.spool_file.read_text(encoding="utf-8"))
        seen_during_request.append([item["message"] for item in spooled])
        raise TimeoutError("yanıt gelmedi")

    agent.client.post = slow_post
    agent.report()
    assert seen_during_request == [["olay 1", "olay 2"]]

    agent.client.post = real_post
    assert agent.report() is True
    assert agent.in_flight == [] and not agent.config.spool_file.exists()
    assert [item["message"] for item in agent.client.reports()[-1]["events"]] == ["olay 1", "olay 2"]


def test_concurrent_writers_never_leave_a_damaged_queue_file(agent):
    import threading

    agent.failures = 1
    writers = [
        threading.Thread(target=lambda start=start: [agent._add_events([event(start + n)]) for n in range(40)])
        for start in (0, 1000, 2000, 3000)
    ]
    for writer in writers:
        writer.start()
    for writer in writers:
        writer.join()
    spooled = json.loads(agent.config.spool_file.read_text(encoding="utf-8"))
    assert len(spooled) == 160 and len({item["message"] for item in spooled}) == 160


def test_retry_delay_grows_with_consecutive_failures_and_is_capped(agent):
    interval = agent.config.metrics_interval
    assert agent.retry_delay() == interval
    delays = []
    for failures in (1, 2, 3, 10):
        agent.failures = failures
        delays.append(agent.retry_delay())
    assert delays == [interval * 2, interval * 4, interval * 8, agent_module.MAX_BACKOFF]


@pytest.mark.parametrize("status", [400, 413, 422])
def test_report_the_server_refuses_is_given_up_so_that_later_reports_get_through(agent, status):
    agent._add_events([event(1), event(2)])
    agent.client.outcomes = [ApiError(status, "geçersiz içerik")]

    assert agent.report() is False
    assert agent.dropped_events == 2 and agent.failures == 0
    assert not agent.config.spool_file.exists()

    agent._add_events([event(3)])
    assert agent.report() is True
    assert [item["message"] for item in agent.client.reports()[-1]["events"]] == ["olay 3"]


def test_revoked_token_triggers_enrollment_and_the_report_is_sent_again(agent):
    agent.ensure_enrolled()
    agent._add_events([event(1)])
    agent.report()
    agent._add_events([event(2)])
    agent.client.outcomes = [ApiError(401, "Ajan anahtarı geçersiz")]

    assert agent.report() is False
    assert agent.client.token == "anahtar-2"
    assert agent.report() is True
    last = agent.client.reports()[-1]
    assert [item["message"] for item in last["events"]] == ["olay 2"]
    assert "system" in last, "a host that enrolled again introduces itself again"


def test_events_beyond_one_request_are_sent_in_following_reports(agent, monkeypatch):
    monkeypatch.setattr(agent_module, "MAX_EVENTS_PER_REQUEST", 3)
    agent._add_events([event(index) for index in range(7)])
    sizes = []
    for _ in range(3):
        agent.report()
        sizes.append(len(agent.client.reports()[-1]["events"]))
    assert sizes == [3, 3, 1]


def test_full_buffer_gives_up_the_oldest_events_when_a_report_is_restored(agent, monkeypatch):
    monkeypatch.setattr(agent_module, "EVENT_BUFFER", 4)
    agent._add_events([event(1), event(2)])
    payload, events = agent._build_payload()
    agent._add_events([event(3), event(4), event(5)])
    agent._restore(payload, events)
    assert [item["message"] for item in agent.events] == ["olay 2", "olay 3", "olay 4", "olay 5"]


def test_failing_metrics_reading_does_not_hold_back_events(agent):
    def broken() -> dict:
        raise RuntimeError("sayaç okunamadı")

    agent.metrics.collect = broken
    agent._add_events([event(1)])
    assert agent.report() is True
    report = agent.client.reports()[-1]
    assert "metrics" not in report and len(report["events"]) == 1


def test_events_left_by_a_previous_run_are_loaded_and_delivered(agent):
    agent._add_events([event(1)])
    agent.client.outcomes = [TimeoutError("zaman aşımı")]
    agent.report()

    restarted = Agent(agent.config)
    restarted.client = RecordingServer()
    assert [item["message"] for item in restarted.events] == ["olay 1"]
    assert restarted.report() is True
    assert not restarted.config.spool_file.exists()


def test_run_reports_until_stopped_and_spools_what_is_left(agent, monkeypatch):
    cycles = {"count": 0}
    real_wait = agent.stop_event.wait

    def wait(seconds):
        cycles["count"] += 1
        if cycles["count"] >= 2:
            agent._add_events([event(99)])
            agent.stop()
        return real_wait(0)

    monkeypatch.setattr(agent.stop_event, "wait", wait)
    monkeypatch.setattr(agent, "_periodic", lambda *args, **kwargs: None)
    agent.run()

    assert len(agent.client.reports()) == 2
    assert [item["message"] for item in json.loads(agent.config.spool_file.read_text(encoding="utf-8"))] == ["olay 99"]


def test_collect_once_reports_every_section_and_names_a_failing_collector(agent, monkeypatch):
    monkeypatch.setattr(agent_module.time, "sleep", lambda seconds: None)

    def broken():
        raise PermissionError("erişim yok")

    agent.usb.scan = broken
    data = agent.collect_once()
    assert data["metrics"]["mem_percent"] > 0 and data["processes"]
    assert data["usb"] is None and data["errors"] == {"usb": "PermissionError: erişim yok"}
    assert data["logs"] == []


def test_self_test_prints_a_summary_and_succeeds_when_every_collector_works(agent, monkeypatch, capsys):
    monkeypatch.setattr(agent_module.time, "sleep", lambda seconds: None)
    assert cli.diagnose(agent, as_json=False) == 0
    output = capsys.readouterr()
    for label in ("Bilgisayar", "İşlemci", "Bellek", "Süreçler", "Güvenlik duvarı", "Başlangıç öğeleri"):
        assert label in output.out
    assert output.err == ""


def test_self_test_as_json_is_complete_and_fails_when_a_collector_fails(agent, monkeypatch, capsys):
    monkeypatch.setattr(agent_module.time, "sleep", lambda seconds: None)

    def broken():
        raise OSError("aygıt listesi okunamadı")

    agent.usb.scan = broken
    assert cli.diagnose(agent, as_json=True) == 1
    output = capsys.readouterr()
    data = json.loads(output.out)
    assert {"system", "metrics", "processes", "connections", "listening", "security", "usb", "logs", "errors"} <= set(data)
    assert "HATA  usb toplayıcısı: OSError: aygıt listesi okunamadı" in output.err


# State of the agent itself --------------------------------------------------------


def statuses(agent) -> list[dict | None]:
    return [report.get("agent_status") for report in agent.client.reports()]


def test_failing_collector_is_reported_until_it_works_again(agent):
    def broken():
        raise PermissionError("günlük okunamıyor" + "x" * 500)

    agent._run_collector("logs", broken)
    assert agent.report() is True
    first = statuses(agent)[-1]
    assert first["collectors"]["logs"]["ok"] is False
    assert first["collectors"]["logs"]["error"].startswith("PermissionError: günlük okunamıyor")
    assert len(first["collectors"]["logs"]["error"]) == agent_module.MAX_ERROR_LENGTH
    assert first["collectors"]["logs"]["at"].endswith("+00:00")
    assert first["collectors"]["metrics"]["ok"] is True
    assert (first["queued_events"], first["dropped_events"], first["log_collection"]) == (0, 0, False)

    agent._run_collector("logs", lambda: None)
    agent.report()
    assert statuses(agent)[-1]["collectors"]["logs"]["ok"] is True
    assert statuses(agent)[-1]["collectors"]["logs"]["error"] is None


def test_state_is_sent_again_only_when_it_changed_or_is_old(agent):
    agent.report()
    agent.report()
    assert statuses(agent)[0] is not None and statuses(agent)[1] is None, "nothing but the time of the last run changed"
    agent.status_sent_at -= agent_module.STATUS_INTERVAL
    agent.report()
    assert statuses(agent)[2] is not None


def test_state_that_did_not_arrive_is_described_anew(agent):
    agent.client.outcomes = [ConnectionResetError("bağlantı koptu"), ApiError(422, "geçersiz")]
    agent._add_events([event(1)])
    agent.report()
    assert "agent_status" not in agent.pending
    agent.report()
    agent.report()
    sent = statuses(agent)
    assert all(sent) and sent[-1]["dropped_events"] == 1


def test_metrics_sessions_and_accounts_have_their_own_state(agent, monkeypatch):
    def broken():
        raise RuntimeError("okunamadı")

    monkeypatch.setattr(agent_module, "collect_sessions", broken)
    monkeypatch.setattr(agent_module, "collect_accounts", lambda: None)
    monkeypatch.setattr(agent_module, "collect_security", lambda: {})
    agent.metrics.collect = broken
    agent._run_collector("processes", agent._collect_processes)
    agent._run_collector("security", agent._collect_security)
    agent.report()
    report = agent.client.reports()[-1]
    states = {name: entry["ok"] for name, entry in report["agent_status"]["collectors"].items()}
    assert states == {"processes": True, "sessions": False, "security": True, "accounts": False, "metrics": False}
    assert "accounts" not in report and "sessions" not in report and report["security"] == {}


def test_accounts_travel_with_the_audit_and_survive_a_failed_delivery(agent, monkeypatch):
    found = [{"name": "ayse", "uid": "1000", "admin": True, "disabled": False}]
    monkeypatch.setattr(agent_module, "collect_accounts", lambda: found)
    monkeypatch.setattr(agent_module, "collect_security", lambda: {})
    agent._collect_security()
    agent.client.outcomes = [ConnectionResetError("bağlantı koptu")]
    assert agent.report() is False and agent.report() is True
    assert agent.client.reports()[-1]["accounts"] == found
    agent.report()
    assert "accounts" not in agent.client.reports()[-1]

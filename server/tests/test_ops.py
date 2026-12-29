"""Operational views: availability, capacity, process history, baseline drift, sign-ins, live data and search."""

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import update

from app import ops
from app.db import SessionLocal
from app.models import Host, MetricSample, ProcessSample, utcnow
from app.thresholds import DEFAULTS

from .conftest import live

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


# Pure functions -------------------------------------------------------------


def test_availability_window_is_a_whole_number_of_slots():
    start, per_bucket = ops.availability_window(NOW, 24, 90)
    assert per_bucket == 20
    assert NOW - start == timedelta(hours=24)
    start, per_bucket = ops.availability_window(NOW, 1, 3600)
    assert per_bucket == 1 and NOW - start == timedelta(hours=48), "a slot is never split between buckets"


def test_availability_counts_only_what_was_expected_of_the_host():
    start, per = NOW - timedelta(hours=24), 20
    always = {("up", index): per for index in range(ops.AVAILABILITY_BUCKETS)}
    half = {("half", index): per for index in range(0, ops.AVAILABILITY_BUCKETS, 2)}
    # Enrolled six hours ago and reporting since: the eighteen hours before are not held against it.
    new = {("new", index): per for index in range(36, ops.AVAILABILITY_BUCKETS)}
    hosts = [("up", "Up", start - timedelta(days=9)), ("half", "Half", None), ("new", "New", NOW - timedelta(hours=6)),
             ("silent", "Silent", start - timedelta(days=1))]
    result = ops.availability(hosts, {**always, **half, **new}, start, 90, per)

    by_id = {row["host_id"]: row for row in result["hosts"]}
    assert by_id["up"]["availability"] == 100 and by_id["up"]["down_seconds"] == 0
    assert by_id["half"]["availability"] == 50 and by_id["half"]["down_seconds"] == 12 * 3600
    assert by_id["new"]["availability"] == 100
    assert by_id["new"]["buckets"][:36] == [None] * 36 and by_id["new"]["buckets"][36] == 1
    assert by_id["silent"]["availability"] == 0
    assert [row["host_id"] for row in result["hosts"]][0] == "silent", "the least available host comes first"
    assert result["fleet"] == 62.5 and result["bucket_seconds"] == 1800


def test_availability_of_a_host_without_expected_slots_is_unknown():
    start = NOW - timedelta(hours=24)
    result = ops.availability([("x", "X", NOW + timedelta(minutes=5))], {}, start, 90, 20)
    assert result["hosts"][0]["availability"] is None and result["fleet"] is None


def test_days_until_a_limit():
    assert ops.days_until(50, 5, 100) == 10
    assert ops.days_until(95, 5, 90) == 0
    assert ops.days_until(50, 0, 100) is None and ops.days_until(50, -3, 100) is None
    assert ops.days_until(None, 5, 100) is None and ops.days_until(50, None, 100) is None


def test_capacity_projects_only_from_enough_data():
    hosts = [
        ("grow", "Grow", {"mem_percent": 40, "disks": [{"mount": "/", "percent": 70, "total": 100, "used": 70},
                                                       {"mount": "/data", "percent": 80, "total": 10, "used": 8}]}),
        ("thin", "Thin", {"mem_percent": 40, "disks": [{"mount": "/", "percent": 99}]}),
        ("flat", "Flat", {"disks": [{"mount": "C:", "percent": 30}]}),
        ("none", "None", None),
    ]
    day = 86400
    stats = {
        "grow": {"samples": 500, "span_seconds": 2 * day, "disk_slope": 2 / day, "disk_r2": 0.97, "mem_slope": -1 / day, "mem_r2": 0.2},
        "thin": {"samples": 5, "span_seconds": 600, "disk_slope": 50 / day, "disk_r2": 1.0, "mem_slope": None, "mem_r2": None},
        "flat": {"samples": 500, "span_seconds": 2 * day, "disk_slope": 0.0, "disk_r2": 1.0, "mem_slope": float("nan"), "mem_r2": None},
    }
    rows = {row["host_id"]: row for row in ops.capacity(hosts, stats, DEFAULTS)}

    assert rows["grow"]["disk"] == {"current": 80, "per_day": 2.0, "r2": 0.97, "days_to_warn": 5.0, "days_to_full": 10.0}
    assert rows["grow"]["mem"]["per_day"] == -1.0 and rows["grow"]["mem"]["days_to_full"] is None
    assert len(rows["grow"]["disks"]) == 2
    assert not rows["thin"]["enough"] and rows["thin"]["disk"]["per_day"] is None, "ten minutes do not make a trend"
    assert rows["thin"]["disk"]["current"] == 99
    assert rows["flat"]["disk"]["days_to_full"] is None and rows["flat"]["mem"]["per_day"] is None
    assert rows["none"]["disk"]["current"] is None and rows["none"]["samples"] == 0
    assert [row["host_id"] for row in ops.capacity(hosts, stats, DEFAULTS)][0] == "grow", "soonest to fill comes first"


def test_top_processes_sums_the_instances_of_a_program():
    top = ops.top_processes([
        {"name": "chrome.exe", "cpu": 10, "mem": 4}, {"name": "Chrome.exe", "cpu": 15, "mem": 6},
        {"name": "idle", "cpu": 0, "mem": 0}, {"name": "", "cpu": 99}, {"name": "sql", "cpu": 1, "mem": 60},
        *({"name": f"p{i}", "cpu": 2 + i, "mem": 0.1} for i in range(8)),
    ], limit=2)
    by_name = {row["name"]: row for row in top}
    assert by_name["chrome.exe"] == {"name": "chrome.exe", "cpu": 25, "mem": 10, "instances": 2}
    assert set(by_name) == {"chrome.exe", "p7", "sql"}, "leaders by processor and by memory, nothing idle"


def test_process_sampler_keeps_one_report_per_minute():
    sampler = ops.ProcessSampler()
    assert sampler.due("a", NOW) and not sampler.due("a", NOW + timedelta(seconds=30))
    assert sampler.due("b", NOW + timedelta(seconds=30)) and sampler.due("a", NOW + timedelta(seconds=61))


def test_process_history_ranks_programs_and_keeps_gaps():
    t0, t1 = NOW, NOW + timedelta(minutes=1)
    history = ops.process_history([(t0, "a", 50.0, 1.0), (t0, "b", 10.0, 30.0), (t1, "a", 70.0, 2.0)], "cpu")
    assert history["names"] == ["a", "b"] and history["buckets"] == 2
    assert history["points"] == [{"t": t0, "values": [50.0, 10.0]}, {"t": t1, "values": [70.0, None]}]
    assert history["programs"][0] == {"name": "a", "peak": 70.0, "peak_ts": t1, "average": 60.0, "buckets": 2}
    assert ops.process_history([(t0, "a", 50.0, 1.0), (t0, "b", 10.0, 30.0)], "mem")["names"] == ["b", "a"]
    assert ops.process_history([], "cpu") == {"metric": "cpu", "names": [], "points": [], "programs": [], "buckets": 0}


def test_drift_lists_what_is_new_and_what_is_gone():
    processes = [{"name": "sshd"}, {"name": "nginx"}]
    connections = {"listening": [{"protocol": "TCP", "ip": "0.0.0.0", "port": 22, "process": "sshd"},
                                 {"protocol": "UDP", "ip": "0.0.0.0", "port": 51000, "process": "chrome"}]}
    security = {"startup_items": [{"name": "backup", "command": "/usr/bin/backup", "location": "/etc/cron.d"}]}
    baseline = ops.make_baseline(processes, connections, security)
    assert baseline["programs"] == ["nginx", "sshd"] and len(baseline["listening"]) == 1, "short-lived UDP ports are left out"

    same = ops.drift(baseline, processes, connections, security)
    assert same["total"] == 0

    later = ops.drift(
        baseline,
        [{"name": "SSHD"}, {"name": "nc"}],
        {"listening": [{"protocol": "TCP", "ip": "0.0.0.0", "port": 4444, "process": "nc"},
                       {"protocol": "UDP", "ip": "0.0.0.0", "port": 60000}]},
        {"startup_items": [{"name": "backup", "command": "/tmp/x.sh", "location": "/etc/cron.d"}]},
    )
    assert later["programs_added"] == ["nc"], "a program missing from a report is not reported as gone"
    assert [s["port"] for s in later["listening_added"]] == [4444] and [s["port"] for s in later["listening_removed"]] == [22]
    assert later["startup_added"][0]["command"] == "/tmp/x.sh" and later["startup_removed"][0]["command"] == "/usr/bin/backup"
    assert later["total"] == 5

    silent = ops.drift(baseline, None, None, None)
    assert silent["total"] == 0, "a host that sent nothing is not reported as having lost everything"


def test_sessions_are_cleaned_compared_and_summarized():
    reported = ops.clean_sessions([
        {"user": "ayse", "terminal": "console", "origin": "", "started": 1.0},
        {"user": "root", "terminal": "pts/0", "origin": "203.0.113.7", "started": "x"},
        {"user": "", "terminal": "tty1"}, "bozuk", {"user": "x" * 500, "origin": ":0"},
    ])
    assert [s["user"][:4] for s in reported] == ["ayse", "root", "xxxx"] and len(reported[2]["user"]) == 128
    assert reported[1]["started"] is None
    assert [ops.is_remote(s) for s in reported] == [False, True, False]
    assert ops.is_remote({"origin": "LOCALHOST"}) is False and ops.is_remote({"origin": "10.0.0.5"}) is True

    opened, closed = ops.session_changes(reported[:1], reported[1:2])
    assert [s["user"] for s in opened] == ["root"] and [s["user"] for s in closed] == ["ayse"]
    assert ops.session_changes("bozuk", []) == ([], [])

    overview = ops.sessions_overview([("h1", "B", NOW, reported[:2]), ("h2", "A", NOW, reported[1:2]), ("h3", "C", NOW, [])])
    assert overview["sessions"] == 3 and overview["remote"] == 2 and overview["reporting"] == 3
    assert overview["users"][0]["user"] == "root" and [h["name"] for h in overview["users"][0]["hosts"]] == ["A", "B"]
    assert [h["name"] for h in overview["hosts"]] == ["B", "A", "C"]


def test_event_rate_has_every_minute_of_the_window():
    start = NOW - timedelta(minutes=3)
    points = ops.event_rate([(start, "info", 4), (start, "critical", 1), (NOW, "high", 2)], start, 3)
    assert [(p["total"], p["urgent"]) for p in points] == [(5, 1), (0, 0), (0, 0), (2, 2)]


# API ----------------------------------------------------------------------------


def _mine(rows, agent, key="host_id"):
    return next(row for row in rows if row[key] == agent.host_id)


def test_operational_views_need_a_session(client):
    for path in ("/api/fleet/recent", "/api/fleet/availability", "/api/fleet/capacity", "/api/fleet/drift",
                 "/api/fleet/sessions", "/api/fleet/event-rate", "/api/search?q=ab"):
        assert client.get(path).status_code == 401, path


def test_recent_readings_and_the_pushed_sample(client, viewer, admin, agent):
    with live(client, admin) as socket:
        agent.ingest(
            metrics={"cpu_percent": 42, "mem_percent": 61, "net_recv_rate": 1000},
            events=[{"category": "usb", "severity": "low", "message": "Harici aygıt takıldı"}],
        )
        pushed = socket.receive_json()
        assert pushed["type"] == "host" and pushed["sample"]["cpu"] == 42 and pushed["sample"]["sent"] is None
        events = socket.receive_json()
        while events["type"] != "events":
            events = socket.receive_json()
        assert events["items"][-1]["message"] == "Harici aygıt takıldı" and events["items"][-1]["hostname"]
        assert events["items"][-1]["id"] > 0

    body = client.get("/api/fleet/recent?minutes=5", headers=viewer).json()
    points = body["hosts"][agent.host_id]
    assert points[-1]["cpu"] == 42 and points[-1]["recv"] == 1000 and points[-1]["sent"] is None
    assert client.get("/api/fleet/recent?minutes=0", headers=viewer).status_code == 422

    rate = client.get("/api/fleet/event-rate?minutes=5", headers=viewer).json()
    assert len(rate["points"]) == 6 and sum(p["total"] for p in rate["points"]) >= 1


def test_availability_of_a_reporting_host(client, viewer, agent):
    agent.ingest(metrics={"cpu_percent": 1, "mem_percent": 1})

    async def backdate():
        async with SessionLocal.begin() as db:
            await db.execute(update(Host).where(Host.id == agent.host_id).values(enrolled_at=utcnow() - timedelta(hours=1)))
            db.add(MetricSample(host_id=agent.host_id, ts=utcnow() - timedelta(minutes=45), cpu=1, mem=1))

    client.portal.call(backdate)
    body = client.get("/api/fleet/availability?hours=24", headers=viewer).json()
    row = _mine(body["hosts"], agent)
    assert body["slot_seconds"] == 90 and len(row["buckets"]) == ops.AVAILABILITY_BUCKETS
    # One hour is expected of it (40 slots, or 41 when the hour straddles a slot); it reported in two.
    assert 4.5 < row["availability"] < 5.5
    assert row["buckets"][0] is None and row["buckets"][-1] is not None
    assert client.get("/api/fleet/availability?hours=999", headers=viewer).status_code == 422


def test_capacity_follows_the_stored_samples(client, viewer, agent):
    agent.ingest(metrics={"cpu_percent": 5, "mem_percent": 50, "disks": [{"mount": "/", "percent": 60, "total": 1000, "used": 600}]})
    row = _mine(client.get("/api/fleet/capacity", headers=viewer).json()["hosts"], agent)
    assert row["disk"]["current"] == 60 and row["disk"]["per_day"] is None and not row["enough"]

    async def history():
        now = utcnow()
        async with SessionLocal.begin() as db:
            # Two days in which the disk filled by one point every twelve hours.
            db.add_all(
                MetricSample(host_id=agent.host_id, ts=now - timedelta(hours=48 - hour), cpu=5, mem=50, disk=56 + hour / 12)
                for hour in range(48)
            )

    client.portal.call(history)
    body = client.get("/api/fleet/capacity?days=7", headers=viewer).json()
    row = _mine(body["hosts"], agent)
    assert row["enough"] and row["samples"] == 49 and body["disk_limit"] == 90
    assert row["disk"]["per_day"] == pytest.approx(2.0, abs=0.05) and row["disk"]["r2"] > 0.99
    assert row["disk"]["days_to_full"] == pytest.approx(20, abs=1) and row["disk"]["days_to_warn"] == pytest.approx(15, abs=1)
    assert row["mem"]["per_day"] == pytest.approx(0, abs=0.01) and row["mem"]["days_to_full"] is None


def test_process_history_is_recorded_once_a_minute(client, viewer, agent):
    ops.process_sampler.clear()
    busy = [{"pid": 1, "name": "ffmpeg", "cpu": 80, "mem": 5}, {"pid": 2, "name": "postgres", "cpu": 3, "mem": 40}]
    agent.ingest(processes=busy)
    agent.ingest(processes=[{"pid": 1, "name": "ffmpeg", "cpu": 99, "mem": 5}])

    path = f"/api/hosts/{agent.host_id}/process-history"
    body = client.get(path, headers=viewer).json()
    assert body["names"] == ["ffmpeg", "postgres"] and body["programs"][0]["peak"] == 80, "the second report came too soon"

    async def age():
        async with SessionLocal.begin() as db:
            await db.execute(update(ProcessSample).where(ProcessSample.host_id == agent.host_id)
                             .values(ts=utcnow() - timedelta(minutes=30)))

    client.portal.call(age)
    ops.process_sampler.clear()
    agent.ingest(processes=[{"pid": 2, "name": "postgres", "cpu": 20, "mem": 55}])
    body = client.get(f"{path}?metric=mem&minutes=60", headers=viewer).json()
    assert body["names"][0] == "postgres" and body["buckets"] == 2
    assert body["programs"][0]["peak"] == 55 and body["programs"][0]["buckets"] == 2
    assert body["points"][-1]["values"] == [55, None], "ffmpeg was not among the leaders in the last report"
    assert client.get(f"{path}?minutes=10", headers=viewer).json()["buckets"] == 1
    assert client.get(f"{path}?metric=disk", headers=viewer).status_code == 422
    assert client.get("/api/hosts/yok/process-history", headers=viewer).status_code == 404


def test_baseline_and_drift(client, viewer, admin, agent):
    base = f"/api/hosts/{agent.host_id}"
    assert client.get(f"{base}/drift", headers=viewer).json() == {"baseline": None, "reported_at": None, "drift": None}
    assert client.put(f"{base}/baseline", headers=admin).status_code == 409, "nothing reported yet"
    assert client.delete(f"{base}/baseline", headers=admin).status_code == 404

    listening = [{"protocol": "TCP", "ip": "0.0.0.0", "port": 22, "process": "sshd"}]
    agent.ingest(processes=[{"pid": 1, "name": "sshd"}], connections=[], listening=listening,
                 security={"startup_items": [{"name": "yedek", "command": "/usr/bin/yedek", "location": "/etc/cron.d"}]})
    assert client.put(f"{base}/baseline", headers=viewer).status_code == 403
    saved = client.put(f"{base}/baseline", headers=admin)
    assert saved.status_code == 200 and saved.json()["counts"] == {"programs": 1, "listening": 1, "startup": 1}
    assert saved.json()["created_by"] == "admin"
    assert client.get(f"{base}/drift", headers=viewer).json()["drift"]["total"] == 0

    agent.ingest(processes=[{"pid": 1, "name": "sshd"}, {"pid": 9, "name": "nc"}], connections=[],
                 listening=[*listening, {"protocol": "TCP", "ip": "0.0.0.0", "port": 4444, "process": "nc"}])
    drift = client.get(f"{base}/drift", headers=viewer).json()
    assert drift["drift"]["total"] == 2 and drift["drift"]["programs_added"] == ["nc"]
    assert drift["drift"]["listening_added"][0]["port"] == 4444 and drift["reported_at"]

    fleet = client.get("/api/fleet/drift", headers=viewer).json()
    row = _mine(fleet["hosts"], agent)
    assert row["total"] == 2 and row["counts"]["listening_added"] == 1 and fleet["drifted"] >= 1
    assert any(item["baseline_ts"] is None for item in fleet["hosts"]) or fleet["with_baseline"] == len(fleet["hosts"])

    audit = client.get("/api/audit", headers=admin).json()
    assert any(entry["action"] == "baseline.save" for entry in audit["items"])
    assert client.delete(f"{base}/baseline", headers=admin).status_code == 204
    assert client.get(f"{base}/drift", headers=viewer).json()["baseline"] is None


def test_sessions_are_stored_and_their_changes_become_events(client, viewer, agent):
    path = f"/api/hosts/{agent.host_id}/sessions"
    assert client.get(path, headers=viewer).json() == {"ts": None, "sessions": None}

    local = {"user": "ayse", "terminal": "console", "origin": "", "started": 1797600000.0}
    agent.ingest(sessions=[local])

    def session_events():
        events = client.get(f"/api/events?host_id={agent.host_id}&category=session", headers=viewer).json()
        return [event["message"] for event in events["items"]]

    assert session_events() == [], "the first report only sets the reference"
    agent.ingest(sessions=[local, {"user": "root", "terminal": "pts/0", "origin": "203.0.113.7", "started": 1797600100.0}])
    assert session_events() == ["Oturum açıldı: root (203.0.113.7)"]
    agent.ingest(metrics={"cpu_percent": 1})
    assert len(session_events()) == 1, "a report without the list changes nothing"
    agent.ingest(sessions=[{"user": "root", "terminal": "pts/0", "origin": "203.0.113.7"}])
    assert "Oturum kapandı: ayse" in session_events()

    body = client.get(path, headers=viewer).json()
    assert body["sessions"] == [{"user": "root", "terminal": "pts/0", "origin": "203.0.113.7", "started": None, "remote": True}]
    fleet = client.get("/api/fleet/sessions", headers=viewer).json()
    assert _mine(fleet["hosts"], agent)["sessions"][0]["user"] == "root" and fleet["remote"] >= 1
    assert any(user["user"] == "root" for user in fleet["users"])


def test_search_finds_hosts_alerts_and_rules(client, viewer, agent):
    agent.ingest(processes=[{"pid": 5, "name": "xmrig.exe", "exe": "C:\\Temp\\xmrig.exe", "cpu": 90, "mem": 1}])
    name = client.get(f"/api/hosts/{agent.host_id}", headers=viewer).json()["hostname"]

    found = client.get(f"/api/search?q={name[3:12]}", headers=viewer).json()
    assert any(host["id"] == agent.host_id for host in found["hosts"])
    alerts = client.get(f"/api/alerts?host_id={agent.host_id}", headers=viewer).json()["items"]
    assert alerts, "the miner raises an alert"
    found = client.get("/api/search", params={"q": alerts[0]["title"][:12]}, headers=viewer).json()
    assert any(alert["host_id"] == agent.host_id for alert in found["alerts"])
    assert client.get("/api/search?q=agent.off", headers=viewer).json()["rules"][0]["key"] == "agent.offline"
    assert client.get("/api/search", params={"q": "%_"}, headers=viewer).json() == {"hosts": [], "alerts": [], "rules": []}
    assert client.get("/api/search?q=a", headers=viewer).status_code == 422

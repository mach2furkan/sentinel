"""Alert evidence, sign-in failures, rule activity, the host timeline and recent report handling."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any

from app import insights, telemetry

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


def test_metric_for_finds_the_measurement_and_its_threshold() -> None:
    thresholds = {"cpu_percent": 91, "memory_percent": 92, "disk_percent": 93, "temperature_c": 84, "swap_percent": 75}
    expected = {
        "perf.cpu": ("cpu", "%", 91),
        "perf.memory": ("mem", "%", 92),
        "perf.disk./": ("disk", "%", 93),
        "perf.temperature": ("temperature", "°C", 84),
        "perf.swap": ("swap", "%", 75),
        "anomaly.cpu": ("cpu", "%", None),
        "anomaly.memory": ("mem", "%", None),
        "anomaly.upload": ("net_sent_rate", "B/s", None),
        "anomaly.processes": ("process_count", "", None),
        "trend.memory": ("mem", "%", None),
        "trend.disk./home": ("disk", "%", None),
    }
    for key, (column, unit, threshold) in expected.items():
        metric = insights.metric_for(key, thresholds)
        assert metric is not None
        assert metric["column"] == column and metric["unit"] == unit
        assert metric["threshold"] == threshold and metric["label"]

    assert insights.metric_for("perf.disk", thresholds) == insights.metric_for("perf.disk./", thresholds)
    for key in ("perf.cpux", "perf.diskette", "perf.gpu_temperature", "perf.battery", "perf.uptime", "proc.x", "net.x"):
        assert insights.metric_for(key, thresholds) is None


def test_evidence_window_follows_an_open_alert_until_now() -> None:
    first = NOW - timedelta(hours=3)
    last = NOW - timedelta(hours=1)
    window = insights.evidence_window(first, last, None, NOW)

    assert window == {
        "metric_start": first - timedelta(minutes=30), "metric_end": NOW,
        "event_start": first - timedelta(minutes=15), "event_end": last + timedelta(minutes=15),
    }


def test_evidence_window_leaves_room_after_resolution_without_looking_ahead() -> None:
    first = NOW - timedelta(hours=2)
    last = NOW - timedelta(minutes=45)
    resolved = NOW - timedelta(minutes=30)
    window = insights.evidence_window(first, last, resolved, NOW)

    assert window["metric_end"] == resolved + timedelta(minutes=10)
    assert window["event_end"] == last + timedelta(minutes=15)
    recent = NOW - timedelta(minutes=3)
    window = insights.evidence_window(first, recent, recent, NOW)
    assert window["metric_end"] == NOW and window["event_end"] == NOW


def test_downsample_averages_readings_and_keeps_the_last_time_in_each_group() -> None:
    times = [NOW + timedelta(minutes=index) for index in range(6)]
    points: list[tuple[datetime, float | None]] = [
        (times[0], 1.0), (times[1], None), (times[2], 2.5),
        (times[3], 0.0), (times[4], 4.0), (times[5], 7.126),
    ]

    assert insights.downsample(points, limit=3) == [
        {"t": times[2], "value": 1.75},
        {"t": times[4], "value": 2.0},
        {"t": times[5], "value": 7.13},
    ]
    assert len(insights.downsample(points)) == 5
    assert insights.downsample(points, limit=1) == [{"t": times[5], "value": 2.93}]
    assert insights.downsample([(NOW, None)]) == []
    assert insights.downsample([]) == []


def auth_event(minutes_ago: int, user: str = "", address: str = "", host: str = "a",
               kind: str = "auth_failure") -> SimpleNamespace:
    return SimpleNamespace(host_id=host, hostname=host.upper(), ts=NOW - timedelta(minutes=minutes_ago),
                           details={"kind": kind, "user": user, "address": address})


def test_auth_watch_finds_many_accounts_and_repeated_attempts_at_one_account() -> None:
    start = NOW - timedelta(hours=1)
    events = [auth_event(index, "ayşe", "8.8.8.8") for index in range(10)]
    events.extend(auth_event(20, user, "8.8.8.8", "b") for user in ("ali", "can", "efe", "eda"))
    events.extend([
        auth_event(60, "ayşe", "10.0.0.5", "b"),
        auth_event(30, "ayşe", kind="account_locked"),
        auth_event(12, "ali", kind="privilege_use"),
        auth_event(61, "ayşe", "8.8.8.8"),
        auth_event(-1, "ayşe", "8.8.8.8"),
        auth_event(5, kind="service_installed"),
        auth_event(5, kind="audit_cleared"),
        SimpleNamespace(host_id="a", hostname="A", ts=NOW, details=None),
    ])
    result = insights.auth_watch(events, start, NOW, buckets=4)

    assert result["total"] == 18 and result["failures"] == 15
    assert result["kinds"] == {"auth_failure": 15, "account_locked": 1, "privilege_use": 1, "audit_cleared": 1}
    assert result["spray"] == [{"address": "8.8.8.8", "users": 5, "failures": 14}]
    assert result["brute"] == [{"user": "ayşe", "address": "8.8.8.8", "failures": 10}]
    assert result["users"][0] == {"user": "ayşe", "failures": 11, "hosts": 2, "addresses": 2, "last_seen": NOW}
    public, internal = result["addresses"]
    assert public == {"address": "8.8.8.8", "failures": 14, "users": 5, "hosts": 2, "scope": "public", "last_seen": NOW}
    assert internal["address"] == "10.0.0.5" and internal["scope"] == "internal"
    assert result["hosts"] == [
        {"host_id": "a", "hostname": "A", "failures": 10, "other": 3},
        {"host_id": "b", "hostname": "B", "failures": 5, "other": 0},
    ]
    points = result["points"]
    assert [point["t"] for point in points] == [start + timedelta(minutes=minutes) for minutes in (15, 30, 45, 60)]
    assert sum(point["failures"] for point in points) == result["failures"]
    assert sum(point["other"] for point in points) == result["total"] - result["failures"]
    assert points[0]["failures"] == 1 and points[-1]["failures"] == 10
    assert result["recent"][0]["t"] == NOW and result["recent"][-1]["t"] == start


def test_auth_watch_keeps_local_failures_and_leaves_unknown_names_out_of_the_rankings() -> None:
    events = [auth_event(index, "ali") for index in range(10)]
    events.extend([
        auth_event(20, address="bilinmiyor"),
        auth_event(21),
        auth_event(22, kind="account_created"),
        auth_event(23, kind="account_deleted"),
        auth_event(24, kind="group_changed"),
    ])
    result = insights.auth_watch(events, NOW - timedelta(hours=1), NOW)

    assert result["total"] == 15 and result["failures"] == 12
    assert result["brute"] == [{"user": "ali", "address": "", "failures": 10}]
    assert result["spray"] == []
    assert len(result["users"]) == 1 and result["users"][0]["addresses"] == 0
    assert len(result["addresses"]) == 1 and result["addresses"][0]["scope"] == "public"
    assert result["addresses"][0]["users"] == 0
    assert len(result["points"]) == 48


def test_auth_watch_limits_the_rankings_and_recent_events_independently() -> None:
    events = [auth_event(index, f"hesap{index}", f"10.0.0.{index + 1}") for index in range(55)]
    result = insights.auth_watch(events, NOW - timedelta(hours=1), NOW)

    assert result["total"] == 55
    assert len(result["users"]) == len(result["addresses"]) == 10
    assert len(result["recent"]) == 50
    assert result["recent"][-1]["t"] == NOW - timedelta(minutes=49)
    empty = insights.auth_watch([], NOW - timedelta(hours=1), NOW, buckets=2)
    assert empty["total"] == 0 and empty["recent"] == []
    assert len(empty["points"]) == 2 and all(point["failures"] == point["other"] == 0 for point in empty["points"])


def rule_alert(key: str, minutes_ago: int, seconds: int | None = None, by: str = "sistem",
               host: str = "a", count: int = 1) -> SimpleNamespace:
    opened = NOW - timedelta(minutes=minutes_ago)
    return SimpleNamespace(
        rule_key=key, host_id=host, count=count, first_seen=opened,
        status="resolved" if seconds is not None else "open",
        resolved_at=opened + timedelta(seconds=seconds) if seconds is not None else None,
        resolved_by=by if seconds is not None else None,
    )


def test_rule_activity_groups_suffixes_and_counts_short_lived_alerts() -> None:
    alerts = [
        rule_alert("perf.disk./", 100, 60, count=3),
        rule_alert("perf.disk./home", 90, 120, host="b"),
        rule_alert("perf.disk./", 80, 180),
        rule_alert("perf.disk./", 70, 600),
        rule_alert("perf.disk./", 60, 900, by="admin"),
        rule_alert("perf.cpu", 50, 60),
        rule_alert("perf.cpu", 40, 120, by="admin"),
        rule_alert("perf.cpu", 30),
        rule_alert("bilinmeyen.kural", 20),
    ]
    alerts[-2].status = "acknowledged"
    mutes = [
        SimpleNamespace(host_id=None, rule_prefix="perf.disk", until=NOW + timedelta(hours=1)),
        SimpleNamespace(host_id=None, rule_prefix="perf.cpu", until=NOW - timedelta(seconds=1)),
        SimpleNamespace(host_id="a", rule_prefix="perf.cpu", until=NOW + timedelta(hours=1)),
    ]
    result = insights.rule_activity(alerts, mutes, NOW)

    assert result["alerts"] == 9 and result["rules_fired"] == 3 and result["flapping"] == 1
    assert result["rules_silent"] == result["rules_total"] - 2
    disk, cpu, unknown = result["items"]
    assert disk["key"] == "perf.disk" and disk["fired"] == 5 and disk["hosts"] == 2
    assert disk["title"] and disk["category"] and disk["severity"] and disk["kind"]
    assert disk["closed_by_system"] == 4 and disk["closed_by_operator"] == 1 and disk["active"] == 0
    assert disk["repeats"] == 7 and disk["median_open_seconds"] == 180
    assert disk["last_fired"] == NOW - timedelta(minutes=60)
    assert disk["muted"] and disk["flapping"]
    assert cpu["key"] == "perf.cpu" and cpu["active"] == 1
    assert cpu["median_open_seconds"] == 90 and cpu["closed_by_system"] == cpu["closed_by_operator"] == 1
    # The mute of one host counts; the expired fleet wide one alone would not.
    assert cpu["muted"] and not cpu["flapping"]
    assert unknown["key"] == unknown["title"] == "bilinmeyen.kural"
    assert unknown["category"] == unknown["severity"] == unknown["kind"] == ""
    assert unknown["median_open_seconds"] is None and unknown["active"] == 1 and not unknown["muted"]


def test_rule_activity_requires_enough_quick_automatic_closures() -> None:
    alerts = [rule_alert("perf.cpu", 60 + index, 60) for index in range(4)]
    assert not insights.rule_activity(alerts, [], NOW)["items"][0]["flapping"]

    alerts.append(rule_alert("perf.cpu", 30, 601))
    assert insights.rule_activity(alerts, [], NOW)["items"][0]["flapping"]
    alerts.append(rule_alert("perf.cpu", 20, 30, by="admin"))
    result = insights.rule_activity(alerts, [], NOW)
    assert not result["items"][0]["flapping"] and result["flapping"] == 0
    empty = insights.rule_activity([], [], NOW)
    assert empty["rules_silent"] == empty["rules_total"] and empty["items"] == []


def timeline_alert() -> SimpleNamespace:
    return SimpleNamespace(
        id=7, title="İşlemci kullanımı yüksek", severity="high", description="Eşik aşıldı",
        first_seen=NOW - timedelta(minutes=110),
        acknowledged_at=NOW - timedelta(minutes=80), acknowledged_by="ayşe",
        resolved_at=NOW - timedelta(minutes=10), resolved_by="sistem",
    )


def timeline_event(minutes_ago: int, severity: str, category: str = "log") -> SimpleNamespace:
    return SimpleNamespace(ts=NOW - timedelta(minutes=minutes_ago), category=category,
                           severity=severity, message="Oturum açma denemesi")


def test_timeline_puts_alerts_notes_and_events_in_order() -> None:
    start = NOW - timedelta(hours=2)
    alert = timeline_alert()
    notes = [SimpleNamespace(alert_id=7, ts=NOW - timedelta(minutes=45), username="ali", text="Kayıtlar incelendi")]
    events = [
        timeline_event(120, "critical"),
        timeline_event(30, "medium"),
        timeline_event(5, "high", "alert"),
        timeline_event(3, "info"),
        timeline_event(121, "high"),
        timeline_event(-1, "low"),
        timeline_event(0, "low"),
    ]
    result = insights.timeline([alert], notes, events, start, NOW)

    assert not result["truncated"]
    assert result["counts"] == {"alert_opened": 1, "alert_acknowledged": 1, "alert_resolved": 1, "note": 1, "event": 3}
    items = result["items"]
    assert [item["type"] for item in items] == [
        "event", "alert_resolved", "event", "note", "alert_acknowledged", "alert_opened", "event",
    ]
    assert items[0]["t"] == NOW and items[-1]["t"] == start
    assert items[0]["title"] == events[-1].message and items[0]["alert_id"] is None
    assert items[1]["detail"] == "Koşul ortadan kalktı" and items[1]["actor"] == "sistem"
    assert items[3]["title"] == "İnceleme notu" and items[3]["detail"] == "Kayıtlar incelendi"
    assert items[3]["actor"] == "ali" and items[3]["alert_id"] == 7
    assert items[4]["actor"] == "ayşe" and items[4]["severity"] == "info"
    assert items[5]["title"] == alert.title and items[5]["detail"] == alert.description
    assert result["buckets"] == [
        {"t": start, "critical": 1, "high": 1, "medium": 0, "low": 0, "info": 1},
        {"t": NOW - timedelta(hours=1), "critical": 0, "high": 0, "medium": 1, "low": 0, "info": 2},
        {"t": NOW, "critical": 0, "high": 0, "medium": 0, "low": 1, "info": 0},
    ]

    short = insights.timeline([alert], notes, events, start, NOW, limit=2)
    assert short["truncated"] and short["items"] == items[:2]
    assert short["counts"] == result["counts"] and short["buckets"] == result["buckets"]


def test_timeline_checks_each_change_of_state_against_the_period() -> None:
    alert = timeline_alert()
    alert.resolved_by = "admin"
    start = NOW - timedelta(minutes=20)
    result = insights.timeline([alert], [], [], start, NOW)

    assert len(result["items"]) == 1
    resolved = result["items"][0]
    assert resolved["type"] == "alert_resolved" and resolved["detail"] == "Yönetici kapattı"
    assert resolved["actor"] == "admin" and resolved["severity"] == "info"
    assert result["buckets"][0]["t"] == NOW - timedelta(hours=1)
    assert result["counts"]["alert_opened"] == result["counts"]["alert_acknowledged"] == 0


def test_percentile_uses_the_nearest_rank_without_reordering_the_readings() -> None:
    values = [4.0, 1.0, 3.0, 2.0]

    assert telemetry.percentile([], 0.95) is None
    assert telemetry.percentile(values, 0.0) == 1.0
    assert telemetry.percentile(values, 0.5) == 2.0
    assert telemetry.percentile(values, 0.95) == 4.0
    assert telemetry.percentile(values, 1.0) == 4.0
    assert telemetry.percentile([float(index) for index in range(1, 21)], 0.95) == 19.0
    assert values == [4.0, 1.0, 3.0, 2.0]


def test_ingest_stats_use_recent_durations_and_the_last_five_minutes_for_the_rate() -> None:
    saved = list(telemetry.recent_ingest)
    try:
        telemetry.recent_ingest.clear()
        assert telemetry.recent_ingest.maxlen == 600
        assert telemetry.ingest_stats(now=1000.0) == {
            "count_total": telemetry.ingest_count, "per_minute": 0.0,
            "p50_ms": None, "p95_ms": None, "max_ms": None, "mean_ms": None,
        }
        telemetry.recent_ingest.extend([
            (699.0, 0.0101), (700.0, 0.0202), (950.0, 0.0303), (1000.0, 0.0406),
        ])
        assert telemetry.ingest_stats(now=1000.0) == {
            "count_total": telemetry.ingest_count, "per_minute": 0.6,
            "p50_ms": 20.2, "p95_ms": 40.6, "max_ms": 40.6, "mean_ms": 25.3,
        }
        assert telemetry.ingest_stats(now=1400.0)["per_minute"] == 0.0
    finally:
        telemetry.recent_ingest.clear()
        telemetry.recent_ingest.extend(saved)


def test_only_successful_reports_contribute_to_recent_durations() -> None:
    saved = list(telemetry.recent_ingest)
    requests = dict(telemetry.requests_total)
    count = telemetry.ingest_count
    seconds = telemetry.ingest_seconds_sum
    try:
        telemetry.recent_ingest.clear()
        telemetry.requests_total.clear()
        telemetry.observe_request("ingest", 200, 0.025)
        telemetry.observe_request("ingest", 400, 0.100)
        telemetry.observe_request("api", 503, 0.200)
        telemetry.observe_request("api", 200, 0.050)

        assert telemetry.ingest_count == count + 1
        assert telemetry.ingest_seconds_sum == seconds + 0.025
        assert len(telemetry.recent_ingest) == 1 and telemetry.recent_ingest[0][1] == 0.025
        assert telemetry.requests_summary() == [
            {"group": "api", "total": 2, "errors": 1},
            {"group": "ingest", "total": 2, "errors": 1},
        ]
    finally:
        telemetry.recent_ingest.clear()
        telemetry.recent_ingest.extend(saved)
        telemetry.requests_total.clear()
        telemetry.requests_total.update(requests)
        telemetry.ingest_count = count
        telemetry.ingest_seconds_sum = seconds


def test_cache_hit_ratio_needs_at_least_one_lookup() -> None:
    saved: dict[str, Any] = dict(telemetry.history_cache)
    try:
        telemetry.history_cache.clear()
        assert telemetry.cache_hit_ratio() is None
        telemetry.history_cache.update({"hit": 3, "miss": 1})
        assert telemetry.cache_hit_ratio() == 0.75
        telemetry.history_cache["hit"] = 0
        assert telemetry.cache_hit_ratio() == 0.0
    finally:
        telemetry.history_cache.clear()
        telemetry.history_cache.update(saved)

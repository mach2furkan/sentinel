"""Fleet wide questions: search, inventories, the network map, posture, risk over time and response times."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app import fleet
from app.fleet import Snap
from app.thresholds import DEFAULTS

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


def processes(host, *rows):
    return Snap(host, host.upper(), "processes", [dict(row) for row in rows], NOW)


def sockets(host, connections=(), listening=()):
    return Snap(host, host.upper(), "connections", {"connections": list(connections), "listening": list(listening)}, NOW)


FLEET = [
    processes("a", {"pid": 44, "name": "chrome.exe", "exe": "C:\\Program Files\\chrome.exe", "user": "ayse"},
              {"pid": 7, "name": "xmrig.exe", "exe": "C:\\Temp\\xmrig.exe", "user": "SYSTEM"}),
    processes("b", {"pid": 9, "name": "Chrome.exe", "user": "ali"}, {"pid": 10, "name": "sqlservr.exe"}),
    processes("c", {"pid": 3, "name": "chrome.exe"}),
    sockets("a", [{"remote_ip": "8.8.8.8", "remote_port": 443, "process": "chrome.exe", "pid": 44},
                  {"remote_ip": "8.8.8.8", "remote_port": 443, "process": "chrome.exe", "pid": 44},
                  {"remote_ip": "203.0.113.9", "remote_port": 4444, "process": "xmrig.exe", "pid": 7},
                  {"remote_ip": "127.0.0.1", "remote_port": 5000, "process": "x"}],
            [{"protocol": "TCP", "ip": "0.0.0.0", "port": 3389, "process": "svchost.exe"},
             {"protocol": "TCP", "ip": "127.0.0.1", "port": 9000, "process": "dev"}]),
    sockets("b", [{"remote_ip": "8.8.8.8", "remote_port": 443, "process": "chrome.exe"},
                  {"remote_ip": "10.0.0.5", "remote_port": 1433, "process": "app"}],
            [{"protocol": "TCP", "ip": "0.0.0.0", "port": 443, "process": "nginx"},
             {"protocol": "TCP", "ip": "0.0.0.0", "port": 3389, "process": "svchost.exe"}]),
    Snap("c", "C", "security", {"startup_items": [{"name": "Updater", "command": "C:\\Temp\\xmrig.exe -o pool"}]}, NOW),
]


def test_hunt_finds_a_term_in_everything_the_fleet_reports():
    result = fleet.hunt(FLEET, "XMRIG")

    assert result["counts"] == {"process": 1, "connection": 1, "listening": 0, "startup": 1}
    assert result["hosts"] == 2 and result["total"] == 3 and not result["truncated"]
    assert {(item["type"], item["host_id"]) for item in result["items"]} == {("process", "a"), ("connection", "a"), ("startup", "c")}
    assert fleet.hunt(FLEET, "8.8.8.8")["counts"]["connection"] == 3
    assert fleet.hunt(FLEET, "  ")["total"] == 0


def test_hunt_matches_a_number_exactly_as_a_port_or_process_identifier():
    result = fleet.hunt(FLEET, "44")

    # The process and the connections of PID 44, not port 443, 4444 or 1433.
    assert result["counts"] == {"process": 1, "connection": 2, "listening": 0, "startup": 0}
    assert fleet.hunt(FLEET, "3389")["counts"]["listening"] == 2
    assert fleet.hunt(FLEET, "chrome", limit=2)["truncated"] is True


def test_exposure_lists_ports_open_to_other_computers():
    result = fleet.exposure(FLEET, DEFAULTS)

    assert result["hosts"] == 2 and result["ports"] == 2 and result["risky"] == 1
    remote_desktop, web = result["items"]
    assert remote_desktop["port"] == 3389 and remote_desktop["risky"] and remote_desktop["host_count"] == 2
    assert web["port"] == 443 and web["processes"] == ["nginx"]
    # The port that only listens on the loopback address is not exposed.
    assert all(item["port"] != 9000 for item in result["items"])


def test_process_inventory_points_at_what_runs_on_one_host_only():
    result = fleet.process_inventory(FLEET, DEFAULTS)
    by_name = {item["name"].lower(): item for item in result["items"]}

    assert result["hosts"] == 3 and result["programs"] == 3
    assert by_name["chrome.exe"]["host_count"] == 3 and not by_name["chrome.exe"]["rare"]
    assert by_name["sqlservr.exe"]["rare"] and not by_name["sqlservr.exe"]["flagged"]
    assert by_name["xmrig.exe"]["flagged"]
    assert result["items"][0]["name"] == "xmrig.exe"
    # Two hosts cannot tell a rare program from a common one.
    assert fleet.process_inventory(FLEET[:2], DEFAULTS)["rare"] == 0


def test_network_map_joins_hosts_that_talk_to_the_same_address():
    watch = {**DEFAULTS, "blocked_addresses": ["10.0.0.0/24"]}
    result = fleet.network_map(FLEET, watch)
    by_address = {item["address"]: item for item in result["items"]}

    assert result["endpoints"] == 3 and result["hosts"] == 2 and result["connections"] == 5 and result["shared"] == 1
    assert by_address["8.8.8.8"]["host_count"] == 2 and by_address["8.8.8.8"]["scope"] == "public"
    assert by_address["10.0.0.5"]["flag"] == "blocked" and by_address["10.0.0.5"]["scope"] == "internal"
    assert by_address["203.0.113.9"]["flag"] == "port"
    assert "127.0.0.1" not in by_address
    graph = result["graph"]
    assert {host["id"] for host in graph["hosts"]} == {"a", "b"}
    assert {(edge["host_id"], edge["address"], edge["connections"]) for edge in graph["edges"]} == {
        ("a", "8.8.8.8", 2), ("b", "8.8.8.8", 1), ("a", "203.0.113.9", 1), ("b", "10.0.0.5", 1),
    }


def test_fleet_posture_ranks_hosts_and_failing_checks():
    snapshots = [
        Snap("a", "A", "security", {"firewall": {"enabled": True}, "antivirus": {"enabled": True}}),
        Snap("b", "B", "security", {"firewall": {"enabled": False}, "antivirus": {"enabled": True}}),
        Snap("b", "B", "connections", {"listening": [{"ip": "0.0.0.0", "port": 23}]}),
    ]
    result = fleet.fleet_posture([("a", "A"), ("b", "B"), ("c", "C")], snapshots, {}, DEFAULTS)

    # The host that has not reported an audit yet is left out instead of counting as zero.
    assert result["hosts"] == 3 and result["evaluated"] == 2
    assert [row["hostname"] for row in result["items"]] == ["B", "A"]
    assert result["items"][0]["score"] == 40 and result["items"][1]["score"] == 100
    assert result["average"] == 70 and result["grade"] == "C"
    assert result["grades"] == {"A": 1, "B": 0, "C": 0, "D": 1, "F": 0}
    assert [item["key"] for item in result["failing"]] == ["firewall", "services"]
    assert fleet.fleet_posture([], [], {}, DEFAULTS)["average"] is None


def test_risk_trend_replays_when_alerts_were_open():
    start, end = NOW - timedelta(hours=4), NOW
    alerts = [
        ("a", "critical", NOW - timedelta(hours=3), NOW - timedelta(hours=1)),
        ("a", "high", NOW - timedelta(hours=3), None),
        ("b", "medium", NOW - timedelta(days=2), None),
    ]
    points = fleet.risk_trend(alerts, 2, start, end, buckets=4)

    assert [point["t"] for point in points] == [NOW - timedelta(hours=hours) for hours in (3, 2, 1, 0)]
    assert [point["highest"] for point in points] == [65, 65, 25, 25]
    assert [point["average"] for point in points] == [37.5, 37.5, 17.5, 17.5]
    assert [point["alerts"] for point in points] == [3, 3, 2, 2]
    assert [point["serious"] for point in points] == [2, 2, 1, 1]
    empty = fleet.risk_trend([], 0, start, end, buckets=2)[0]
    assert empty == {"t": NOW - timedelta(hours=2), "average": 0.0, "highest": 0, "alerts": 0, "serious": 0}


def alert(severity, status, opened_minutes_ago, acknowledged=None, resolved=None, by=None):
    opened = NOW - timedelta(minutes=opened_minutes_ago)
    return SimpleNamespace(
        severity=severity, status=status, first_seen=opened,
        acknowledged_at=opened + timedelta(minutes=acknowledged) if acknowledged is not None else None,
        resolved_at=opened + timedelta(minutes=resolved) if resolved is not None else None, resolved_by=by,
    )


def test_response_metrics_separate_people_from_the_system():
    alerts = [
        alert("critical", "resolved", 300, acknowledged=2, resolved=10, by="admin"),
        alert("critical", "resolved", 200, acknowledged=4, resolved=30, by="admin"),
        alert("high", "resolved", 100, resolved=50, by="admin"),
        alert("medium", "resolved", 90, resolved=1, by="sistem"),
        alert("high", "acknowledged", 80, acknowledged=6),
        alert("low", "open", 2 * 24 * 60),
        alert("low", "open", 30),
    ]
    result = fleet.response_metrics(alerts, NOW)

    assert result["opened"] == 7 and result["closed_by_system"] == 1 and result["closed_by_operator"] == 3
    assert result["acknowledge"] == {"count": 3, "median_seconds": 240, "mean_seconds": 240}
    assert result["resolve"]["median_seconds"] == 1800
    assert result["resolve_by_severity"]["critical"]["mean_seconds"] == 1200
    assert result["waiting"] == 2 and result["waiting_over_day"] == 1
    assert result["oldest_waiting_seconds"] == 2 * 24 * 3600
    assert fleet.response_metrics([], NOW)["resolve"] == {"count": 0, "median_seconds": None, "mean_seconds": None}

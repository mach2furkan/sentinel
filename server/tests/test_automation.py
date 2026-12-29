"""Custom rules, indicators, threshold profiles, maintenance plans and the backup of the settings."""

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app import automation, policy
from app.automation import IndicatorView, Matcher, PlanView, State
from app.models import utcnow

from .conftest import AgentSession

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)  # a Monday


@pytest.fixture(autouse=True)
def clean(client, admin):
    """Rules, indicators, profiles and plans act on every host, so each test removes the ones it made."""
    yield
    for path, key in (("rules", "id"), ("plans", "id")):
        for item in client.get(f"/api/automation/{path}", headers=admin).json():
            client.delete(f"/api/automation/{path}/{item[key]}", headers=admin)
    for item in client.get("/api/automation/profiles", headers=admin).json()["profiles"]:
        client.delete(f"/api/automation/profiles/{item['tag']}", headers=admin)
    for item in client.get("/api/automation/indicators", params={"limit": 500}, headers=admin).json()["items"]:
        client.delete(f"/api/automation/indicators/{item['id']}", headers=admin)


def view(kind="ip", value="203.0.113.9", number=1, expires=None) -> IndicatorView:
    return IndicatorView(number, kind, value, "high", "", expires)


def log_event(message: str, **details) -> dict:
    return {"id": uuid.uuid4().hex, "category": "log", "severity": "low", "message": message, "details": details}


def active(client, headers, agent) -> dict[str, dict]:
    items = client.get("/api/alerts", params={"host_id": agent.host_id, "status": "active"}, headers=headers).json()["items"]
    return {item["rule_key"]: item for item in items}


def tag(client, admin, agent, *names: str) -> None:
    assert client.put(f"/api/hosts/{agent.host_id}/tags", json={"tags": list(names)}, headers=admin).status_code == 200


# Pure functions --------------------------------------------------------------------


def test_profiles_replace_only_their_own_values():
    general = {"cpu_percent": 90, "disk_percent": 90}
    profiles = (("kritik", {"cpu_percent": 70}), ("sunucu", {"cpu_percent": 95, "disk_percent": 80}))
    assert automation.apply_profiles(general, profiles, frozenset()) is general
    assert automation.apply_profiles(general, profiles, frozenset({"sunucu"})) == {"cpu_percent": 95, "disk_percent": 80}
    both = automation.apply_profiles(general, profiles, frozenset({"kritik", "sunucu"}))
    assert both == {"cpu_percent": 70, "disk_percent": 80}, "the first tag by name decides"


def test_a_plan_window_runs_past_midnight_in_its_own_zone():
    # Sundays 23:00 for two hours in UTC+3, which is 20:00 to 22:00 UTC.
    plan = PlanView(1, "Gece", "", (7,), 23 * 60, 120, 180)
    sunday = datetime(2026, 12, 27, 20, 0, tzinfo=timezone.utc)
    assert automation.plan_window(plan, sunday - timedelta(seconds=1)) is None
    start, end = automation.plan_window(plan, sunday)
    assert (start, end) == (sunday, sunday + timedelta(hours=2))
    assert automation.plan_window(plan, sunday + timedelta(minutes=90)), "after midnight local time, still Sunday's window"
    assert automation.plan_window(plan, sunday + timedelta(hours=2)) is None
    assert automation.next_window(plan, sunday) == sunday + timedelta(days=7)
    assert automation.next_window(plan, sunday - timedelta(hours=1)) == sunday


def test_a_plan_covers_the_hosts_of_its_tag():
    def state(plan_tag):
        return State({"h1": frozenset({"sunucu"})}, (), (PlanView(1, "P", plan_tag, (1,), 0, 1440, 0),), (), ())

    assert automation.planned_until(state("sunucu"), "h1", NOW) == datetime(2026, 12, 29, tzinfo=timezone.utc)
    assert automation.planned_until(state("sunucu"), "h2", NOW) is None
    assert automation.planned_until(state(""), "h2", NOW) is not None


def test_episodes_count_what_would_have_been_alerts():
    def at(*minutes):
        return [NOW + timedelta(minutes=value) for value in minutes]

    window = timedelta(minutes=10)
    assert automation.episodes([], 1, window) == 0
    assert automation.episodes(at(0, 1, 2), 1, window) == 1
    assert automation.episodes(at(0, 30, 60), 1, window) == 3
    assert automation.episodes(at(0, 1), 3, window) == 0
    assert automation.episodes(at(0, 1, 2, 3, 4), 3, window) == 1, "a continuing burst is one alert"
    assert automation.episodes(at(0, 1, 2, 60, 61, 62), 3, window) == 2


def test_indicators_are_normalized():
    normal = automation.normalize_indicator
    assert normal("ip", " ::ffff:203.0.113.9 ") == "203.0.113.9"
    assert normal("ip", "203.0.113.77/24") == "203.0.113.0/24"
    assert normal("ip", "2001:DB8::1") == "2001:db8::1"
    assert normal("process", r"C:\Temp\Mimikatz.EXE") == "mimikatz"
    assert normal("sha256", "AB" * 32) == "ab" * 32
    assert normal("user", " Ayse ") == "ayse"
    for kind, value in (("ip", "sunucu"), ("ip", "0.0.0.0/0"), ("sha256", "abc"), ("process", "x"), ("user", " "), ("alan", "a.b")):
        with pytest.raises(ValueError):
            normal(kind, value)


def test_a_list_of_indicators_is_read_line_by_line():
    digest = "a" * 64
    items, rejected = automation.parse_indicators(
        f"# açıklama\n203.0.113.9, komuta sunucusu\n\n203.0.113.9\n198.51.100.0/24\n2001:db8::5\n{digest}\n"
        "süreç: Mimikatz.exe, kimlik hırsızı\nhesap: eski.personel\nbozuk-satır\n"
    )
    assert items == [
        ("ip", "203.0.113.9", "komuta sunucusu"), ("ip", "198.51.100.0/24", ""), ("ip", "2001:db8::5", ""),
        ("sha256", digest, ""), ("process", "mimikatz", "kimlik hırsızı"), ("user", "eski.personel", ""),
    ]
    assert [(item["line"], item["text"]) for item in rejected] == [(10, "bozuk-satır")]


def test_the_matcher_knows_addresses_networks_names_and_expiry():
    matcher = Matcher((
        view(), view(value="198.51.100.0/24", number=2), view("process", "mimikatz", 3), view("user", "ayse", 4),
        view("sha256", "ab" * 32, 5), view(value="192.0.2.1", number=6, expires=NOW),
    ), NOW)
    assert matcher.address("::ffff:203.0.113.9").id == 1 and matcher.address("198.51.100.7").id == 2
    assert matcher.address("192.0.2.1") is None, "expired"
    assert matcher.address("2001:db8::1") is None and matcher.address("yerel") is None and matcher.address(None) is None
    assert matcher.process("MIMIKATZ.exe").id == 3 and matcher.process("mimikatz2") is None
    assert matcher.user("KURUM\\Ayse").id == 4 and matcher.digest("AB" * 32).id == 5
    assert not Matcher((view(expires=NOW),), NOW)


# Custom rules -------------------------------------------------------------------------


def test_a_custom_rule_raises_an_alert(client, admin, agent):
    body = {"name": "Yedekleme hatası", "severity": "high", "category": "log", "contains": "%100 yedek_"}
    rule = client.post("/api/automation/rules", json=body, headers=admin)
    assert rule.status_code == 201, rule.text
    key = f"evt.custom:{rule.json()['id']}"
    agent.ingest(events=[log_event("100 yedekX alınamadı")])
    assert key not in active(client, admin, agent), "wildcards of the query language are plain characters"
    agent.ingest(events=[log_event("Gece %100 YEDEK_ alınamadı")])
    alert = active(client, admin, agent)[key]
    assert (alert["title"], alert["severity"], alert["category"]) == ("Yedekleme hatası", "high", "custom")
    listed = client.get("/api/automation/rules", headers=admin).json()[0]
    assert listed["active_alerts"] == 1 and listed["alerts_30d"] == 1


def test_a_threshold_counts_the_window_and_ignores_repeats(client, admin, agent):
    body = {"name": "Üç hata", "username": "ayse", "contains": "kart", "threshold": 3, "window_minutes": 10}
    key = f"evt.custom:{client.post('/api/automation/rules', json=body, headers=admin).json()['id']}"
    old = {**log_event("kart hatası", user="ayse"), "ts": (utcnow() - timedelta(minutes=30)).isoformat()}
    first = log_event("kart hatası", user="KURUM\\ayse")
    agent.ingest(events=[old, first])
    agent.ingest(events=[first, log_event("kart hatası", user="ayseg")])
    agent.ingest(events=[log_event("kart hatası", user="ayse")])
    assert key not in active(client, admin, agent), "two in the window: the old, repeated and foreign ones do not count"
    agent.ingest(events=[log_event("kart hatası", user="Ayse")])
    assert active(client, admin, agent)[key]["details"]["count"] == 3


def test_a_rule_can_be_limited_to_a_tag_and_switched_off(client, admin, agent):
    body = {"name": "Yalnız kasa", "contains": "kasa olayı", "tag": "Kasa"}
    rule = client.post("/api/automation/rules", json=body, headers=admin).json()
    assert rule["tag"] == "kasa"
    agent.ingest(events=[log_event("kasa olayı")])
    assert not active(client, admin, agent)
    tag(client, admin, agent, "kasa")
    client.put(f"/api/automation/rules/{rule['id']}", json={**body, "enabled": False}, headers=admin)
    agent.ingest(events=[log_event("kasa olayı")])
    assert not active(client, admin, agent)
    client.put(f"/api/automation/rules/{rule['id']}", json=body, headers=admin)
    agent.ingest(events=[log_event("kasa olayı")])
    assert f"evt.custom:{rule['id']}" in active(client, admin, agent)


def test_a_rule_is_tried_on_past_events_without_a_trace(client, admin, viewer, agent):
    agent.ingest(events=[log_event("deneme-izi bir"), log_event("deneme-izi iki")])
    body = {"name": "Deneme izi", "contains": "deneme-izi", "threshold": 2}
    result = client.post("/api/automation/rules/preview", params={"days": 1}, json=body, headers=admin).json()
    assert (result["events"], result["alerts"], result["truncated"]) == (2, 1, False)
    assert result["hosts"][0]["host_id"] == agent.host_id and len(result["samples"]) == 2
    assert client.get("/api/automation/rules", headers=admin).json() == [] and not active(client, admin, agent)
    assert client.post("/api/automation/rules/preview", json=body, headers=viewer).status_code == 403


def test_rules_are_validated(client, admin, viewer):
    url = "/api/automation/rules"
    for body in ({"name": "Boş kural"}, {"name": "Uyarı", "category": "alert"}, {"name": "x", "contains": "a"},
                 {"name": "Eşik", "contains": "a", "threshold": 0}, {"name": "Etiket", "contains": "a", "tag": "iki kelime"}):
        assert client.post(url, json=body, headers=admin).status_code == 422, body
    good = {"name": "Tek ad", "contains": "a"}
    assert client.post(url, json=good, headers=viewer).status_code == 403
    assert client.post(url, json=good, headers=admin).status_code == 201
    assert client.post(url, json=good, headers=admin).status_code == 409
    other = client.post(url, json={"name": "Öteki ad", "contains": "a"}, headers=admin).json()
    assert client.put(f"{url}/{other['id']}", json=good, headers=admin).status_code == 409
    assert client.put(f"{url}/999999", json=good, headers=admin).status_code == 404
    assert client.delete(f"{url}/999999", headers=admin).status_code == 404


# Indicators ------------------------------------------------------------------------------


def test_indicators_match_live_reports_and_close_by_themselves(client, admin, agent):
    text = "203.0.113.50, komuta sunucusu\nsüreç: kotu.exe\nhesap: hayalet"
    result = client.post("/api/automation/indicators/import", json={"text": text, "severity": "critical"}, headers=admin).json()
    assert (result["added"], result["existing"], result["rejected_count"]) == (3, 0, 0)
    connection = {"remote_ip": "203.0.113.50", "remote_port": 443, "process": "curl", "status": "ESTABLISHED"}
    agent.ingest(
        processes=[{"pid": 5, "name": "KOTU.EXE"}], connections=[connection], listening=[],
        sessions=[{"user": "hayalet", "terminal": "tty1", "origin": ""}],
    )
    found = active(client, admin, agent)
    assert {"ioc.ip:203.0.113.50", "ioc.process:kotu", "ioc.user:hayalet"} <= set(found)
    assert found["ioc.ip:203.0.113.50"]["severity"] == "critical"
    assert "komuta sunucusu" in found["ioc.ip:203.0.113.50"]["description"]
    listed = client.get("/api/automation/indicators", params={"q": "203.0"}, headers=admin).json()
    assert listed["total"] == 1 and listed["items"][0]["alerts"] == 1
    agent.ingest(processes=[], connections=[], listening=[], sessions=[])
    assert not [key for key in active(client, admin, agent) if key.startswith("ioc.")]


def test_indicators_match_event_records(client, admin, agent):
    digest = "c" * 64
    for kind, value in (("ip", "198.51.100.0/24"), ("sha256", digest)):
        assert client.post("/api/automation/indicators", json={"kind": kind, "value": value}, headers=admin).status_code == 201
    agent.ingest(events=[
        log_event("Başarısız oturum", kind="auth_failure", user="a", address="198.51.100.20"),
        {"id": uuid.uuid4().hex, "category": "integrity", "severity": "high", "message": "Dosya değişti",
         "details": {"path": "/etc/x", "action": "modified", "new_sha256": digest}},
    ])
    assert {"evt.ioc.ip:198.51.100.0/24", f"evt.ioc.sha256:{digest}"} <= set(active(client, admin, agent))


def test_a_new_indicator_is_searched_in_what_is_stored(client, admin, agent):
    agent.ingest(
        processes=[{"pid": 1, "name": "gecmis-arac", "cpu": 5, "mem": 1}],
        connections=[{"remote_ip": "192.0.2.200", "remote_port": 80, "process": "x"}], listening=[],
        events=[log_event("Oturum denemesi", user="gizli.hesap", address="192.0.2.201")],
    )
    client.post("/api/automation/indicators/import", json={
        "text": "192.0.2.200\n192.0.2.201\nsüreç: gecmis-arac\nhesap: gizli.hesap"}, headers=admin)
    result = client.get("/api/automation/indicators/scan", params={"days": 1}, headers=admin).json()
    sources = {(hit["indicator"], hit["source"]) for hit in result["hits"] if hit["host_id"] == agent.host_id}
    assert sources == {("192.0.2.200", "connection"), ("192.0.2.201", "event"), ("gecmis-arac", "process"),
                       ("gecmis-arac", "history"), ("gizli.hesap", "event")}
    assert result["matched"] == 4 and result["indicators"] == 4
    assert not [key for key in active(client, admin, agent) if "ioc." in key], "a search opens no alerts"


def test_indicators_are_validated(client, admin, viewer):
    url = "/api/automation/indicators"
    good = {"kind": "ip", "value": "203.0.113.1"}
    assert client.post(url, json=good, headers=viewer).status_code == 403
    assert client.post(url, json=good, headers=admin).status_code == 201
    assert client.post(url, json=good, headers=admin).status_code == 409
    assert client.post(url, json={"kind": "ip", "value": "0.0.0.0/0"}, headers=admin).status_code == 422
    rejected = client.post(f"{url}/import", json={"text": "203.0.113.1\nolmaz"}, headers=admin).json()
    assert (rejected["added"], rejected["existing"], rejected["rejected"][0]["line"]) == (0, 1, 2)
    expired = {"kind": "ip", "value": "203.0.113.2", "expires_at": (utcnow() - timedelta(days=1)).isoformat()}
    client.post(url, json=expired, headers=admin)
    items = {item["value"]: item for item in client.get(url, headers=admin).json()["items"]}
    assert items["203.0.113.2"]["expired"] and not items["203.0.113.1"]["expired"]


# Profiles and plans ---------------------------------------------------------------------------


def test_a_profile_changes_the_limits_of_its_hosts(client, admin, viewer, agent):
    other = AgentSession(client, "machine-profil-diger", "PC-diger")
    tag(client, admin, agent, "depo")
    url = "/api/automation/profiles/Depo"
    assert client.put(url, json={"overrides": {"disk_percent": 50}}, headers=viewer).status_code == 403
    assert client.put(url, json={"overrides": {"blocked_addresses": 1}}, headers=admin).status_code == 422
    assert client.put(url, json={"overrides": {"disk_percent": -1}}, headers=admin).status_code == 422
    assert client.put(url, json={"overrides": {"disk_percent": 50}}, headers=admin).json()["tag"] == "depo"
    metrics = {"cpu_percent": 5, "mem_percent": 5, "disks": [{"mount": "/", "percent": 60}]}
    for session in (agent, other):
        session.ingest(metrics=metrics)
    assert any(key.startswith("perf.disk") for key in active(client, admin, agent))
    assert not any(key.startswith("perf.disk") for key in active(client, admin, other))
    checks = {c["key"]: c["status"] for c in client.get(f"/api/hosts/{agent.host_id}/posture", headers=admin).json()["checks"]}
    assert checks["disk"] == "fail"
    listed = client.get("/api/automation/profiles", headers=admin).json()["profiles"][0]
    assert listed["hosts"] == 1 and listed["overrides"] == {"disk_percent": 50}
    client.delete("/api/automation/profiles/depo", headers=admin)
    agent.ingest(metrics=metrics)
    assert not any(key.startswith("perf.disk") for key in active(client, admin, agent))


def test_a_plan_silences_its_hosts_while_the_window_is_open(client, admin, viewer, agent):
    tag(client, admin, agent, "planli")
    body = {"name": "Haftalık bakım", "tag": "planli", "days": [1, 2, 3, 4, 5, 6, 7], "start_minute": 0, "duration_minutes": 1440}
    assert client.post("/api/automation/plans", json=body, headers=viewer).status_code == 403
    assert client.post("/api/automation/plans", json={**body, "days": []}, headers=admin).status_code == 422
    plan = client.post("/api/automation/plans", json=body, headers=admin).json()
    assert plan["active_until"] and plan["hosts"] == 1
    cleared = {**log_event("Günlük temizlendi", kind="audit_cleared")}
    agent.ingest(events=[cleared])
    assert not active(client, admin, agent)
    assert client.get(f"/api/hosts/{agent.host_id}", headers=admin).json()["planned_until"]
    stopped = client.put(f"/api/automation/plans/{plan['id']}", json={**body, "enabled": False}, headers=admin).json()
    assert stopped["active_until"] is None and stopped["next_start"] is None
    agent.ingest(events=[log_event("Günlük temizlendi", kind="audit_cleared")])
    assert "evt.log.audit_cleared" in active(client, admin, agent)
    assert client.get(f"/api/hosts/{agent.host_id}", headers=admin).json()["planned_until"] is None


# Backup ------------------------------------------------------------------------------------------


def test_a_backup_restores_the_settings(client, admin, viewer):
    client.post("/api/automation/rules", json={"name": "Yedekli kural", "contains": "x"}, headers=admin)
    client.post("/api/automation/indicators", json={"kind": "user", "value": "yedek"}, headers=admin)
    client.put("/api/automation/profiles/yedek", json={"overrides": {"cpu_percent": 70}}, headers=admin)
    plan = {"name": "Yedekli plan", "days": [7], "start_minute": 60, "duration_minutes": 60}
    client.post("/api/automation/plans", json=plan, headers=admin)
    assert client.get("/api/automation/backup", headers=viewer).status_code == 403
    backup = client.get("/api/automation/backup", headers=admin).json()
    assert backup["format"] == 1 and "users" not in backup and "enrollment" not in str(backup).lower()

    rule = client.get("/api/automation/rules", headers=admin).json()[0]
    client.put(f"/api/automation/rules/{rule['id']}", json={"name": "Yedekli kural", "contains": "değişti"}, headers=admin)
    client.delete("/api/automation/profiles/yedek", headers=admin)
    assert client.post("/api/automation/backup", json=backup, headers=viewer).status_code == 403
    counts = client.post("/api/automation/backup", json=backup, headers=admin).json()
    assert (counts["rules"], counts["profiles"], counts["plans"], counts["indicators"], counts["sla"]) == (1, 1, 1, 0, True)
    restored = client.get("/api/automation/rules", headers=admin).json()
    assert [(item["id"], item["contains"]) for item in restored] == [(rule["id"], "x")]
    assert client.get("/api/automation/profiles", headers=admin).json()["profiles"][0]["overrides"] == {"cpu_percent": 70}


def test_a_broken_backup_changes_nothing(client, admin):
    good = {"name": "Yarım kural", "contains": "x"}
    for document in ({}, {"format": 2}, {"format": 1, "rules": [good, {"name": "kötü"}]},
                     {"format": 1, "rules": [good], "thresholds": {"cpu_percent": "çok"}},
                     {"format": 1, "rules": [good], "profiles": {"iki kelime": {"overrides": {"cpu_percent": 5}}}}):
        response = client.post("/api/automation/backup", json=document, headers=admin)
        assert response.status_code == 422 and isinstance(response.json()["detail"], str), document
    assert client.get("/api/automation/rules", headers=admin).json() == []
    assert policy.current("sla") == policy.SLA_DEFAULTS

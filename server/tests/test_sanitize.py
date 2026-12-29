"""Normalization of agent reports: pure functions first, then the same inputs through the HTTP API."""

import json
from datetime import datetime, timedelta, timezone

import pytest

from app import sanitize
from app.api import auth
from app.config import Settings, published_secrets
from app.models import utcnow
from app.schemas import IngestPayload
from app.security import hash_password, verify_password

from .test_api import active_alerts

NOW = datetime(2026, 12, 14, 9, 0, tzinfo=timezone.utc)


def test_text_removes_nul_characters_and_respects_the_column_size():
    assert sanitize.text("a\x00b", 10) == "ab"
    assert sanitize.text("x" * 300, 255) == "x" * 255
    assert sanitize.text(None, 10) == ""
    assert sanitize.text(42, 10) == "42"


@pytest.mark.parametrize("value", [None, "abc", "nan", "inf", float("nan"), float("-inf"), [1], {"a": 1}, True])
def test_values_that_are_not_finite_numbers_are_missing(value):
    assert sanitize.optional_number(value) is None
    assert sanitize.number(value) == 0.0
    assert sanitize.number(value, 7.0) == 7.0


def test_numbers_are_read_from_numeric_text_and_clamped_to_the_column_range():
    assert sanitize.number("12.5") == 12.5
    assert sanitize.integer(41.9) == 41
    assert sanitize.integer(-5) == 0
    assert sanitize.integer(1e20) == sanitize.INT32_MAX
    assert sanitize.integer("inf") == 0
    assert sanitize.integer(2**40, 0, sanitize.INT64_MAX) == 2**40


def test_clean_json_repairs_strings_keys_and_numbers_at_every_level():
    cleaned = sanitize.clean_json({"a\x00": ["x\x00y", float("inf"), {"n": float("nan"), "ok": 1.5}], 5: "five"})
    assert cleaned == {"a": ["xy", None, {"n": None, "ok": 1.5}], "5": "five"}
    json.dumps(cleaned, allow_nan=False)


def test_clean_json_cuts_off_structures_nested_beyond_the_limit():
    nested: dict = {}
    cursor = nested
    for _ in range(sanitize.MAX_DEPTH + 5):
        cursor["child"] = {}
        cursor = cursor["child"]
    depth, cursor = 0, sanitize.clean_json(nested)
    while cursor is not None:
        cursor = cursor.get("child")
        depth += 1
    assert depth == sanitize.MAX_DEPTH


@pytest.mark.parametrize("value", [
    {"a": "x\x00y"}, {"a": [1.0, float("nan")]}, {"a": {"b": float("inf")}}, {"k\x00": 1}, {"a": "NaN adında süreç"},
])
def test_fast_path_finds_everything_the_repair_pass_would_change(value):
    assert sanitize.storable(value) == sanitize.clean_json(value)
    json.dumps(sanitize.storable(value), allow_nan=False)


def test_clean_report_is_returned_as_it_is_without_a_copy():
    report = {"metrics": {"cpu_percent": 12.5, "disks": [{"mount": "C:\\", "percent": 40}]}, "ad": "Çağrı\\u0041"}
    assert sanitize.storable(report) is report


def test_normalizing_metrics_leaves_the_reported_object_unchanged():
    reported = {"cpu_percent": "x", "disks": [{"mount": "C:", "percent": "y"}], "gpu": {"util_percent": "z"}}
    snapshot = json.loads(json.dumps(reported))
    sanitize.metrics(reported)
    sanitize.security({"firewall": {"profiles": [1]}})
    assert reported == snapshot


def test_metrics_and_security_sections_get_the_shape_the_rules_read():
    metrics = sanitize.metrics({"cpu_percent": 5, "disks": [{"mount": "C:"}, 7, "x"], "gpu": [1], "temperature_c": "sıcak"})
    assert metrics["disks"] == [{"mount": "C:"}]
    assert metrics["gpu"] is None and metrics["temperature_c"] is None
    assert sanitize.metrics({})["disks"] == []

    security = sanitize.security({"firewall": {"enabled": False, "profiles": [{"name": "Public"}, 3]}, "antivirus": "yok",
                                  "startup_items": "liste değil"})
    assert security["firewall"]["profiles"] == [{"name": "Public"}]
    assert security["antivirus"] == {} and security["startup_items"] == []
    assert "updates" not in security


def test_event_time_assumes_utc_and_never_lies_in_the_future():
    assert sanitize.event_time(None, NOW) == NOW
    assert sanitize.event_time(datetime(2026, 12, 14, 8, 0), NOW) == NOW - timedelta(hours=1)
    assert sanitize.event_time(NOW + timedelta(days=400), NOW) == NOW
    earlier = NOW - timedelta(minutes=3)
    assert sanitize.event_time(earlier, NOW) == earlier


def test_payload_schema_shortens_fields_instead_of_rejecting_the_report():
    payload = IngestPayload.model_validate({
        "system": {"hostname": "h" * 400, "arch": None, "cpu_cores": 2**40, "memory_total": "çok"},
        "processes": [{"name": "a\x00b"}, "kayıt değil"],
        "events": [{"category": "c" * 50, "severity": None, "message": "m" * 3000, "details": {"k": "v\x00"}}],
    })
    assert len(payload.system.hostname) == 255 and payload.system.arch == ""
    assert payload.system.cpu_cores == sanitize.INT32_MAX and payload.system.memory_total == 0
    assert payload.processes == [{"name": "ab"}]
    event = payload.events[0]
    assert len(event.category) == 32 and len(event.message) == 2000 and event.details == {"k": "v"}


def test_passwords_longer_than_the_bcrypt_limit_are_hashed_in_full():
    long_password = "ş" * 100
    hashed = hash_password(long_password)
    assert verify_password(long_password, hashed)
    assert not verify_password("ş" * 99, hashed)
    assert verify_password("kısa-parola", hash_password("kısa-parola"))


# The same inputs through the API: each of these used to end in a server error --------------

MALFORMED_REPORTS = {
    "ana bilgisayar adı sütundan uzun": {"system": {"hostname": "h" * 400, "os_name": "o" * 100, "arch": "a" * 64}},
    "çekirdek sayısı 32 bitten büyük": {"system": {"hostname": "a", "cpu_cores": 2**40}},
    "disk listesi metin": {"metrics": {"cpu_percent": 1, "disks": "abc"}},
    "disk listesinde sayı": {"metrics": {"cpu_percent": 1, "disks": [1, 2]}},
    "gpu alanı liste": {"metrics": {"cpu_percent": 1, "gpu": [1]}},
    "sıcaklık metin": {"metrics": {"cpu_percent": 1, "temperature_c": "abc"}},
    "süreç sayısı sütundan büyük": {"metrics": {"cpu_percent": 1, "process_count": 1e20}},
    "sonsuz ölçüm": {"metrics": {"cpu_percent": "inf", "process_count": "inf", "connection_count": "nan"}},
    "sonsuz port": {"connections": [{"remote_ip": "8.8.8.8", "remote_port": "inf"}], "listening": [{"port": "nan"}]},
    "güvenlik bölümleri yanlış türde": {"security": {"firewall": [1], "antivirus": "x", "updates": 3}},
    "profil listesinde sayı": {"security": {"firewall": {"enabled": False, "profiles": [1]}}},
    "olay mesajında NUL": {"events": [{"category": "agent", "message": "a\x00b"}]},
    "olay ayrıntısında NUL": {"events": [{"category": "agent", "message": "ab", "details": {"k\x00": "a\x00b"}}]},
    "süreç adında NUL": {"processes": [{"name": "a\x00b", "pid": 1}]},
    "sınırdan uzun olay mesajı": {"events": [{"category": "agent", "message": "m" * 3000}]},
    "kayıt olmayan süreç girdisi": {"processes": [{"name": "a", "pid": 1}, "metin", 5]},
}


@pytest.mark.parametrize("name", list(MALFORMED_REPORTS))
def test_malformed_report_is_accepted_and_the_host_stays_usable(client, admin, agent, name):
    response = client.post("/api/agent/ingest", json=MALFORMED_REPORTS[name], headers=agent.headers)
    assert response.status_code == 200, response.text
    assert client.get(f"/api/hosts/{agent.host_id}", headers=admin).status_code == 200
    assert client.get("/api/events", params={"host_id": agent.host_id}, headers=admin).status_code == 200
    agent.ingest(metrics={"cpu_percent": 5, "mem_percent": 40})


def test_nan_and_infinity_literals_in_the_request_body_are_stored_as_missing(client, admin, agent):
    body = b'{"metrics": {"cpu_percent": NaN, "mem_percent": Infinity, "disks": [{"mount": "/", "percent": NaN}]}}'
    response = client.post("/api/agent/ingest", content=body, headers={**agent.headers, "Content-Type": "application/json"})
    assert response.status_code == 200, response.text
    host = client.get(f"/api/hosts/{agent.host_id}", headers=admin).json()
    assert host["cpu"] is None and host["mem"] is None
    assert active_alerts(client, admin, agent.host_id) == {}


def test_readings_of_the_wrong_type_do_not_break_later_requests(client, admin, agent):
    agent.ingest(metrics={
        "cpu_percent": "yüksek", "mem_percent": [1], "process_count": {"a": 1}, "cpu_per_core": "yok",
        "disks": [{"mount": "C:", "percent": "dolu"}, {"mount": "D:", "percent": 40}], "gpu": {"util_percent": "x"},
    })
    host = client.get(f"/api/hosts/{agent.host_id}", headers=admin).json()
    assert host["cpu"] is None and host["mem"] is None and host["disk"] == 40
    assert host["metrics"]["cpu_per_core"] == [] and host["metrics"]["gpu"] == {"util_percent": None}
    assert client.get("/api/overview", headers=admin).status_code == 200
    assert client.get("/api/hosts", headers=admin).status_code == 200
    assert client.get(f"/api/hosts/{agent.host_id}/metrics", headers=admin).status_code == 200


def test_repaired_values_are_what_the_panel_shows(client, admin, agent):
    agent.ingest(
        system={"hostname": "PC\x00-ONARIM", "os_version": "v" * 400},
        events=[
            {"category": "agent", "message": "baş\x00son " + "u" * 3000, "details": {"yol": "C:\\a\x00b"}},
            {"category": "agent", "message": "ileri tarihli kayıt", "ts": "2099-01-01T00:00:00+00:00"},
            {"category": "agent", "message": "bölgesiz zaman", "ts": (utcnow() - timedelta(minutes=5)).replace(tzinfo=None).isoformat()},
        ],
    )
    host = client.get(f"/api/hosts/{agent.host_id}", headers=admin).json()
    assert host["hostname"] == "PC-ONARIM" and len(host["os_version"]) == 255

    events = client.get("/api/events", params={"host_id": agent.host_id, "limit": 50}, headers=admin).json()["items"]
    by_start = {event["message"][:6]: event for event in events}
    repaired = by_start["başson"]
    assert len(repaired["message"]) == 2000 and repaired["details"] == {"yol": "C:\\ab"}

    now = utcnow()
    future = datetime.fromisoformat(by_start["ileri "]["ts"])
    assert abs((now - future).total_seconds()) < 60
    naive = datetime.fromisoformat(by_start["bölges"]["ts"])
    assert 240 < (now - naive).total_seconds() < 360


def test_values_the_database_cannot_take_in_a_request_address_are_a_client_error(client, admin):
    assert client.get("/api/events", params={"q": "a\x00b"}, headers=admin).status_code == 400
    assert client.get("/api/hosts/a%00b", headers=admin).status_code == 400
    assert client.get("/api/events", params={"offset": 10**30}, headers=admin).status_code == 400
    assert client.post(f"/api/alerts/{10**30}/resolve", headers=admin).status_code == 400
    # The session is still usable after the failed statement.
    assert client.get("/api/hosts", headers=admin).status_code == 200


def test_sign_in_with_unusual_input_is_refused_without_a_server_error(client):
    for body in ({"username": "a\x00b", "password": "x"}, {"username": "a" * 100, "password": "p" * 500}):
        assert client.post("/api/auth/login", json=body).status_code == 401
    assert client.post("/api/auth/login", json={"username": "a" * 500, "password": "x"}).status_code == 422


def test_account_with_a_password_beyond_the_bcrypt_limit_can_sign_in(client, admin):
    password = "çöğ" * 30
    created = client.post("/api/users", json={"username": "uzun.parola", "password": password}, headers=admin)
    assert created.status_code == 201, created.text
    assert client.post("/api/auth/login", json={"username": "uzun.parola", "password": password}).status_code == 200
    assert client.post("/api/auth/login", json={"username": "uzun.parola", "password": password[:-1]}).status_code == 401
    assert client.delete(f"/api/users/{created.json()['id']}", headers=admin).status_code == 204


def test_threshold_that_is_not_a_finite_number_is_refused(client, admin):
    headers = {**admin, "Content-Type": "application/json"}
    assert client.put("/api/settings/thresholds", content=b'{"zscore": NaN}', headers=headers).status_code == 422
    assert client.put("/api/settings/thresholds", content=b'{"zscore": Infinity}', headers=headers).status_code == 422


# Sign-in hardening and secrets ------------------------------------------------------


def test_secrets_left_at_a_published_value_are_named():
    safe = Settings(secret_key="k" * 40, enrollment_key="rastgele-kayit", admin_password="uzun-bir-parola", metrics_token="")
    assert published_secrets(safe) == []

    copied = Settings(
        secret_key="degistirin-uzun-rastgele-bir-deger", enrollment_key="change-this-enrollment-key",
        admin_password="admin", metrics_token="degistirin-olcum-anahtari",
    )
    assert published_secrets(copied) == [
        "SENTINEL_SECRET_KEY", "SENTINEL_ENROLLMENT_KEY", "SENTINEL_ADMIN_PASSWORD", "SENTINEL_METRICS_TOKEN",
    ]


def test_failed_sign_in_table_stays_bounded_under_rotating_usernames(monkeypatch):
    monkeypatch.setattr(auth, "MAX_TRACKED", 50)
    monkeypatch.setattr(auth, "_failures", auth.defaultdict(list))
    for index in range(500):
        auth._note_failure(("203.0.113.9", f"kullanici-{index}"))
    assert len(auth._failures) <= 50
    assert ("203.0.113.9", "kullanici-499") in auth._failures, "the newest attempts are the ones kept"


def test_expired_failures_are_swept_before_live_ones(monkeypatch):
    monkeypatch.setattr(auth, "MAX_TRACKED", 10)
    table = auth.defaultdict(list)
    old = auth.time.monotonic() - auth.LOCKOUT_SECONDS - 1
    for index in range(10):
        table[("198.51.100.1", f"eski-{index}")] = [old]
    monkeypatch.setattr(auth, "_failures", table)
    auth._note_failure(("198.51.100.1", "yeni"))
    assert list(auth._failures) == [("198.51.100.1", "yeni")]


def test_unknown_and_known_usernames_are_both_checked_against_a_hash(client, monkeypatch):
    checked: list[str] = []
    real = auth.verify_password

    def spy(password: str, password_hash: str) -> bool:
        checked.append(password_hash)
        return real(password, password_hash)

    monkeypatch.setattr(auth, "verify_password", spy)
    assert client.post("/api/auth/login", json={"username": "hic-olmayan", "password": "x"}).status_code == 401
    assert client.post("/api/auth/login", json={"username": "admin", "password": "yanlış"}).status_code == 401
    assert len(checked) == 2 and all(value.startswith("$2") for value in checked) and checked[0] != checked[1]

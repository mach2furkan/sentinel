"""Event search on the detail fields: record kind, account and source address."""


def ingest_three(agent) -> None:
    agent.ingest(events=[
        {"category": "log", "severity": "low", "message": "Başarısız oturum açma: Ayşe",
         "details": {"kind": "auth_failure", "user": "Ayşe", "address": "10.0.0.5"}},
        {"category": "log", "severity": "medium", "message": "Yönetici yetkisi kullanıldı",
         "details": {"kind": "privilege_use", "user": "mehmet", "command": "net user"}},
        {"category": "log", "severity": "low", "message": "Uzaktan oturum açma: ayşe",
         "details": {"kind": "auth_failure", "user": "ayşe", "origin": "10.0.0.9"}},
    ])


def found(client, viewer, host_id: str, **params) -> list[str]:
    # Enrolling the agent records an event of its own; the searches here look at the log records only.
    query = {"host_id": host_id, "limit": 200, "category": "log", **params}
    response = client.get("/api/events", params=query, headers=viewer)
    assert response.status_code == 200, response.text
    return sorted(item["message"] for item in response.json()["items"])


AUTH_AYSE = "Başarısız oturum açma: Ayşe"
PRIVILEGE = "Yönetici yetkisi kullanıldı"
REMOTE_AYSE = "Uzaktan oturum açma: ayşe"


def test_kind_filter_matches_the_record_kind_only(client, viewer, agent):
    ingest_three(agent)
    assert found(client, viewer, agent.host_id, kind="auth_failure") == sorted([AUTH_AYSE, REMOTE_AYSE])
    assert found(client, viewer, agent.host_id, kind="privilege_use") == [PRIVILEGE]
    assert found(client, viewer, agent.host_id, kind="auth") == []


def test_user_filter_ignores_case(client, viewer, agent):
    ingest_three(agent)
    assert found(client, viewer, agent.host_id, user="AYŞE") == sorted([AUTH_AYSE, REMOTE_AYSE])
    assert found(client, viewer, agent.host_id, user="MEHMET") == [PRIVILEGE]


def test_address_filter_reads_address_and_origin(client, viewer, agent):
    ingest_three(agent)
    assert found(client, viewer, agent.host_id, address="10.0.0.5") == [AUTH_AYSE]
    assert found(client, viewer, agent.host_id, address="10.0.0.9") == [REMOTE_AYSE]
    assert found(client, viewer, agent.host_id, address="10.0.0") == []


def test_detail_filters_combine(client, viewer, agent):
    ingest_three(agent)
    assert found(client, viewer, agent.host_id, kind="auth_failure", user="ayşe", address="10.0.0.9") == [REMOTE_AYSE]
    assert found(client, viewer, agent.host_id, kind="privilege_use", user="ayşe") == []
    assert found(client, viewer, agent.host_id, kind="auth_failure", severity="low") == sorted(
        [AUTH_AYSE, REMOTE_AYSE]
    )


def test_blank_detail_filters_are_ignored(client, viewer, agent):
    ingest_three(agent)
    everything = sorted([AUTH_AYSE, PRIVILEGE, REMOTE_AYSE])
    assert found(client, viewer, agent.host_id, kind="", user="   ", address=" ") == everything
    assert found(client, viewer, agent.host_id) == everything


def test_overlong_detail_filter_is_refused(client, viewer, agent):
    response = client.get("/api/events", params={"host_id": agent.host_id, "kind": "k" * 65}, headers=viewer)
    assert response.status_code == 422


def test_export_matches_the_screen(client, viewer, agent):
    ingest_three(agent)
    response = client.get("/api/reports/events.csv", params={"host_id": agent.host_id, "user": "Ayşe"}, headers=viewer)
    assert response.status_code == 200
    lines = response.content.decode("utf-8-sig").splitlines()
    assert lines[0] == "Zaman;Bilgisayar;Kategori;Önem;Mesaj"
    assert len(lines) == 3
    assert all("Yönetici" not in line for line in lines)


def test_detail_filters_need_a_session(client, agent):
    response = client.get("/api/events", params={"host_id": agent.host_id, "user": "ayşe"})
    assert response.status_code == 401

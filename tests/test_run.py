"""Checks of the launcher's environment handling (run.py)."""

import pytest

import run


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "ENV_FILE", tmp_path / ".env")
    monkeypatch.setattr(run, "ENV_EXAMPLE", tmp_path / ".env.example")
    for name in ("SENTINEL_DATABASE_URL", "SENTINEL_SECRET_KEY", "SENTINEL_ADMIN_USERNAME", "POSTGRES_PASSWORD"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


def test_env_file_parsing_skips_comments_and_strips_quotes(tmp_path):
    path = tmp_path / ".env"
    path.write_text('# yorum\nA=1\n\nB = "iki kelime"\nC=x=y\nbozuk satir\n', encoding="utf-8")

    assert run.read_env(path) == {"A": "1", "B": "iki kelime", "C": "x=y"}
    assert run.read_env(tmp_path / "yok") == {}


def test_first_run_creates_env_with_random_secrets(workspace):
    (workspace / ".env.example").write_text(
        "# aciklama\nPOSTGRES_PASSWORD=degistirin-parola\nSENTINEL_SECRET_KEY=degistirin-anahtar\n"
        "SENTINEL_ADMIN_USERNAME=admin\n",
        encoding="utf-8",
    )

    values = run.ensure_env()

    assert values["SENTINEL_ADMIN_USERNAME"] == "admin"
    assert len(values["SENTINEL_SECRET_KEY"]) >= 32
    assert values["SENTINEL_SECRET_KEY"] != values["POSTGRES_PASSWORD"]
    assert not any(value.startswith(run.PLACEHOLDER) for value in values.values())
    assert "# aciklama" in (workspace / ".env").read_text(encoding="utf-8")


def test_existing_env_is_kept_and_copied_example_secrets_are_replaced(workspace):
    (workspace / ".env.example").write_text("SENTINEL_SECRET_KEY=degistirin-anahtar\n", encoding="utf-8")
    (workspace / ".env").write_text("SENTINEL_SECRET_KEY=benim-anahtarim\n", encoding="utf-8")
    assert run.ensure_env() == {"SENTINEL_SECRET_KEY": "benim-anahtarim"}

    # cp .env.example .env, as the README describes
    (workspace / ".env").write_text("SENTINEL_SECRET_KEY=degistirin-anahtar\nSENTINEL_RETENTION_DAYS=30\n", encoding="utf-8")
    values = run.ensure_env()
    assert len(values["SENTINEL_SECRET_KEY"]) >= 32 and values["SENTINEL_RETENTION_DAYS"] == "30"
    assert run.ensure_env() == values, "the generated value stays"


def test_shell_variables_override_the_file(workspace, monkeypatch):
    (workspace / ".env").write_text("SENTINEL_SECRET_KEY=dosyadaki\n", encoding="utf-8")
    monkeypatch.setenv("SENTINEL_SECRET_KEY", "kabuktaki")
    monkeypatch.setenv("SENTINEL_DATABASE_URL", "postgresql+asyncpg://localhost/ornek")

    values = run.ensure_env()

    assert values["SENTINEL_SECRET_KEY"] == "kabuktaki"
    assert values["SENTINEL_DATABASE_URL"] == "postgresql+asyncpg://localhost/ornek"


def test_unreachable_database_is_reported_as_a_reason_not_an_exception():
    reason = run.database_error("postgresql+asyncpg://kimse@127.0.0.1:1/yok")
    assert isinstance(reason, str) and reason


def test_prerequisite_check_reports_every_item_and_a_busy_port(monkeypatch):
    import argparse
    import socket

    monkeypatch.setattr(run, "docker_available", lambda: False)
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        port = busy.getsockname()[1]
        items = run.check_items(argparse.Namespace(host="127.0.0.1", port=port))

    states = {name: state for name, state, _ in items}
    assert states["Python sürümü"] == "ok"
    assert states["Python bağımlılıkları"] == "ok"
    assert states[f"Port {port}"] == "fail"
    assert states["Docker (isteğe bağlı)"] == "warn"
    assert all(state in ("ok", "warn", "fail") for state in states.values())


def test_existing_env_gains_new_secrets_without_changing_old_values(workspace, monkeypatch):
    monkeypatch.delenv("SENTINEL_METRICS_TOKEN", raising=False)
    (workspace / ".env.example").write_text(
        "SENTINEL_SECRET_KEY=degistirin-anahtar\nSENTINEL_METRICS_TOKEN=degistirin-olcum\nSENTINEL_RETENTION_DAYS=14\n",
        encoding="utf-8",
    )
    (workspace / ".env").write_text("SENTINEL_SECRET_KEY=eski-deger-korunmali\n", encoding="utf-8")

    values = run.ensure_env()

    assert values["SENTINEL_SECRET_KEY"] == "eski-deger-korunmali"
    assert len(values["SENTINEL_METRICS_TOKEN"]) >= 32
    assert "SENTINEL_RETENTION_DAYS" not in values
    assert run.ensure_env() == values


def options(**changes):
    return run.argparse.Namespace(**{"docker": False, "backup": None, "restore": None, "yes": False, **changes})


@pytest.fixture
def archive_calls(monkeypatch):
    calls = []

    def fake(command, **_):
        calls.append(command[3:])
        return run.subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(run, "resolve_database", lambda env: "postgresql+asyncpg://test/yok")
    monkeypatch.setattr(run.subprocess, "run", fake)
    return calls


def test_backup_without_a_name_goes_to_the_state_directory(archive_calls):
    assert run.run_archive(options(backup=""), {}) == 0
    action, path = archive_calls[0]
    assert action == "backup" and path.startswith(str(run.STATE_DIR / "backups" / "sentinel-"))


def test_restoration_asks_before_it_replaces_anything(archive_calls, monkeypatch, tmp_path):
    path = tmp_path / "yedek.zip"
    with pytest.raises(run.SetupError, match="bulunamadı"):
        run.run_archive(options(restore=str(path)), {})
    path.touch()
    monkeypatch.setattr("builtins.input", lambda _: "hayır")
    assert run.run_archive(options(restore=str(path)), {}) == 1
    assert [call[0] for call in archive_calls] == ["check"]
    monkeypatch.setattr("builtins.input", lambda _: "evet")
    assert run.run_archive(options(restore=str(path)), {}) == 0
    assert [call[0] for call in archive_calls] == ["check", "check", "restore"]


def test_docker_mode_explains_where_the_backup_is_made():
    with pytest.raises(run.SetupError, match="docker compose exec"):
        run.run_archive(options(docker=True, backup=""), {})


@pytest.mark.skipif(run.embedded_programs() is None or getattr(run.os, "geteuid", lambda: 1)() == 0, reason="gömülü PostgreSQL yok")
def test_embedded_postgres_needs_no_installation_and_keeps_its_data(tmp_path):
    import asyncio

    import asyncpg

    async def query(url, text):
        connection = await asyncpg.connect(url.replace("+asyncpg", ""))
        try:
            return await connection.fetchval(text)
        finally:
            await connection.close()

    # A folder of a real desktop: spaces and Turkish letters.
    home = tmp_path / "Masaüstü ödev klasörü"
    server = run.EmbeddedPostgres(home)
    try:
        url = server.start()
        assert run.database_error(url) is None
        asyncio.run(query(url, "CREATE TABLE deneme AS SELECT 'ığüşöç'::text AS deger"))
        again = run.EmbeddedPostgres(home)
        assert again.start() == url and not again.started, "a second start joins the running server"
        assert run.database_error(url.replace(url.split(":")[2].split("@")[0], "yanlis")), "the password is asked for"
    finally:
        server.stop()
    assert run.database_error(url)
    later = run.EmbeddedPostgres(home)
    try:
        assert asyncio.run(query(later.start(), "SELECT deger FROM deneme")) == "ığüşöç"
    finally:
        later.stop()


def test_a_computer_without_postgresql_and_docker_uses_the_embedded_server(monkeypatch):
    monkeypatch.setattr(run, "database_error", lambda url: None if "gomulu" in url else "yok")
    monkeypatch.setattr(run, "docker_available", lambda: False)
    monkeypatch.setattr(run, "embedded_programs", lambda: run.ROOT)
    monkeypatch.setattr(run.EmbeddedPostgres, "start", lambda self: "postgresql+asyncpg://gomulu/sentinel")
    assert run.resolve_database({}) == "postgresql+asyncpg://gomulu/sentinel"
    monkeypatch.setattr(run, "embedded_programs", lambda: None)
    with pytest.raises(run.SetupError, match="PostgreSQL bulunamadı"):
        run.resolve_database({})

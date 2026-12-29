"""Checks of the agent parts that do not depend on the operating system: configuration and the event spool."""

import json

import pytest

from sentinel_agent import spool
from sentinel_agent.config import ConfigError, load_config


def test_defaults_are_valid_and_overrides_win(tmp_path, monkeypatch):
    monkeypatch.delenv("SENTINEL_SERVER_URL", raising=False)
    monkeypatch.delenv("SENTINEL_ENROLLMENT_KEY", raising=False)
    path = tmp_path / "agent.toml"
    path.write_text('server_url = "https://sentinel.kurum.local/"\nmetrics_interval = 10\n', encoding="utf-8")

    config = load_config(path, {"data_dir": tmp_path, "enrollment_key": None})

    assert config.server_url == "https://sentinel.kurum.local"
    assert config.metrics_interval == 10
    assert config.spool_file == tmp_path / "events.spool.json"
    assert config.integrity_paths


@pytest.mark.parametrize(("content", "expected"), [
    ('server_url = "sentinel.kurum.local"', "server_url"),
    ("metrics_interval = 0", "metrics_interval"),
    ('process_limit = "cok"', "process_limit"),
    ("log_collection = 1", "log_collection"),
    ("olmayan_ayar = 5", "bilinmeyen ayar: olmayan_ayar"),
    ("server_url = ", "okunamadı"),
])
def test_invalid_configuration_is_rejected_with_the_setting_named(tmp_path, monkeypatch, content, expected):
    monkeypatch.delenv("SENTINEL_SERVER_URL", raising=False)
    path = tmp_path / "agent.toml"
    path.write_text(content + "\n", encoding="utf-8")

    with pytest.raises(ConfigError) as error:
        load_config(path, {"data_dir": tmp_path})
    assert expected in str(error.value)


def test_spool_round_trip_keeps_order_and_turkish_text(tmp_path):
    path = tmp_path / "state" / "events.spool.json"
    events = [{"category": "log", "message": f"Başarısız oturum açma {index}"} for index in range(5)]

    spool.save(path, events)

    assert spool.load(path, 100) == events
    assert spool.load(path, 2) == events[-2:]
    assert not path.with_suffix(".tmp").exists()


def test_empty_queue_removes_the_spool_file(tmp_path):
    path = tmp_path / "events.spool.json"
    spool.save(path, [{"category": "usb", "message": "x"}])
    spool.save(path, [])
    assert not path.exists()
    assert spool.load(path, 10) == []


def test_damaged_spool_file_is_ignored(tmp_path):
    path = tmp_path / "events.spool.json"
    path.write_text("{bozuk", encoding="utf-8")
    assert spool.load(path, 10) == []
    path.write_text(json.dumps({"liste": "degil"}), encoding="utf-8")
    assert spool.load(path, 10) == []

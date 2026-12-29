"""The step by step check of the way to the server, against a real HTTP server on the loopback interface."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from sentinel_agent import __version__, doctor
from sentinel_agent.config import Config


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - name required by http.server
        if self.path == "/api/agent/check":
            known = self.headers.get("Authorization") == "Bearer dogru"
            status, body = (200, {"hostname": "Muhasebe"}) if known else (401, {"detail": "geçersiz"})
        else:
            status, body = 200, self.server.health
        answer = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def date_time_string(self, timestamp=None) -> str:
        return self.server.date or super().date_time_string(timestamp)

    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def server():
    instance = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    instance.health, instance.date = {"status": "ok", "version": __version__}, None
    thread = threading.Thread(target=instance.serve_forever, daemon=True)
    thread.start()
    yield instance
    instance.shutdown()
    instance.server_close()
    thread.join(timeout=5)


def config_for(server, tmp_path, **values) -> Config:
    return Config(server_url=f"http://127.0.0.1:{server.server_address[1]}", data_dir=tmp_path / "ajan", **values)


def outcome(config) -> dict:
    return {step.title: step for step in doctor.check(config)}


def test_every_step_of_a_working_agent(server, tmp_path, capsys):
    config = config_for(server, tmp_path)
    config.data_dir.mkdir()
    config.state_file.write_text(json.dumps({"server_url": config.server_url, "token": "dogru"}), encoding="utf-8")
    steps = doctor.check(config)
    assert doctor.report(steps) == 0 and "Muhasebe adıyla" in capsys.readouterr().out
    assert not list(config.data_dir.glob("*.tmp")), "nothing is left behind"


def test_what_is_wrong_is_named(server, tmp_path):
    config = config_for(server, tmp_path)
    assert outcome(config)["Ajan kayıtlı"].ok is False and "enrollment_key" in outcome(config)["Ajan kayıtlı"].detail
    config.enrollment_key = "anahtar"
    assert outcome(config)["Ajan kayıtlı"].ok is None
    config.state_file.write_text(json.dumps({"server_url": config.server_url, "token": "eski"}), encoding="utf-8")
    assert "tanımıyor" in outcome(config)["Ajan kayıtlı"].detail
    server.date = "Mon, 01 Jan 2024 00:00:00 GMT"
    assert outcome(config)["Saat doğru"].ok is False
    server.health = {"baska": "hizmet"}
    assert outcome(config)["Yanıt veren Sentinel"].ok is False


def test_steps_after_a_failure_are_skipped(tmp_path, capsys):
    closed = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = closed.server_address[1]
    closed.server_close()
    steps = doctor.check(Config(server_url=f"http://127.0.0.1:{port}", data_dir=tmp_path))
    assert [step.ok for step in steps] == [True, True, False] and doctor.report(steps) == 1
    assert "HATA" in capsys.readouterr().out


def test_a_directory_that_cannot_be_written(server, tmp_path):
    (tmp_path / "dosya").write_text("x", encoding="utf-8")
    config = config_for(server, tmp_path)
    config.data_dir = tmp_path / "dosya"
    assert outcome(config)["Veri dizini yazılabilir"].ok is False


def test_a_port_without_https_and_a_date_that_is_missing(server, tmp_path):
    config = config_for(server, tmp_path)
    config.server_url = config.server_url.replace("http://", "https://")
    step = outcome(config)["Sertifika geçerli"]
    assert step.ok is False and "HTTPS" in step.detail
    config.verify_tls = False
    steps = outcome(config)
    assert steps["Sertifika geçerli"].ok is None and steps["Yanıt veren Sentinel"].ok is False
    assert outcome(Config(server_url="http://boyle-bir-ad-yok.invalid", data_dir=tmp_path))["Sunucu adı çözülüyor"].ok is False

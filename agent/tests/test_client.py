"""The HTTP client of the agent, exercised against a real HTTP server on the loopback interface."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from sentinel_agent.client import ApiClient, ApiError


class Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802 - name required by http.server
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        self.server.seen.append({
            "path": self.path, "authorization": self.headers.get("Authorization"),
            "content_type": self.headers.get("Content-Type"), "body": json.loads(body),
        })
        status, content_type, answer = self.server.answers.get(self.path, (200, "application/json", b'{"status":"ok"}'))
        if status is None:
            # Close without answering, as a server does that goes down in the middle of a request.
            self.connection.close()
            return
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def server():
    instance = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    instance.seen = []
    instance.answers = {}
    thread = threading.Thread(target=instance.serve_forever, daemon=True)
    thread.start()
    yield instance
    instance.shutdown()
    instance.server_close()
    thread.join(timeout=5)


@pytest.fixture
def client(server) -> ApiClient:
    return ApiClient(f"http://127.0.0.1:{server.server_address[1]}", timeout=5)


def test_request_carries_json_and_the_token_once_it_is_known(server, client):
    assert client.post("/api/agent/enroll", {"machine_id": "abc", "ad": "Çağrı"}) == {"status": "ok"}
    client.token = "gizli-anahtar"
    client.post("/api/agent/ingest", {"metrics": {"cpu_percent": 12.5}})

    first, second = server.seen
    assert first["authorization"] is None and first["content_type"] == "application/json"
    assert first["body"] == {"machine_id": "abc", "ad": "Çağrı"}
    assert second["authorization"] == "Bearer gizli-anahtar"
    assert second["body"] == {"metrics": {"cpu_percent": 12.5}}


def test_values_json_cannot_express_are_sent_as_text(server, client, tmp_path):
    client.post("/x", {"path": tmp_path})
    assert server.seen[0]["body"] == {"path": str(tmp_path)}


@pytest.mark.parametrize(("status", "rejected"), [(400, True), (413, True), (422, True), (401, False), (403, False), (503, False)])
def test_error_status_is_reported_with_the_answer_of_the_server(server, client, status, rejected):
    server.answers["/api/agent/ingest"] = (status, "application/json", '{"detail":"Açıklama"}'.encode())
    with pytest.raises(ApiError) as error:
        client.post("/api/agent/ingest", {})
    assert error.value.status == status and error.value.rejected is rejected
    assert "Açıklama" in str(error.value)


@pytest.mark.parametrize("answer", [b"<html>502 Bad Gateway</html>", b"[1, 2]", b"\xff\xfe"])
def test_answer_that_is_not_a_json_object_counts_as_a_connection_problem(server, client, answer):
    server.answers["/api/agent/ingest"] = (200, "text/html", answer)
    with pytest.raises(OSError):
        client.post("/api/agent/ingest", {})


def test_empty_answer_is_an_empty_object(server, client):
    server.answers["/x"] = (200, "application/json", b"")
    assert client.post("/x", {}) == {}


def test_connection_closed_without_an_answer_is_a_connection_problem(server, client):
    server.answers["/api/agent/ingest"] = (None, "", b"")
    with pytest.raises(OSError):
        client.post("/api/agent/ingest", {})


def test_unreachable_server_is_a_connection_problem(server):
    port = server.server_address[1]
    server.shutdown()
    server.server_close()
    with pytest.raises(OSError):
        ApiClient(f"http://127.0.0.1:{port}", timeout=2).post("/api/agent/ingest", {})


def test_certificate_checks_are_only_relaxed_when_asked(server):
    assert ApiClient("https://sentinel.kurum.local").context is None
    assert ApiClient("http://sentinel.kurum.local", verify_tls=False).context is None
    relaxed = ApiClient("https://sentinel.kurum.local", verify_tls=False).context
    assert relaxed is not None and relaxed.check_hostname is False

import http.client
import json
import ssl
import urllib.error
import urllib.request
from typing import Any

# The server understood the request and refuses its content. Sending the same body again cannot succeed.
REJECTED_STATUSES = frozenset({400, 413, 422})


class ApiError(Exception):
    """The server answered with an HTTP error status."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"HTTP {status}: {message}")
        self.status = status

    @property
    def rejected(self) -> bool:
        return self.status in REJECTED_STATUSES


class ApiClient:
    """JSON over HTTP to the Sentinel server.

    A failure is reported in one of two ways. ApiError carries the status of an answer the server
    gave. Everything that kept an answer from arriving or from being read (no route, timeout, TLS,
    a reply that is not JSON, such as the error page of a proxy in between) is an OSError, so callers
    treat it as a connection problem and try again later.
    """

    def __init__(self, server_url: str, verify_tls: bool = True, timeout: float = 15) -> None:
        self.server_url = server_url
        self.timeout = timeout
        self.token: str | None = None
        self.context: ssl.SSLContext | None = None
        if server_url.startswith("https") and not verify_tls:
            self.context = ssl.create_default_context()
            self.context.check_hostname = False
            self.context.verify_mode = ssl.CERT_NONE

    def post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        headers = {"Content-Type": "application/json", "User-Agent": "sentinel-agent"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(
            self.server_url + path, data=json.dumps(body, default=str).encode(), headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout, context=self.context) as response:
                answer = json.loads(response.read() or b"{}")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:300]
            raise ApiError(exc.code, detail) from exc
        except (http.client.HTTPException, ValueError) as exc:
            raise ConnectionError(f"Sunucunun yanıtı okunamadı: {type(exc).__name__}: {exc}") from exc
        if not isinstance(answer, dict):
            raise ConnectionError("Sunucunun yanıtı beklenen biçimde değil")
        return answer

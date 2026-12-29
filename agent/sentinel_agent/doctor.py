"""Checks the way to the server step by step, for a computer that does not appear in the panel.

Nothing is enrolled and no report is sent. Each step names what is wrong and what to do about it; the
steps that need an earlier one are skipped when that one failed.
"""

import http.client
import json
import socket
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlsplit

from . import __version__
from .client import ApiClient
from .config import Config

TIMEOUT = 10
# The server raises an alert beyond this distance unless its threshold was changed.
CLOCK_SECONDS = 300


@dataclass
class Step:
    title: str
    ok: bool | None
    detail: str


def _get(client: ApiClient, path: str, token: str | None = None) -> tuple[dict[str, Any], str | None]:
    """The JSON answer to a GET request and the time the server named with it."""
    headers = {"User-Agent": "sentinel-agent"} | ({"Authorization": f"Bearer {token}"} if token else {})
    request = urllib.request.Request(client.server_url + path, headers=headers)
    with urllib.request.urlopen(request, timeout=TIMEOUT, context=client.context) as response:
        body = json.loads(response.read())
        if not isinstance(body, dict):
            raise ValueError("beklenmeyen yanıt")
        return body, response.headers.get("Date")


def _data_dir(config: Config) -> Step:
    title = "Veri dizini yazılabilir"
    probe = config.data_dir / f"deneme-{time.time_ns()}.tmp"
    try:
        config.data_dir.mkdir(parents=True, exist_ok=True)
        probe.write_text("deneme", encoding="utf-8")
        probe.unlink()
    except OSError as exc:
        return Step(title, False, f"{config.data_dir}: {exc.strerror or exc}. Ajanı bu dizine yazabilen bir hesapla çalıştırın.")
    return Step(title, True, str(config.data_dir))


def _token(config: Config) -> str | None:
    try:
        state = json.loads(config.state_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    # A key belongs to the server that issued it.
    token = state.get("token") if isinstance(state, dict) and state.get("server_url") == config.server_url else None
    return token if isinstance(token, str) and token else None


def _reach(config: Config) -> tuple[list[Step], bool]:
    """Name resolution, the port and the certificate."""
    parts = urlsplit(config.server_url)
    host, port = parts.hostname or "", parts.port or (443 if parts.scheme == "https" else 80)
    try:
        addresses = sorted({str(item[4][0]) for item in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
    except OSError as exc:
        return [Step("Sunucu adı çözülüyor", False, f"{host}: {exc}. Adresi ve DNS ayarını denetleyin.")], False
    steps = [Step("Sunucu adı çözülüyor", True, f"{host}: {', '.join(addresses[:3])}")]
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as connection:
            steps.append(Step("Bağlantı noktasına ulaşılıyor", True, f"{port} numaralı port açık"))
            if parts.scheme == "https":
                if not config.verify_tls:
                    steps.append(Step("Sertifika geçerli", None, "Doğrulama kapalı (verify_tls = false); yalnızca denemede kullanın"))
                else:
                    with ssl.create_default_context().wrap_socket(connection, server_hostname=host) as secured:
                        steps.append(Step("Sertifika geçerli", True, str(secured.version())))
            else:
                steps.append(Step("Bağlantı şifreli", None, "HTTP kullanılıyor; veriler ağda okunabilir. Üretimde https:// kullanın."))
    except ssl.SSLError as exc:
        if isinstance(exc, ssl.SSLCertVerificationError):
            detail = f"{exc.verify_message}. Kurumun kök sertifikasını bu bilgisayara ekleyin."
        else:
            detail = f"{exc.reason or exc}. Bu portta HTTPS çalışmıyor olabilir; adresi ve portu denetleyin."
        steps.append(Step("Sertifika geçerli", False, detail))
        return steps, False
    except OSError as exc:
        steps.append(Step("Bağlantı noktasına ulaşılıyor", False, f"{host}:{port}: {exc}. Sunucuyu ve güvenlik duvarını denetleyin."))
        return steps, False
    return steps, True


def check(config: Config) -> list[Step]:
    client = ApiClient(config.server_url, config.verify_tls)
    steps = [_data_dir(config)]
    reached, open_way = _reach(config)
    steps += reached
    if not open_way:
        return steps
    try:
        health, date = _get(client, "/api/health")
        version = str(health["version"])
    except (OSError, http.client.HTTPException, ValueError, KeyError) as exc:
        steps.append(Step("Yanıt veren Sentinel", False, f"{exc}. Bu adreste başka bir hizmet çalışıyor olabilir."))
        return steps
    older = __version__.split(".")[:2] != version.split(".")[:2]
    steps.append(Step("Yanıt veren Sentinel", True, f"Sunucu {version}, ajan {__version__}" + (" (sürümler farklı)" if older else "")))
    if date:
        skew = abs(time.time() - parsedate_to_datetime(date).timestamp())
        steps.append(Step(
            "Saat doğru", skew < CLOCK_SECONDS,
            f"Sunucuyla fark {skew:.0f} saniye" + ("" if skew < CLOCK_SECONDS else ". Saat eşitlemesini (NTP) açın."),
        ))
    token = _token(config)
    if token is None:
        steps.append(Step(
            "Ajan kayıtlı", None if config.enrollment_key else False,
            "Henüz kayıtlı değil; ajan ilk çalıştığında kayıt anahtarıyla kaydolur" if config.enrollment_key
            else "Kayıt anahtarı yok. agent.toml dosyasına enrollment_key yazın.",
        ))
        return steps
    try:
        answer, _ = _get(client, "/api/agent/check", token)
        steps.append(Step("Ajan kayıtlı", True, f"Panelde {answer.get('hostname')} adıyla görünüyor"))
    except urllib.error.HTTPError as exc:
        detail = {
            401: "Sunucu erişim anahtarını tanımıyor; ajan çalıştığında yeniden kaydolmayı dener",
            404: "Sunucu bu denetimi bilmiyor (1.4 öncesi sürüm)",
        }.get(exc.code, f"Sunucu {exc.code} yanıtını verdi")
        steps.append(Step("Ajan kayıtlı", None if exc.code == 404 else False, detail))
    except (OSError, http.client.HTTPException, ValueError) as exc:
        steps.append(Step("Ajan kayıtlı", False, str(exc)))
    return steps


def report(steps: list[Step]) -> int:
    """Print the steps. Returns a process exit code."""
    words = {True: "TAMAM", None: "UYARI", False: "HATA "}
    width = max(len(step.title) for step in steps)
    for step in steps:
        print(f"{words[step.ok]}  {step.title.ljust(width)}  {step.detail}")
    return 1 if any(step.ok is False for step in steps) else 0

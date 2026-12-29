"""Delivers newly opened alerts to a webhook (a chat channel, a ticketing system), by e-mail and to a syslog server.

Delivery is best effort and runs in the background, like log shipping: an unreachable receiver never
slows ingestion down. Every channel has its own bounded queue; a failed message is retried a few times.
"""

import asyncio
import hashlib
import hmac
import json
import logging
import re
import smtplib
import socket
import ssl
import time
from collections import deque
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid
from typing import Any

import httpx
from fastapi.encoders import jsonable_encoder

from . import __version__, alerting, policy, rules
from .config import Settings, get_settings
from .models import utcnow

log = logging.getLogger("sentinel.notifier")

MAX_QUEUE = 1_000
MAX_ATTEMPTS = 3
# Attempts kept for the panel, the newest first. A restart clears them.
DELIVERY_LOG = 20
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_LABEL = {"low": "Düşük", "medium": "Orta", "high": "Yüksek", "critical": "Kritik"}


def build_message(alert: dict[str, Any]) -> dict[str, Any]:
    """The JSON body sent for one alert. The "text" field makes it readable by common chat webhooks.

    An alert of the database holds times, which are written as text here; otherwise nothing could be sent.
    """
    label = SEVERITY_LABEL.get(alert.get("severity", ""), alert.get("severity", ""))
    techniques = ", ".join(item["id"] for item in alert.get("mitre") or [])
    text = f"[{label}] {alert.get('hostname') or alert.get('host_id')}: {alert.get('title')}. {alert.get('description') or ''}"
    if techniques:
        text += f" (MITRE ATT&CK: {techniques})"
    return {"text": text.strip(), "source": "sentinel", "alert": jsonable_encoder(alert)}


def signature_headers(secret: str, body: bytes, timestamp: int) -> dict[str, str]:
    """Headers that prove who sent a message. The time is signed too, so an old message cannot be sent again later."""
    digest = hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
    return {"X-Sentinel-Timestamp": str(timestamp), "X-Sentinel-Signature": f"sha256={digest}"}


class Notifier:
    """The webhook channel, and the queue every channel shares."""

    # Whether people read the channel. Their quiet hours do not hold back what a machine collects.
    people = True

    def __init__(self, url: str | None = None, minimum: str | None = None, transport: httpx.AsyncBaseTransport | None = None) -> None:
        settings = get_settings()
        self.url = settings.webhook_url if url is None else url
        self.minimum = SEVERITY_RANK.get(settings.webhook_min_severity if minimum is None else minimum, 3)
        self.transport = transport
        self.secret = settings.webhook_secret
        self.queue: deque[tuple[dict[str, Any], int]] = deque(maxlen=MAX_QUEUE)
        self.sent = 0
        self.failed = 0
        self.last_error: str | None = None
        self.deliveries: deque[dict[str, Any]] = deque(maxlen=DELIVERY_LOG)
        self._task: asyncio.Task | None = None
        self._wake = asyncio.Event()

    @property
    def enabled(self) -> bool:
        return bool(self.url)

    def wants(self, severity: str) -> bool:
        return self.enabled and SEVERITY_RANK.get(severity, 0) >= self.minimum

    def enqueue(self, alert: dict[str, Any]) -> None:
        if self.wants(str(alert.get("severity"))):
            self.enqueue_message(build_message(alert))

    def enqueue_message(self, message: dict[str, Any]) -> None:
        self.queue.append((message, 0))
        self._wake.set()

    def _log(self, message: dict[str, Any], started: float, error: str | None) -> dict[str, Any]:
        """Remember how an attempt ended. The address is left out: chat webhooks carry their secret in it."""
        entry = {
            "ts": datetime.now(timezone.utc), "kind": message.get("type", "alert"), "text": str(message.get("text", ""))[:200],
            "ok": error is None, "error": error, "milliseconds": round((time.perf_counter() - started) * 1000),
        }
        self.deliveries.appendleft(entry)
        return entry

    async def _send(self, client: httpx.AsyncClient, message: dict[str, Any]) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            body = json.dumps(message, ensure_ascii=False).encode()
            headers = {"Content-Type": "application/json"}
            if self.secret:
                headers |= signature_headers(self.secret, body, int(time.time()))
            response = await client.post(self.url, content=body, headers=headers)
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            return self._log(message, started, f"Alıcı {exc.response.status_code} yanıtını verdi")
        except Exception as exc:  # noqa: BLE001 - a broken receiver must never affect the server
            return self._log(message, started, str(exc).replace(self.url, "bildirim adresi")[:300] or type(exc).__name__)
        return self._log(message, started, None)

    async def deliver_now(self, message: dict[str, Any]) -> dict[str, Any]:
        """One attempt outside the queue, for a test: whoever asked is told how it ended."""
        async with httpx.AsyncClient(timeout=10, transport=self.transport) as client:
            return await self._send(client, message)

    def start(self) -> None:
        if self.enabled and self._task is None:
            self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            self._task = None

    def status(self) -> dict[str, Any]:
        return {"enabled": self.enabled, "queued": len(self.queue), "sent": self.sent, "failed": self.failed,
                "last_error": self.last_error}

    async def flush(self, client: httpx.AsyncClient) -> None:
        """Send everything that is queued once. A failed message goes back to the queue until it runs out of attempts."""
        for _ in range(len(self.queue)):
            message, attempts = self.queue.popleft()
            outcome = await self._send(client, message)
            self.last_error = outcome["error"]
            if outcome["ok"]:
                self.sent += 1
            else:
                if attempts + 1 < MAX_ATTEMPTS:
                    self.queue.append((message, attempts + 1))
                else:
                    self.failed += 1
                    log.warning("Bildirim gönderilemedi: %s", self.last_error)

    async def _run(self) -> None:
        async with httpx.AsyncClient(timeout=10, transport=self.transport) as client:
            while True:
                await self._wake.wait()
                self._wake.clear()
                await self.flush(client)
                if self.queue:
                    await asyncio.sleep(15)
                    self._wake.set()


MAIL_KIND = {
    "digest": "Günlük özet", "test": "Deneme bildirimi", "quiet": "Sessiz saatlerin özeti", "escalation": "Ele alınmayan uyarılar",
    "seal": "İşlem kaydı mührü", "upkeep": "Günlük bakım başarısız", "weekly": "Haftalık rapor",
    "outage": "Toplu kesinti",
}


def build_mail(message: dict[str, Any], sender: str, receivers: list[str]) -> EmailMessage:
    """The same notification as a plain text letter. Names an agent reported cannot add header lines."""
    alert = message.get("alert")
    if alert:
        label = SEVERITY_LABEL.get(alert.get("severity", ""), "")
        subject = f"[{label}] {alert.get('hostname') or alert.get('host_id')}: {alert.get('title')}"
    else:
        subject = MAIL_KIND.get(str(message.get("type")), "Bildirim")
    mail = EmailMessage()
    mail["Subject"] = " ".join(f"Sentinel {subject}".split())[:200]
    mail["From"] = sender
    mail["To"] = ", ".join(receivers)
    mail["Date"] = format_datetime(datetime.now(timezone.utc))
    # The default would put the name of this computer in the letter.
    mail["Message-ID"] = make_msgid(domain="sentinel.invalid")
    # Tells mail servers not to answer with an out of office note.
    mail["Auto-Submitted"] = "auto-generated"
    mail.set_content(str(message.get("text", "")) + "\n\n-- \nSentinel tarafından gönderildi\n")
    if message.get("seal"):
        # The file the panel compares the log with later.
        mail.add_attachment(
            json.dumps(message["seal"], indent=2).encode(), maintype="application", subtype="json",
            filename=f"sentinel-muhur-{message['seal']['last_id']}.json",
        )
    return mail


class MailNotifier(Notifier):
    """The e-mail channel. The password is sent over an encrypted connection only."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        super().__init__(url="", minimum=self.settings.smtp_min_severity)

    @property
    def receivers(self) -> list[str]:
        return [address.strip() for address in self.settings.smtp_to.split(",") if address.strip()]

    @property
    def enabled(self) -> bool:
        return bool(self.settings.smtp_host and self.settings.smtp_from and self.receivers)

    def status(self) -> dict[str, Any]:
        return {**super().status(), "receivers": len(self.receivers)}

    def _transmit(self, mail: EmailMessage) -> None:
        settings = self.settings
        if settings.smtp_username and settings.smtp_security == "none":
            raise ValueError("Şifrelenmemiş bağlantıda parola gönderilmez (SENTINEL_SMTP_SECURITY)")
        context = ssl.create_default_context()
        connection: smtplib.SMTP
        if settings.smtp_security == "tls":
            connection = smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=15, context=context)
        else:
            connection = smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15)
        with connection:
            if settings.smtp_security == "starttls":
                connection.starttls(context=context)
            if settings.smtp_username:
                connection.login(settings.smtp_username, settings.smtp_password)
            refused = connection.send_message(mail)
            if refused:
                raise ValueError(f"{len(refused)} alıcı kabul edilmedi")

    async def _send(self, client: httpx.AsyncClient, message: dict[str, Any]) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            mail = build_mail(message, self.settings.smtp_from, self.receivers)
            await asyncio.to_thread(self._transmit, mail)
        except smtplib.SMTPAuthenticationError:
            return self._log(message, started, "E-posta sunucusu kullanıcı adını veya parolayı kabul etmedi")
        except smtplib.SMTPNotSupportedError:
            return self._log(message, started, "E-posta sunucusu şifreli bağlantıyı veya girişi desteklemiyor")
        except smtplib.SMTPResponseException as exc:
            return self._log(message, started, f"E-posta sunucusu {exc.smtp_code} yanıtını verdi")
        except Exception as exc:  # noqa: BLE001 - a broken receiver must never affect the server
            return self._log(message, started, str(exc)[:300] or type(exc).__name__)
        return self._log(message, started, None)


# Facility "local0" and the severities of RFC 5424; CEF counts from 0 to 10.
SYSLOG_FACILITY = 16
SYSLOG_SEVERITY = {"critical": 2, "high": 3, "medium": 4, "low": 5}
CEF_SEVERITY = {"critical": 10, "high": 8, "medium": 5, "low": 3}
# What a receiver must accept according to RFC 5424 is 2048 bytes; a longer datagram may be cut or dropped.
SYSLOG_BYTES = 2048


def _cef_header(value: Any) -> str:
    return " ".join(str(value).split()).replace("\\", "\\\\").replace("|", "\\|")


def _cef_value(value: Any) -> str:
    return " ".join(str(value).split()).replace("\\", "\\\\").replace("=", "\\=")


def build_syslog(message: dict[str, Any], now: datetime) -> bytes:
    """One syslog line. Text that agents reported can neither start a new line nor a new field."""
    alert = message.get("alert") or {}
    severity = str(alert.get("severity") or "low")
    if alert:
        details = alert.get("details") or {}
        fields = {
            "externalId": alert.get("id"), "dvchost": alert.get("hostname"), "cat": alert.get("category"),
            "src": details.get("address") if isinstance(details, dict) else None,
            "cs1Label": "rule", "cs1": alert.get("rule_key"),
            "cs2Label": "attack", "cs2": ",".join(item["id"] for item in alert.get("mitre") or []),
            "msg": str(alert.get("description") or "")[:900],
        }
        signature, title = rules.rule_family(str(alert.get("rule_key", ""))), alert.get("title", "")
    else:
        signature, title = str(message.get("type", "message")), MAIL_KIND.get(str(message.get("type")), "Bildirim")
        fields = {"msg": str(message.get("text", ""))[:900]}
    cef = f"CEF:0|Sentinel|Sentinel|{__version__}|{_cef_header(signature)}|{_cef_header(title)}|{CEF_SEVERITY.get(severity, 3)}|"
    cef += " ".join(f"{key}={_cef_value(value)}" for key, value in fields.items() if value not in (None, ""))
    host = re.sub(r"[^!-~]+", "-", str(alert.get("hostname") or "")).strip("-")[:255] or "-"
    stamp = now.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    header = f"<{SYSLOG_FACILITY * 8 + SYSLOG_SEVERITY.get(severity, 5)}>1 {stamp} {host} sentinel - {message.get('type', 'alert')} - "
    line = header.encode() + b"\xef\xbb\xbf" + cef.encode()
    return line[:SYSLOG_BYTES].decode("utf-8", "ignore").encode()


class SyslogNotifier(Notifier):
    """The channel for a SIEM. UDP gives no answer, so "sent" means handed to the network there."""

    people = False

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        super().__init__(url="", minimum=self.settings.syslog_min_severity)

    @property
    def enabled(self) -> bool:
        return bool(self.settings.syslog_host)

    def status(self) -> dict[str, Any]:
        return {**super().status(), "protocol": self.settings.syslog_protocol}

    def _transmit(self, line: bytes) -> None:
        address = (self.settings.syslog_host, self.settings.syslog_port)
        if self.settings.syslog_protocol != "udp":
            # The length in front tells the receiver where a message ends (RFC 6587, and RFC 5425 for TLS).
            framed = f"{len(line)} ".encode() + line
            with socket.create_connection(address, timeout=10) as connection:
                if self.settings.syslog_protocol == "tcp":
                    connection.sendall(framed)
                    return
                context = ssl.create_default_context(cafile=self.settings.syslog_ca or None)
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                with context.wrap_socket(connection, server_hostname=address[0]) as secured:
                    secured.sendall(framed)
            return
        family, kind, protocol, _, target = socket.getaddrinfo(*address, type=socket.SOCK_DGRAM)[0]
        with socket.socket(family, kind, protocol) as sender:
            sender.sendto(line, target)

    async def _send(self, client: httpx.AsyncClient, message: dict[str, Any]) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            await asyncio.to_thread(self._transmit, build_syslog(message, datetime.now(timezone.utc)))
        except Exception as exc:  # noqa: BLE001 - a broken receiver must never affect the server
            return self._log(message, started, str(exc)[:300] or type(exc).__name__)
        return self._log(message, started, None)


notifier = Notifier()
mailer = MailNotifier()
syslog = SyslogNotifier()
CHANNELS: dict[str, Notifier] = {"webhook": notifier, "mail": mailer, "syslog": syslog}


def notify(alert: dict[str, Any]) -> None:
    """Queue a newly opened alert on every channel that wants it. In quiet hours people get it in the summary."""
    waiting = alerting.held(policy.current("alerting"), str(alert.get("severity")), utcnow())
    for channel in CHANNELS.values():
        if not (waiting and channel.people):
            channel.enqueue(alert)


def notify_outage(alerts: list[dict[str, Any]], message: dict[str, Any]) -> None:
    """Many computers lost at once: people get one message, also in quiet hours; a machine still gets every alert."""
    for channel in CHANNELS.values():
        if not channel.people:
            for alert in alerts:
                channel.enqueue(alert)
        elif channel.enabled:
            channel.enqueue_message(message)


def announce(message: dict[str, Any]) -> int:
    """Queue a message that is not about one alert on every channel. Returns the number of channels."""
    enabled = [channel for channel in CHANNELS.values() if channel.enabled]
    for channel in enabled:
        channel.enqueue_message(message)
    return len(enabled)


def announce_quiet(messages: dict[str, dict[str, Any]]) -> None:
    """Send the summary of the quiet hours; each channel gets the one for its own lowest severity."""
    names = {rank: name for name, rank in SEVERITY_RANK.items()}
    for channel in CHANNELS.values():
        message = messages.get(names[channel.minimum])
        if channel.people and channel.enabled and message:
            channel.enqueue_message(message)

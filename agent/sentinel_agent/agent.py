import json
import logging
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone

from . import spool
from .client import ApiClient, ApiError
from .collectors.accounts import collect_accounts
from .collectors.integrity import IntegrityMonitor
from .collectors.logs import LogCollector
from .collectors.metrics import MetricsCollector
from .collectors.processes import ConnectionCollector, ProcessCollector
from .collectors.security import collect_security
from .collectors.software import collect_software
from .collectors.system import collect_sessions, collect_system_info, machine_id
from .collectors.usb import UsbMonitor
from .config import Config
from .storage import write_private

log = logging.getLogger("sentinel.agent")

EVENT_BUFFER = 5000
MAX_EVENTS_PER_REQUEST = 400
MAX_BACKOFF = 60.0
# The state of the collectors is sent when it changes and otherwise at this interval.
STATUS_INTERVAL = 300.0
MAX_ERROR_LENGTH = 300


class Agent:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.client = ApiClient(config.server_url, config.verify_tls)
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        # Collector threads and the reporting loop both write the queue file; one at a time.
        self.spool_lock = threading.Lock()

        self.metrics = MetricsCollector(config.sensor_interval)
        self.processes = ProcessCollector(config.process_limit)
        self.connections = ConnectionCollector(config.connection_limit)
        self.integrity = IntegrityMonitor(config.integrity_paths, config.integrity_file)
        self.usb = UsbMonitor()
        self.logs = LogCollector(config.log_limit)

        # Events survive failed deliveries; slow collectors hand their results over through `pending`.
        self.events: deque[dict] = deque(spool.load(config.spool_file, EVENT_BUFFER), maxlen=EVENT_BUFFER)
        if self.events:
            log.info("Önceki çalışmadan kalan %d olay gönderilmek üzere yüklendi", len(self.events))
        # Events taken out of the queue for the report being sent. They still count as undelivered.
        self.in_flight: list[dict] = []
        self.pending: dict = {}
        self.system_info = collect_system_info()
        self.send_system = True
        # Consecutive reports the server did not accept; drives the retry delay.
        self.failures = 0
        # Events given up on because the server refused the report that carried them.
        self.dropped_events = 0
        # Events the server reported as already delivered by an earlier attempt.
        self.repeated_events = 0
        # Outcome of the last run of every collector, and the state the server last accepted.
        self.health: dict[str, dict] = {}
        self.accepted_status: dict | None = None
        self.status_sent_at = 0.0

    # Enrollment -----------------------------------------------------------

    def _load_token(self) -> str | None:
        """The token of an earlier enrollment, if it was issued by the server configured now."""
        try:
            state = json.loads(self.config.state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(state, dict) or state.get("server_url") != self.config.server_url:
            return None
        token = state.get("token")
        return token if isinstance(token, str) and token else None

    def _save_token(self, token: str) -> None:
        write_private(self.config.state_file, json.dumps({"server_url": self.config.server_url, "token": token}))

    def enroll(self) -> None:
        if not self.config.enrollment_key:
            raise SystemExit("Kayıt anahtarı tanımlı değil. --enrollment-key parametresini veya yapılandırma dosyasını kullanın.")
        response = self.client.post("/api/agent/enroll", {
            "enrollment_key": self.config.enrollment_key,
            "machine_id": machine_id(),
            "system": self.system_info,
        })
        token = response.get("token")
        if not isinstance(token, str) or not token:
            raise ConnectionError("Sunucunun kayıt yanıtında ajan anahtarı yok")
        self.client.token = token
        try:
            self._save_token(token)
        except OSError as exc:
            # The agent keeps working with the token in memory and enrolls again after a restart.
            log.warning("Ajan anahtarı diske yazılamadı: %s", exc)
        log.info("Sunucuya kayıt tamamlandı (bilgisayar kimliği %s)", response.get("host_id"))

    def ensure_enrolled(self) -> None:
        self.client.token = self._load_token()
        backoff = 5.0
        while not self.client.token and not self.stop_event.is_set():
            try:
                self.enroll()
            except ApiError as exc:
                if exc.status == 403:
                    raise SystemExit("Sunucu kayıt anahtarını reddetti.") from exc
                log.warning("Kayıt başarısız: %s", exc)
            except OSError as exc:
                log.warning("Sunucuya ulaşılamıyor (%s), %d sn sonra yeniden denenecek", exc, backoff)
            if not self.client.token:
                self.stop_event.wait(backoff)
                backoff = min(backoff * 2, MAX_BACKOFF)

    # Background collectors --------------------------------------------------

    def _note_health(self, name: str, error: Exception | str | None = None) -> None:
        """Remember how the last run of a collector ended, so that the server learns where this computer is blind."""
        text = f"{type(error).__name__}: {error}" if isinstance(error, Exception) else error
        entry = {
            "ok": error is None,
            "error": text[:MAX_ERROR_LENGTH] if text else None,
            "at": datetime.now(timezone.utc).isoformat(),
        }
        with self.lock:
            self.health[name] = entry

    def _run_collector(self, name: str, work) -> None:
        try:
            work()
        except Exception as exc:  # noqa: BLE001 - one failing collector must not stop the agent
            log.exception("%s toplayıcısı hata verdi", name)
            self._note_health(name, exc)
        else:
            self._note_health(name)

    def _periodic(self, name: str, interval: float, work, initial_delay: float = 0) -> None:
        def loop() -> None:
            self.stop_event.wait(initial_delay)
            while not self.stop_event.is_set():
                self._run_collector(name, work)
                self.stop_event.wait(interval)

        threading.Thread(target=loop, name=name, daemon=True).start()

    def _add_events(self, events: list[dict]) -> None:
        if not events:
            return
        stamp = datetime.now(timezone.utc).isoformat()
        with self.lock:
            for event in events:
                event.setdefault("ts", stamp)
                # Stays with the event through every retry and through the queue on disk. When a report
                # reached the server but its answer was lost, the server recognizes the second copy by it.
                event.setdefault("id", uuid.uuid4().hex)
                self.events.append(event)
        if self.failures:
            # During an outage the queue on disk is kept current, so that an agent that is killed or a
            # computer that loses power does not take the events collected since the last attempt with it.
            self._spool()

    def _collect_processes(self) -> None:
        processes = self.processes.collect()
        connections, listening = self.connections.collect()
        try:
            sessions = collect_sessions()
            self._note_health("sessions")
        except Exception as exc:  # noqa: BLE001 - the process report is sent without the sign-ins
            log.exception("Oturumlar okunamadı")
            self._note_health("sessions", exc)
            sessions = None
        with self.lock:
            self.pending.update(processes=processes, connections=connections, listening=listening)
            if sessions is not None:
                self.pending["sessions"] = sessions

    def _collect_security(self) -> None:
        # Read first: a failing audit must not hold back the accounts, nor the other way round.
        accounts = collect_accounts()
        self._note_health("accounts", "Yerel hesaplar okunamadı" if accounts is None else None)
        if accounts is not None:
            with self.lock:
                self.pending["accounts"] = accounts
        security = collect_security()
        with self.lock:
            self.pending["security"] = security

    def _collect_software(self) -> None:
        programs = collect_software()
        if programs is None:
            # A system without a package register: nothing is wrong, there is just nothing to report.
            log.debug("Bu sistemde okunabilen bir yazılım kaydı yok")
            return
        with self.lock:
            self.pending["software"] = programs

    # Main loop ------------------------------------------------------------

    def _build_payload(self) -> tuple[dict, list[dict]]:
        try:
            metrics = self.metrics.collect()
            metrics["process_count"] = self.processes.total
            metrics["connection_count"] = self.connections.total
            self._note_health("metrics")
        except Exception as exc:  # noqa: BLE001 - a failed reading must not hold back the events and snapshots
            log.exception("Ölçümler okunamadı, rapor ölçümsüz gönderiliyor")
            self._note_health("metrics", exc)
            metrics = None
        with self.lock:
            payload = dict(self.pending)
            self.pending.clear()
            events = [self.events.popleft() for _ in range(min(len(self.events), MAX_EVENTS_PER_REQUEST))]
            self.in_flight = events
        if metrics is not None:
            payload["metrics"] = metrics
        payload["events"] = events
        payload["sent_at"] = datetime.now(timezone.utc).isoformat()
        if self.send_system:
            payload["system"] = self.system_info
        status = self._status()
        if self._status_due(status):
            payload["agent_status"] = status
        return payload, events

    def _status(self) -> dict:
        """The state of the collectors and of the event queue, for the report being built."""
        with self.lock:
            return {
                "collectors": {name: dict(entry) for name, entry in self.health.items()},
                "queued_events": len(self.events),
                "dropped_events": self.dropped_events,
                "repeated_events": self.repeated_events,
                "log_collection": self.config.log_collection,
            }

    def _status_due(self, status: dict) -> bool:
        """Whether the server should hear the state again: it differs from the accepted one, or that one is old."""
        def comparable(value: dict) -> dict:
            # The time of the last run changes on every cycle and alone is no reason to report.
            collectors = {name: (entry["ok"], entry["error"]) for name, entry in value["collectors"].items()}
            return {**value, "collectors": collectors}

        if self.accepted_status is None or time.monotonic() - self.status_sent_at >= STATUS_INTERVAL:
            return True
        return comparable(status) != comparable(self.accepted_status)

    def _restore(self, payload: dict, events: list[dict]) -> None:
        """Put an undelivered report back: its events in front of the newer ones, its snapshots unless replaced.

        The state of the agent is not among them; the next report describes it anew.
        """
        with self.lock:
            # Built from a list so that a full buffer gives up its oldest events, as it does on append.
            self.events = deque(events + list(self.events), maxlen=EVENT_BUFFER)
            self.in_flight = []
            for key in ("processes", "connections", "listening", "security", "sessions", "accounts", "software"):
                if key in payload:
                    self.pending.setdefault(key, payload[key])

    def _settle(self) -> None:
        """The report in flight reached its end: accepted by the server, or given up."""
        with self.lock:
            self.in_flight = []

    def _spool(self) -> None:
        """Write every undelivered event to disk, including those of a report that is being sent right now."""
        with self.spool_lock:
            with self.lock:
                events = self.in_flight + list(self.events)
            spool.save(self.config.spool_file, events)

    def collect_once(self) -> dict:
        """Run every collector one time and return what the agent would report. Nothing is sent or stored."""
        results: dict = {"system": self.system_info}
        errors: dict[str, str] = {}

        def attempt(name: str, work):
            try:
                return work()
            except Exception as exc:  # noqa: BLE001 - the purpose is to show which collector fails
                errors[name] = f"{type(exc).__name__}: {exc}"
                return None

        # Rates need two readings; the first one only sets the reference point.
        attempt("metrics", self.metrics.collect)
        time.sleep(1.0)
        results["metrics"] = attempt("metrics", self.metrics.collect)
        results["processes"] = attempt("processes", self.processes.collect)
        sockets = attempt("connections", self.connections.collect)
        results["connections"], results["listening"] = sockets if sockets else (None, None)
        results["sessions"] = attempt("sessions", collect_sessions)
        results["security"] = attempt("security", collect_security)
        results["accounts"] = attempt("accounts", collect_accounts)
        results["software"] = attempt("software", collect_software)
        results["usb"] = attempt("usb", self.usb.scan)
        results["logs"] = attempt("logs", self.logs.scan) if self.config.log_collection else []
        results["errors"] = errors
        return results

    def run(self) -> None:
        self.ensure_enrolled()
        if self.stop_event.is_set():
            return
        log.info("Ajan çalışıyor, sunucu: %s", self.config.server_url)

        # The periodic run below tries again when this one fails.
        self._run_collector("processes", self._collect_processes)
        self._periodic(
            "processes", self.config.process_interval, self._collect_processes, self.config.process_interval
        )
        self._periodic("security", self.config.security_interval, self._collect_security)
        self._periodic("software", self.config.software_interval, self._collect_software)
        self._periodic("integrity", self.config.integrity_interval, lambda: self._add_events(self.integrity.scan()))
        self._periodic("usb", self.config.usb_interval, lambda: self._add_events(self.usb.scan()))
        if self.config.log_collection:
            self._periodic("logs", self.config.log_interval, lambda: self._add_events(self.logs.scan()))

        while not self.stop_event.is_set():
            started = time.monotonic()
            self.report()
            self.stop_event.wait(max(0.5, self.retry_delay() - (time.monotonic() - started)))
        self._spool()

    def retry_delay(self) -> float:
        """Seconds until the next report: the configured interval, doubled per consecutive failure up to a limit."""
        if not self.failures:
            return self.config.metrics_interval
        return min(self.config.metrics_interval * (2 ** min(self.failures, 5)), MAX_BACKOFF)

    def report(self) -> bool:
        """Collect and send one report. Returns whether the server accepted it.

        What happens to an unaccepted report depends on why. When the server could not be reached or
        failed, the report is put back and sent again later. When the server refused the content,
        sending it again would fail the same way on every cycle and hold back everything collected
        afterwards, so that one report is given up and the next cycle continues with fresh data.
        """
        payload, events = self._build_payload()
        try:
            answer = self.client.post("/api/agent/ingest", payload)
        except ApiError as exc:
            if exc.status == 401:
                self._restore(payload, events)
                log.warning("Ajan anahtarı geçersiz, yeniden kayıt yapılıyor")
                self.config.state_file.unlink(missing_ok=True)
                self.ensure_enrolled()
                self.send_system = True
                self.accepted_status = None
            elif exc.rejected:
                self._settle()
                self.failures = 0
                self.dropped_events += len(events)
                log.error("Sunucu raporu reddetti, %d olay ile birlikte bırakıldı: %s", len(events), exc)
                self._spool()
            else:
                self._restore(payload, events)
                self.failures += 1
                log.warning("Veri gönderilemedi: %s", exc)
                self._spool()
            return False
        except OSError as exc:
            self._restore(payload, events)
            self.failures += 1
            if self.failures == 1 or self.failures % 12 == 0:
                log.warning("Sunucuya ulaşılamıyor: %s", exc)
            self._spool()
            return False

        self._settle()
        if "agent_status" in payload:
            self.accepted_status = payload["agent_status"]
            self.status_sent_at = time.monotonic()
        repeated = answer.get("duplicates")
        if isinstance(repeated, int) and not isinstance(repeated, bool) and repeated > 0:
            self.repeated_events += repeated
            log.info("Sunucu %d olayı önceki bir gönderimden zaten almıştı", repeated)
        if self.failures:
            log.info("Sunucu bağlantısı yeniden kuruldu")
        if self.failures or self.config.spool_file.exists():
            self._spool()
        self.failures = 0
        self.send_system = False
        return True

    def stop(self) -> None:
        self.stop_event.set()

"""Kesinti dayanıklılığının gerçek bileşenlerle ölçülmesi.

Bu betik hiçbir veri üretmez ve hiçbir bileşeni taklit etmez. Gerçek sunucuyu (uvicorn ve PostgreSQL)
ve gerçek ajanı (python -m sentinel_agent) ayrı süreçler olarak başlatır. Ajanın bütünlüğünü izlediği
bir dosyayı gerçekten değiştirir; her değişikliğin içeriği farklı olduğundan, değişikliğin ürettiği
olay sunucuda SHA-256 özetiyle tek tek izlenebilir. Beş durum ölçülür:

  1. Olağan çalışma: bir değişikliğin panelde görünmesine kadar geçen süre.
  2. Sunucu kesintisi: sunucu kapalıyken oluşan olayların, sunucu döndükten sonra eksiksiz ve
     sırasıyla ulaşıp ulaşmadığı; ulaşma süresi.
  3. Kesinti sırasında ajanın sonlandırılması: ajan süreci uyarı verilmeden öldürülür (SIGKILL),
     yeniden başlatılır; bellekteki olayların diskteki kuyruktan geri gelip gelmediği.
  4. Ajanın durması: sunucunun çevrimdışı uyarısını açma ve ajan dönünce kapatma süresi.
  5. Yanıtın kaybolması: ajan ile sunucu arasına yerleştirilen bir aktarıcı, isteği sunucuya iletir
     ama sunucunun yanıtını ajana ulaştırmaz. Sunucu raporu işlemiş, ajan ise bunu öğrenememiştir;
     ajan aynı olayları yeniden gönderir. Olayların sunucuda bir kez mi iki kez mi saklandığı ölçülür.

Aktarıcı yalnızca beşinci durumda kullanılır ve içeriğe dokunmaz: baytları olduğu gibi iletir, istenen
süre boyunca yanıtı iletmeden bağlantıyı kapatır. Ağda yanıtın yolda kaybolmasının karşılığıdır.

Çalıştırma (depo kök dizininden, PostgreSQL erişilebilir olmalıdır; yaklaşık 9 dakika):

    python experiments/validate_resilience.py

Veritabanı adresi SENTINEL_BENCH_DATABASE_URL değişkeninden okunur ve her çalıştırmada sıfırlanır
(adı "_bench" ile bitmelidir). Sonuçlar experiments/results/resilience.json dosyasına yazılır;
dosyada bilgisayar adı, kullanıcı adı veya dosya yolu bulunmaz.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import http.client
import json
import os
import platform
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

from benchmark_ingest import ENROLLMENT_KEY, Server, default_database_url, request, reset_database  # noqa: E402

RESULTS_FILE = ROOT / "experiments" / "results" / "resilience.json"
ADMIN_PASSWORD = "yuk-testi-parolasi"
METRICS_TOKEN = "dayaniklilik-deneyi-olcum-anahtari"
# The shortest scan interval the agent accepts; every other setting keeps its default.
INTEGRITY_INTERVAL = 5
OFFLINE_AFTER_SECONDS = 30
POLL_SECONDS = 0.25


def info(message: str) -> None:
    print(f"[dayanıklılık] {message}", flush=True)


class Relay:
    """Passes connections on to the server unchanged; on request it withholds the server's answers.

    With `withhold` set, the request still reaches the server and is handled there, but the connection
    to the agent is closed before any byte of the answer is passed on. For the agent this is a report
    whose outcome is unknown, which is the case that leads to a second delivery of the same events.
    """

    def __init__(self, listen_port: int, server_port: int) -> None:
        self.server_port = server_port
        self.withhold = False
        self.withheld = 0
        self.passed = 0
        self.listener = socket.create_server(("127.0.0.1", listen_port))
        self.listener.settimeout(0.5)
        self.closed = threading.Event()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while not self.closed.is_set():
            try:
                client, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            threading.Thread(target=self._serve, args=(client,), daemon=True).start()

    def _serve(self, client: socket.socket) -> None:
        try:
            upstream = socket.create_connection(("127.0.0.1", self.server_port), timeout=30)
        except OSError:
            client.close()
            return

        def forward_request() -> None:
            try:
                while data := client.recv(65536):
                    upstream.sendall(data)
            except OSError:
                pass

        threading.Thread(target=forward_request, daemon=True).start()
        answered = False
        try:
            while data := upstream.recv(65536):
                if self.withhold:
                    # The server has answered, so it has finished handling the request.
                    self.withheld += 1
                    return
                client.sendall(data)
                answered = True
        except OSError:
            pass
        finally:
            if answered:
                self.passed += 1
            for connection in (client, upstream):
                try:
                    connection.close()
                except OSError:
                    pass

    def close(self) -> None:
        self.closed.set()
        self.listener.close()


class AgentProcess:
    """The real agent as its own process, configured to watch one file."""

    def __init__(self, workdir: Path, port: int, watched: Path) -> None:
        self.data_dir = workdir / "ajan-verisi"
        self.config = workdir / "agent.toml"
        self.log = workdir / "agent.log"
        self.watched = watched
        self.process: subprocess.Popen | None = None
        self.configure(port)

    def configure(self, port: int) -> None:
        """Point the agent at a port on this computer. Takes effect at its next start."""
        self.config.write_text(
            f"server_url = {json.dumps(f'http://127.0.0.1:{port}')}\n"
            f"enrollment_key = {json.dumps(ENROLLMENT_KEY)}\n"
            f"integrity_paths = [{json.dumps(str(self.watched))}]\n"
            f"integrity_interval = {INTEGRITY_INTERVAL}\n"
            "log_collection = false\n",
            encoding="utf-8",
        )

    def start(self) -> None:
        with self.log.open("ab") as output:
            self.process = subprocess.Popen(  # noqa: S603 - fixed arguments
                [sys.executable, "-m", "sentinel_agent", "-c", str(self.config), "--data-dir", str(self.data_dir)],
                cwd=ROOT / "agent", env={**os.environ, "PYTHONUTF8": "1"}, stdout=output, stderr=output,
            )

    def stop(self, hard: bool = False) -> None:
        """hard ends the process without giving it a chance to write anything, like a power loss."""
        if self.process is None:
            return
        if hard:
            self.process.kill()
        else:
            self.process.terminate()
        self.process.wait(timeout=20)
        self.process = None

    def reference(self) -> dict[str, str]:
        """The integrity reference on disk: it holds a digest once the agent has seen that content."""
        try:
            state = json.loads((self.data_dir / "integrity.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return state if isinstance(state, dict) else {}

    def spooled_digests(self) -> set[str]:
        try:
            events = json.loads((self.data_dir / "events.spool.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return set()
        return {str((event.get("details") or {}).get("new_sha256")) for event in events if isinstance(event, dict)}


class Experiment:
    def __init__(self, database_url: str, port: int, workdir: Path) -> None:
        self.database_url = database_url
        self.port = port
        self.watched = workdir / "izlenen-dosya.conf"
        self.watched.write_text("başlangıç içeriği\n", encoding="utf-8")
        self.agent = AgentProcess(workdir, port, self.watched)
        self.server: Server | None = None
        self.relay: Relay | None = None
        self.run_id = uuid.uuid4().hex[:8]
        self.changes = 0
        self.token = ""
        self.host_id = ""

    # Building blocks ------------------------------------------------------------

    def start_server(self) -> float:
        """Start the server and return the moment it answered its first request."""
        self.server = Server(self.database_url, self.port)
        self.server.wait_until_ready()
        return time.monotonic()

    def stop_server(self) -> None:
        assert self.server is not None
        self.server.stop()
        self.server = None

    def sign_in(self) -> None:
        status, body = request(self.port, "POST", "/api/auth/login", {"username": "admin", "password": ADMIN_PASSWORD})
        if status != 200:
            raise SystemExit(f"Yönetici oturumu açılamadı: HTTP {status}")
        self.token = body["token"]

    def wait_for(self, condition, seconds: float, what: str):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            value = condition()
            if value:
                return value
            time.sleep(POLL_SECONDS)
        raise SystemExit(f"Beklenen durum {seconds:.0f} saniyede oluşmadı: {what}")

    def change_file(self) -> dict:
        """Really modify the watched file and wait until the agent has seen the new content."""
        self.changes += 1
        content = f"sentinel dayanıklılık deneyi {self.run_id} değişiklik {self.changes}\n".encode()
        digest = hashlib.sha256(content).hexdigest()
        written = time.time()
        self.watched.write_bytes(content)
        self.wait_for(lambda: digest in self.agent.reference().values(), 4 * INTEGRITY_INTERVAL + 10, "ajan değişikliği görmedi")
        return {"digest": digest, "written": written, "seen": time.time()}

    def delivered(self) -> dict[str, list[dict]]:
        """Integrity events the server holds for the host, by the digest of the content they report."""
        status, body = request(
            self.port, "GET", f"/api/events?host_id={self.host_id}&category=integrity&limit=500", token=self.token
        )
        if status != 200:
            raise SystemExit(f"Olaylar okunamadı: HTTP {status}")
        found: dict[str, list[dict]] = {}
        for event in body["items"]:
            found.setdefault(str((event.get("details") or {}).get("new_sha256")), []).append(event)
        return found

    def offline_alert(self) -> bool:
        status, body = request(
            self.port, "GET", f"/api/alerts?status=active&host_id={self.host_id}&limit=200", token=self.token
        )
        if status != 200:
            raise SystemExit(f"Uyarılar okunamadı: HTTP {status}")
        return any(alert["rule_key"] == "agent.offline" for alert in body["items"])

    def account(self, produced: list[dict]) -> dict:
        """Compare what was produced with what the server holds: loss, duplicates, order, event times."""
        found = self.delivered()
        digests = [change["digest"] for change in produced]
        present = [digest for digest in digests if digest in found]
        identifiers = [found[digest][0]["id"] for digest in present]
        clock_errors = [
            abs(datetime.fromisoformat(found[change["digest"]][0]["ts"]).timestamp() - change["seen"])
            for change in produced if change["digest"] in found
        ]
        return {
            "produced": len(digests),
            "delivered": len(present),
            "lost": len(digests) - len(present),
            "duplicates": sum(len(found[digest]) - 1 for digest in present),
            "order_preserved": identifiers == sorted(identifiers),
            # How far the stored event time is from the moment the agent saw the change, at most.
            "max_event_time_error_seconds": round(max(clock_errors), 2) if clock_errors else None,
        }

    # Phases ---------------------------------------------------------------------

    def prepare(self) -> None:
        self.start_server()
        self.sign_in()
        self.agent.start()
        self.wait_for(lambda: self.agent.reference(), 60, "ajan bütünlük referansını oluşturmadı")
        hosts = self.wait_for(
            lambda: request(self.port, "GET", "/api/hosts", token=self.token)[1], 60, "ajan sunucuya kaydolmadı"
        )
        self.host_id = hosts[0]["id"]

    def normal_operation(self, count: int) -> dict:
        info(f"1/5 olağan çalışma: {count} değişiklik")
        latencies = []
        produced = []
        for _ in range(count):
            change = self.change_file()
            self.wait_for(lambda digest=change["digest"]: digest in self.delivered(), 60, "olay sunucuya ulaşmadı")
            latencies.append(time.time() - change["written"])
            produced.append(change)
        return {
            **self.account(produced),
            "latency_seconds": {
                "median": round(statistics.median(latencies), 2), "max": round(max(latencies), 2),
                "values": [round(value, 2) for value in latencies],
            },
        }

    def server_outage(self, count: int, outage_seconds: float) -> dict:
        info(f"2/5 sunucu kesintisi: {outage_seconds:.0f} saniye, {count} değişiklik")
        self.stop_server()
        down = time.monotonic()
        # The first changes fall before the agent has noticed the outage, the later ones after.
        produced = [self.change_file() for _ in range(count)]
        time.sleep(max(0.0, outage_seconds - (time.monotonic() - down)))
        outage = time.monotonic() - down

        up = self.start_server()
        self.wait_for(lambda: all(c["digest"] in self.delivered() for c in produced), 180, "kesinti olayları ulaşmadı")
        return {**self.account(produced), "outage_seconds": round(outage, 1), "recovery_seconds": round(time.monotonic() - up, 1)}

    def killed_during_outage(self, count: int) -> dict:
        info(f"3/5 kesinti sırasında ajanın öldürülmesi: {count} değişiklik")
        self.stop_server()
        # The agent notices the outage on its next report; from then on it keeps its queue on disk.
        time.sleep(12)
        produced = [self.change_file() for _ in range(count)]
        digests = {change["digest"] for change in produced}
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not digests <= self.agent.spooled_digests():
            time.sleep(POLL_SECONDS)
        on_disk = len(digests & self.agent.spooled_digests())

        self.agent.stop(hard=True)
        self.agent.start()
        up = self.start_server()
        self.wait_for(
            lambda: sum(1 for c in produced if c["digest"] in self.delivered()) >= on_disk, 180, "saklanan olaylar ulaşmadı"
        )
        # A little longer, so that a duplicate or a late event would be counted too.
        time.sleep(15)
        return {**self.account(produced), "on_disk_when_killed": on_disk, "recovery_seconds": round(time.monotonic() - up - 15, 1)}

    def agent_stopped(self) -> dict:
        info("4/5 ajanın durması: çevrimdışı uyarısı")
        self.wait_for(lambda: not self.offline_alert(), 60, "önceki çevrimdışı uyarısı kapanmadı")
        time.sleep(10)
        self.agent.stop()
        stopped = time.monotonic()
        self.wait_for(self.offline_alert, OFFLINE_AFTER_SECONDS + 90, "çevrimdışı uyarısı açılmadı")
        opened = time.monotonic() - stopped

        self.agent.start()
        started = time.monotonic()
        self.wait_for(lambda: not self.offline_alert(), 120, "çevrimdışı uyarısı kapanmadı")
        return {
            "offline_after_seconds": OFFLINE_AFTER_SECONDS,
            "alert_opened_after_seconds": round(opened, 1),
            "alert_closed_after_restart_seconds": round(time.monotonic() - started, 1),
        }

    def repeats_recognized(self) -> int:
        """The server's own count of events it left out because an earlier report had delivered them."""
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            connection.request("GET", "/api/metrics", headers={"Authorization": f"Bearer {METRICS_TOKEN}"})
            response = connection.getresponse()
            text = response.read().decode()
            if response.status != 200:
                raise SystemExit(f"Sunucu ölçümleri okunamadı: HTTP {response.status}")
        finally:
            connection.close()
        for line in text.splitlines():
            if line.startswith("sentinel_duplicate_events_total "):
                return int(float(line.split()[1]))
        raise SystemExit("Sunucu ölçümlerinde yinelenen olay sayacı yok")

    def lost_answers(self, count: int, seconds: float) -> dict:
        info(f"5/5 yanıtın kaybolması: {seconds:.0f} saniye, {count} değişiklik")
        self.agent.stop()
        self.relay = Relay(self.port + 1, self.port)
        self.agent.configure(self.port + 1)
        self.agent.start()
        # One change with the relay passing everything, to see that the path through it works.
        first = self.change_file()
        self.wait_for(lambda: first["digest"] in self.delivered(), 90, "aktarıcı üzerinden olay ulaşmadı")
        before = self.repeats_recognized()

        self.relay.withhold = True
        started = time.monotonic()
        produced = [self.change_file() for _ in range(count)]
        time.sleep(max(0.0, seconds - (time.monotonic() - started)))
        withheld = self.relay.withheld
        self.relay.withhold = False
        passed = self.relay.passed
        restored = time.monotonic()
        self.wait_for(lambda: self.relay.passed > passed, 120, "yanıtlar yeniden iletildikten sonra rapor ulaşmadı")
        recovery = time.monotonic() - restored
        # A little longer, so that a late copy would be counted too.
        time.sleep(15)
        return {
            **self.account(produced),
            "seconds_without_answers": round(restored - started, 1),
            "reports_handled_without_answer": withheld,
            "repeated_events_recognized": self.repeats_recognized() - before,
            "recovery_seconds": round(recovery, 1),
        }

    def close(self) -> None:
        self.agent.stop()
        if self.relay is not None:
            self.relay.close()
        if self.server is not None:
            self.server.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="Kesinti dayanıklılığını gerçek sunucu ve gerçek ajanla ölçer.")
    parser.add_argument("--database-url", default=default_database_url())
    parser.add_argument("--port", type=int, default=8791)
    parser.add_argument("--changes", type=int, default=6, help="Her durumda yapılacak dosya değişikliği sayısı")
    parser.add_argument("--outage-seconds", type=float, default=120, help="İkinci durumdaki sunucu kesintisinin süresi")

    parser.add_argument("--lost-answer-seconds", type=float, default=60, help="Beşinci durumda yanıtların iletilmediği süre")
    args = parser.parse_args()

    os.environ["SENTINEL_OFFLINE_AFTER_SECONDS"] = str(OFFLINE_AFTER_SECONDS)
    os.environ["SENTINEL_METRICS_TOKEN"] = METRICS_TOKEN
    started = time.monotonic()
    postgres = asyncio.run(reset_database(args.database_url))

    with tempfile.TemporaryDirectory(prefix="sentinel-dayaniklilik-") as folder:
        experiment = Experiment(args.database_url, args.port, Path(folder))
        try:
            experiment.prepare()
            phases = {
                "normal_operation": experiment.normal_operation(args.changes),
                "server_outage": experiment.server_outage(args.changes, args.outage_seconds),
                "killed_during_outage": experiment.killed_during_outage(args.changes),
                "agent_stopped": experiment.agent_stopped(),
                "lost_answers": experiment.lost_answers(args.changes, args.lost_answer_seconds),
            }
        finally:
            experiment.close()

    results = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "environment": {
            "platform": platform.platform(), "python": platform.python_version(), "postgresql": postgres,
        },
        "parameters": {
            "changes_per_phase": args.changes, "integrity_interval_seconds": INTEGRITY_INTERVAL,
            "metrics_interval_seconds": 5, "max_backoff_seconds": 60, "offline_check_seconds": 30,
        },
        **phases,
        "duration_seconds": round(time.monotonic() - started),
    }
    RESULTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_FILE.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    normal, outage, killed, stopped, unanswered = (phases[key] for key in phases)
    print()
    print(" Durum                              | Üretilen | Ulaşan | Kayıp | Yinelenen | Sıra korundu")
    for label, phase in (("Olağan çalışma", normal), ("Sunucu kesintisi", outage), ("Kesintide ajanın öldürülmesi", killed),
                         ("Yanıtın kaybolması", unanswered)):
        print(f" {label:<34} | {phase['produced']:>8} | {phase['delivered']:>6} | {phase['lost']:>5} | "
              f"{phase['duplicates']:>9} | {'evet' if phase['order_preserved'] else 'hayır'}")
    print()
    print(f" Olağan çalışmada değişiklikten panele: ortanca {normal['latency_seconds']['median']} sn, "
          f"en çok {normal['latency_seconds']['max']} sn")
    print(f" {outage['outage_seconds']} sn kesintiden sonra tüm olayların ulaşması: {outage['recovery_seconds']} sn")
    print(f" Öldürülen ajanın diskteki kuyruğunda {killed['on_disk_when_killed']} / {killed['produced']} olay vardı")
    print(f" Çevrimdışı uyarısı {stopped['alert_opened_after_seconds']} sn sonra açıldı, ajan döndükten "
          f"{stopped['alert_closed_after_restart_seconds']} sn sonra kapandı")
    print(f" Yanıtı iletilmeyen {unanswered['reports_handled_without_answer']} raporda sunucu "
          f"{unanswered['repeated_events_recognized']} yinelenen olayı tanıyıp saklamadı")
    print(f"\nSonuçlar: {RESULTS_FILE.relative_to(ROOT)}  ({results['duration_seconds']} sn)")


if __name__ == "__main__":
    main()

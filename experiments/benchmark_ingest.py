"""Veri kabul uç noktasının yük altındaki başarımının ölçülmesi.

Betik kendi sunucu sürecini ayrı bir PostgreSQL veritabanı üzerinde başlatır,
ajan protokolüyle gerçek HTTP istekleri gönderir ve iki ölçüm yapar:

  1. Bilgisayarın kayıtlı ölçüm geçmişinin tek bir isteğin yanıt süresine etkisi.
  2. Eş zamanlı ajan bağlantısı sayısına göre yanıt süresi ve işlenen istek sayısı.
     Her bilgisayarın geçmişi 1440 örnekle (120 dakika) doldurulur; böylece ölçüm
     sistemin kararlı durumunu yansıtır.

Çalıştırma (depo kök dizininden, PostgreSQL erişilebilir olmalıdır):

    python experiments/benchmark_ingest.py

Veritabanı adresi SENTINEL_BENCH_DATABASE_URL değişkeninden okunur. Veritabanı
her çalıştırmada silinip yeniden oluşturulduğu için adının "_bench" ile bitmesi
zorunludur. Sonuçlar experiments/results/ingest.json dosyasına yazılır.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import http.client
import json
import os
import platform
import random
import statistics
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

from load_payloads import LoadHost  # noqa: E402

RESULTS_FILE = ROOT / "experiments" / "results" / "ingest.json"
ENROLLMENT_KEY = "yuk-testi-kayit-anahtari"
STEADY_STATE_SAMPLES = 1440
AGENT_INTERVAL_SECONDS = 5


def default_database_url() -> str:
    return os.environ.get(
        "SENTINEL_BENCH_DATABASE_URL",
        f"postgresql+asyncpg://{quote(getpass.getuser(), safe='')}@localhost:5432/sentinel_bench",
    )


def connection_options(url: str) -> tuple[str, dict]:
    from sqlalchemy.engine import make_url

    parsed = make_url(url)
    if not (parsed.database or "").endswith("_bench"):
        raise SystemExit("Güvenlik önlemi: yük testi veritabanının adı '_bench' ile bitmelidir.")
    options = {"host": parsed.host, "port": parsed.port, "user": parsed.username, "password": parsed.password}
    return parsed.database, {key: value for key, value in options.items() if value is not None}


async def reset_database(url: str) -> str:
    import asyncpg

    database, options = connection_options(url)
    admin = await asyncpg.connect(database="postgres", **options)
    try:
        if not await admin.fetchval("SELECT 1 FROM pg_database WHERE datname = $1", database):
            await admin.execute(f'CREATE DATABASE "{database}"')
        version = await admin.fetchval("SHOW server_version")
    finally:
        await admin.close()
    connection = await asyncpg.connect(database=database, **options)
    try:
        await connection.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
    finally:
        await connection.close()
    return version


async def seed_history(url: str, host_ids: list[str], samples: int) -> None:
    """Write a full metric history for each host directly, spaced like real agent reports."""
    if samples <= 0:
        return
    import asyncpg

    database, options = connection_options(url)
    rng = random.Random(7)
    now = datetime.now(timezone.utc)
    connection = await asyncpg.connect(database=database, **options)
    try:
        for host_id in host_ids:
            base_cpu, base_mem = rng.uniform(10, 35), rng.uniform(40, 70)
            records = [
                (
                    host_id, now - timedelta(seconds=AGENT_INTERVAL_SECONDS * (index + 1)),
                    max(1.0, rng.gauss(base_cpu, 4)), rng.gauss(base_mem, 1), 5.0, 60.0, 2e6, 1e6,
                    abs(rng.gauss(9e4, 6e4)), 6e5, 180 + int(rng.gauss(0, 3)), 50,
                )
                for index in range(samples)
            ]
            await connection.copy_records_to_table(
                "metric_samples", records=records,
                columns=["host_id", "ts", "cpu", "mem", "swap", "disk", "disk_read_rate", "disk_write_rate",
                         "net_sent_rate", "net_recv_rate", "process_count", "connection_count"],
            )
    finally:
        await connection.close()


class Server:
    """The API process under test."""

    def __init__(self, database_url: str, port: int) -> None:
        self.port = port
        environment = {
            **os.environ,
            "PYTHONUTF8": "1",
            "SENTINEL_DATABASE_URL": database_url,
            "SENTINEL_ENROLLMENT_KEY": ENROLLMENT_KEY,
            "SENTINEL_SECRET_KEY": "yuk-testi-icin-yeterince-uzun-imza-anahtari",
            "SENTINEL_ADMIN_PASSWORD": "yuk-testi-parolasi",
            "SENTINEL_ELASTICSEARCH_URL": "",
            "SENTINEL_WEB_DIR": "",
        }
        self.process = subprocess.Popen(  # noqa: S603 - fixed arguments
            [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port),
             "--log-level", "warning"],
            cwd=ROOT / "server", env=environment,
        )

    def wait_until_ready(self, seconds: int = 60) -> None:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise SystemExit("Sunucu başlatılamadı. PostgreSQL bağlantı adresini denetleyin.")
            try:
                status, _ = request(self.port, "GET", "/api/health")
                if status == 200:
                    return
            except OSError:
                time.sleep(0.5)
        raise SystemExit("Sunucu beklenen sürede yanıt vermedi.")

    def stop(self) -> None:
        self.process.terminate()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()


def request(port: int, method: str, path: str, body: dict | None = None, token: str | None = None) -> tuple[int, dict]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        connection.request(method, path, json.dumps(body).encode() if body is not None else None, headers)
        response = connection.getresponse()
        return response.status, json.loads(response.read() or b"{}")
    finally:
        connection.close()


class BenchmarkHost:
    """One registered host with pre-encoded request bodies, so the client spends its time on the network."""

    def __init__(self, port: int, index: int) -> None:
        simulated = LoadHost(index, "", ENROLLMENT_KEY, enroll=False)
        status, enrolled = request(port, "POST", "/api/agent/enroll", {
            "enrollment_key": ENROLLMENT_KEY, "machine_id": f"bench-{uuid.uuid4().hex}", "system": simulated.system,
        })
        if status != 200:
            raise SystemExit(f"Kayıt başarısız: HTTP {status}")
        self.host_id = enrolled["host_id"]
        self.headers = {"Content-Type": "application/json", "Authorization": f"Bearer {enrolled['token']}"}
        # A real agent sends metrics every 5 seconds and adds the process and connection lists every 15 seconds.
        self.bodies = []
        for tick in range(12):
            simulated.tick = tick + 1
            payload: dict = {"metrics": simulated.metrics(), "events": []}
            if tick % 3 == 0:
                payload["processes"] = simulated.processes()
                payload["connections"], payload["listening"] = simulated.connections()
            self.bodies.append(json.dumps(payload).encode())


def send_requests(port: int, host: BenchmarkHost, stop_at: float | None, count: int | None) -> tuple[list[float], int]:
    """Send requests back to back over one connection. Returns the latencies in milliseconds and the error count."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    latencies: list[float] = []
    errors = sent = 0
    try:
        while (count is None or sent < count) and (stop_at is None or time.monotonic() < stop_at):
            body = host.bodies[sent % len(host.bodies)]
            started = time.perf_counter()
            try:
                connection.request("POST", "/api/agent/ingest", body, host.headers)
                response = connection.getresponse()
                response.read()
                ok = response.status == 200
            except (OSError, http.client.HTTPException):
                connection.close()
                ok = False
            if ok:
                latencies.append((time.perf_counter() - started) * 1000)
            else:
                errors += 1
            sent += 1
    finally:
        connection.close()
    return latencies, errors


def summarise(latencies: list[float]) -> dict:
    ordered = sorted(latencies)

    def at(share: float) -> float:
        return round(ordered[min(len(ordered) - 1, int(share * len(ordered)))], 2)

    return {
        "requests": len(ordered), "mean_ms": round(statistics.fmean(ordered), 2),
        "p50_ms": at(0.50), "p95_ms": at(0.95), "p99_ms": at(0.99), "max_ms": round(ordered[-1], 2),
    }


def measure_history(port: int, database_url: str, sizes: list[int], requests: int) -> list[dict]:
    rows = []
    for index, size in enumerate(sizes):
        host = BenchmarkHost(port, index)
        asyncio.run(seed_history(database_url, [host.host_id], size))
        send_requests(port, host, None, 5)
        latencies, errors = send_requests(port, host, None, requests)
        rows.append({"history_samples": size, "errors": errors, **summarise(latencies)})
        print(f"   geçmiş {size:>5} örnek | ortanca {rows[-1]['p50_ms']:>6} ms  yüzde 95 {rows[-1]['p95_ms']:>6} ms")
    return rows


def measure_concurrency(port: int, database_url: str, levels: list[int], seconds: float) -> list[dict]:
    rows = []
    for level in levels:
        hosts = [BenchmarkHost(port, index) for index in range(level)]
        asyncio.run(seed_history(database_url, [host.host_id for host in hosts], STEADY_STATE_SAMPLES))
        for host in hosts[:4]:
            send_requests(port, host, None, 3)

        collected: list[tuple[list[float], int]] = []
        stop_at = time.monotonic() + seconds
        started = time.monotonic()
        def worker(host: BenchmarkHost, deadline: float = stop_at, results: list = collected) -> None:
            results.append(send_requests(port, host, deadline, None))

        threads = [threading.Thread(target=worker, args=(host,)) for host in hosts]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        elapsed = time.monotonic() - started

        latencies = [value for values, _ in collected for value in values]
        rate = len(latencies) / elapsed
        rows.append({
            "concurrency": level, "seconds": round(elapsed, 1), "errors": sum(errors for _, errors in collected),
            "requests_per_second": round(rate, 1),
            # Hosts one server process can carry when each agent reports every five seconds.
            "hosts_at_agent_interval": int(rate * AGENT_INTERVAL_SECONDS),
            **summarise(latencies),
        })
        row = rows[-1]
        print(f"   {level:>3} bağlantı | {row['requests_per_second']:>7} istek/sn  ortanca {row['p50_ms']:>6} ms  "
              f"yüzde 95 {row['p95_ms']:>6} ms  yüzde 99 {row['p99_ms']:>6} ms  hata {row['errors']}")
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description="Veri kabul uç noktasının yük testini çalıştırır.")
    parser.add_argument("--database-url", default=default_database_url())
    parser.add_argument("--port", type=int, default=8055)
    parser.add_argument("--seconds", type=float, default=15.0, help="Her eş zamanlılık düzeyi için ölçüm süresi")
    parser.add_argument("--concurrency", default="1,4,16,64", help="Virgülle ayrılmış eş zamanlı bağlantı sayıları")
    parser.add_argument("--history", default="0,360,720,1440", help="Virgülle ayrılmış geçmiş uzunlukları")
    parser.add_argument("--no-figures", action="store_true")
    parser.add_argument(
        "--history-cache-hosts", type=int, default=None,
        help="Sunucunun bellekte geçmişini tuttuğu bilgisayar sayısı; 0 her istekte geçmişi veritabanından okutur",
    )
    parser.add_argument("--output", type=Path, default=RESULTS_FILE, help="Sonuç dosyası")
    args = parser.parse_args()
    if args.history_cache_hosts is not None:
        os.environ["SENTINEL_HISTORY_CACHE_HOSTS"] = str(args.history_cache_hosts)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")

    try:
        postgres_version = asyncio.run(reset_database(args.database_url))
    except OSError as exc:
        raise SystemExit(f"PostgreSQL'e bağlanılamadı: {exc}") from exc

    server = Server(args.database_url, args.port)
    try:
        server.wait_until_ready()
        print("1. Geçmiş uzunluğunun etkisi (tek bağlantı)")
        history = measure_history(args.port, args.database_url, [int(v) for v in args.history.split(",")], 200)
        print(f"2. Eş zamanlı yük (bilgisayar başına {STEADY_STATE_SAMPLES} örnek geçmiş, düzey başına {args.seconds:.0f} sn)")
        concurrency = measure_concurrency(
            args.port, args.database_url, [int(v) for v in args.concurrency.split(",")], args.seconds
        )
    finally:
        server.stop()

    results = {
        "environment": {
            "platform": platform.platform(), "machine": platform.machine(), "cpu_count": os.cpu_count(),
            "python": platform.python_version(), "postgresql": postgres_version,
            "server": "uvicorn, tek işçi süreç; istemci ve veritabanı aynı bilgisayarda",
            "history_cache_hosts": int(os.environ.get("SENTINEL_HISTORY_CACHE_HOSTS", "2000")),
        },
        "agent_interval_seconds": AGENT_INTERVAL_SECONDS,
        "history": history,
        "concurrency": concurrency,
    }
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\nSonuçlar: {output}")

    if not args.no_figures:
        import plots

        for path in plots.ingest_figures(results):
            print(f"Grafik:   {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()

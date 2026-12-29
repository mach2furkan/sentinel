"""Tespit kurallarının gerçek veri üzerinde doğrulanması.

Bu betik hiçbir veri üretmez. Ajanın gerçek toplayıcılarını (sentinel_agent) bu bilgisayarda beş
saniyede bir çalıştırır ve ölçümleri sunucunun gerçek tespit fonksiyonlarına (server/app/detection.py)
verir. Zamanı bilinen gerçek yükler oluşturur:

  cpu        tüm çekirdeklerde meşgul döngü çalıştıran süreçler
  processes  kısa süreliğine başlatılan çok sayıda süreç
  upload     bu bilgisayardaki bir alıcıya gönderilen gerçek ağ trafiği

Her yük için kuralın tetiklenip tetiklenmediği ve gecikmesi, yük dışındaki sürede ise kaç alarm
üretildiği ölçülür. Yük dışındaki alarmlar bilgisayarın o andaki gerçek kullanımından kaynaklanabilir;
betik bunları olduğu gibi raporlar.

    python experiments/validate_real.py                       (yaklaşık 20 dakika)
    python experiments/validate_real.py --baseline-minutes 6 --cycles 1

Ölçümlerin tamamı experiments/results/real.json dosyasına yazılır. Dosyada bilgisayar adı, kullanıcı
adı veya süreç adı bulunmaz; yalnızca sayısal ölçümler saklanır.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import socket
import subprocess
import sys
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))
sys.path.insert(0, str(ROOT / "agent"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from app import detection  # noqa: E402
from app.thresholds import DEFAULTS  # noqa: E402
from sentinel_agent.collectors.metrics import MetricsCollector  # noqa: E402
from sentinel_agent.collectors.processes import ProcessCollector  # noqa: E402

RESULTS_FILE = ROOT / "experiments" / "results" / "real.json"
INTERVAL = 5.0
HISTORY_SAMPLES = 1440
REST_SECONDS = 90
# A rule may fire on the sample after the load ends; alarms shortly after a load still belong to it.
GRACE_SAMPLES = 6
EXPECTED = {"cpu": ("anomaly.cpu", "perf.cpu"), "processes": ("anomaly.processes",), "upload": ("anomaly.upload",)}
WATCHED = ("anomaly.", "perf.cpu", "perf.memory", "trend.")


class Load:
    """A real workload on this computer with a known start and end."""

    name = ""
    seconds = 60

    def start(self) -> None:
        raise NotImplementedError

    def stop(self) -> None:
        raise NotImplementedError


class CpuLoad(Load):
    name, seconds = "cpu", 60

    def start(self) -> None:
        self.children = [
            subprocess.Popen([sys.executable, "-c", "while True: pass"]) for _ in range(os.cpu_count() or 2)
        ]

    def stop(self) -> None:
        for child in self.children:
            child.kill()
        for child in self.children:
            child.wait()


class ProcessLoad(Load):
    name, seconds = "processes", 45

    def __init__(self, count: int) -> None:
        self.count = count

    def start(self) -> None:
        command = [sys.executable, "-c", "import time; time.sleep(600)"] if os.name == "nt" else ["sleep", "600"]
        self.children = [subprocess.Popen(command) for _ in range(self.count)]

    def stop(self) -> None:
        for child in self.children:
            child.kill()
        for child in self.children:
            child.wait()


class UploadLoad(Load):
    """Sends real bytes through the network stack to a listener on this computer."""

    name, seconds = "upload", 45

    def __init__(self, bytes_per_second: int) -> None:
        self.rate = bytes_per_second

    def start(self) -> None:
        self.running = True
        self.server = socket.create_server(("127.0.0.1", 0))
        port = self.server.getsockname()[1]

        def receive() -> None:
            connection, _ = self.server.accept()
            with connection:
                while connection.recv(1 << 16):
                    pass

        def send() -> None:
            chunk = os.urandom(1 << 16)
            with socket.create_connection(("127.0.0.1", port)) as connection:
                started = time.monotonic()
                sent = 0
                while self.running:
                    connection.sendall(chunk)
                    sent += len(chunk)
                    ahead = sent / self.rate - (time.monotonic() - started)
                    if ahead > 0:
                        time.sleep(ahead)

        self.threads = [threading.Thread(target=receive, daemon=True), threading.Thread(target=send, daemon=True)]
        for thread in self.threads:
            thread.start()

    def stop(self) -> None:
        self.running = False
        for thread in self.threads:
            thread.join(timeout=5)
        self.server.close()


def history_row(metrics: dict) -> SimpleNamespace:
    return SimpleNamespace(
        cpu=metrics["cpu_percent"], mem=metrics["mem_percent"], net_sent_rate=metrics["net_sent_rate"],
        process_count=metrics["process_count"], disk=max((d["percent"] for d in metrics.get("disks") or []), default=0.0),
        ts=metrics["ts"],
    )


def record(baseline_seconds: float, cycles: int, loads: list[Load]) -> tuple[list[dict], list[dict]]:
    """Sample the real collectors, run the loads on schedule, evaluate every sample. Returns (samples, intervals)."""
    schedule: list[tuple[float, Load | None]] = []
    moment = baseline_seconds
    for _ in range(cycles):
        for load in loads:
            schedule.append((moment, load))
            moment += load.seconds
            schedule.append((moment, None))
            moment += REST_SECONDS
    total = moment

    metrics_collector = MetricsCollector(30.0)
    process_collector = ProcessCollector(60)
    metrics_collector.collect()
    history: deque[SimpleNamespace] = deque(maxlen=HISTORY_SAMPLES)
    samples: list[dict] = []
    intervals: list[dict] = []
    active: Load | None = None
    started = time.monotonic()
    index = 0
    print(f"Toplam süre yaklaşık {total / 60:.0f} dakika. Bu sürede bilgisayarı olağan biçimde kullanabilirsiniz.", flush=True)
    try:
        while True:
            target = started + (index + 1) * INTERVAL
            time.sleep(max(0.0, target - time.monotonic()))
            elapsed = time.monotonic() - started

            while schedule and schedule[0][0] <= elapsed:
                _, load = schedule.pop(0)
                if load is None and active is not None:
                    active.stop()
                    intervals[-1]["end"] = index
                    print(f"  {elapsed:6.0f} sn  yük bitti: {active.name}", flush=True)
                    active = None
                elif load is not None:
                    load.start()
                    active = load
                    intervals.append({"kind": load.name, "start": index, "end": None})
                    print(f"  {elapsed:6.0f} sn  yük başladı: {load.name}", flush=True)

            metrics = metrics_collector.collect()
            process_collector.collect()
            metrics["process_count"] = process_collector.total
            now = datetime.now(timezone.utc)
            metrics["ts"] = now
            findings = detection.performance_findings(metrics, list(history), DEFAULTS)
            findings += detection.trend_findings(metrics, list(history), now, DEFAULTS)
            history.appendleft(history_row(metrics))
            fired = sorted(f.rule_key for f in findings if f.rule_key.startswith(WATCHED))
            samples.append({
                "t": round(elapsed, 1), "cpu": metrics["cpu_percent"], "mem": metrics["mem_percent"],
                "net_sent_rate": round(metrics["net_sent_rate"], 1), "process_count": metrics["process_count"],
                "load": active.name if active else None, "alarms": fired,
            })
            if fired and not active:
                print(f"  {elapsed:6.0f} sn  yük dışında alarm: {', '.join(fired)}", flush=True)
            index += 1
            if elapsed >= total and not schedule:
                break
    finally:
        if active is not None:
            active.stop()
            intervals[-1]["end"] = index
    return samples, intervals


def evaluate(samples: list[dict], intervals: list[dict]) -> dict:
    owned = [False] * len(samples)
    events = []
    for interval in intervals:
        start, end = interval["start"], min(len(samples), interval["end"] + GRACE_SAMPLES)
        for index in range(start, end):
            owned[index] = True
        expected = EXPECTED[interval["kind"]]
        first = next((i for i in range(start, end) if any(a in expected for a in samples[i]["alarms"])), None)
        events.append({
            "kind": interval["kind"], "start_seconds": samples[start]["t"],
            "duration_seconds": round(samples[interval["end"] - 1]["t"] - samples[start]["t"] + INTERVAL),
            "detected": first is not None,
            "delay_seconds": round(samples[first]["t"] - samples[start]["t"] + INTERVAL) if first is not None else None,
            "rules": sorted({a for i in range(start, end) for a in samples[i]["alarms"]}),
        })

    outside: dict[str, int] = {}
    previous: set[str] = set()
    for index, sample in enumerate(samples):
        current = set() if owned[index] else set(sample["alarms"])
        for rule in current - previous:
            outside[rule] = outside.get(rule, 0) + 1
        previous = current
    quiet = sum(1 for flag in owned if not flag)
    by_kind = {}
    for kind in EXPECTED:
        own = [event for event in events if event["kind"] == kind]
        delays = [event["delay_seconds"] for event in own if event["detected"]]
        by_kind[kind] = {
            "loads": len(own), "detected": len(delays),
            "median_delay_seconds": sorted(delays)[len(delays) // 2] if delays else None,
        }
    return {
        "events": events, "by_kind": by_kind,
        "detected": sum(1 for event in events if event["detected"]), "loads": len(events),
        "quiet_minutes": round(quiet * INTERVAL / 60, 1),
        "alarms_outside_loads": outside, "alarms_outside_loads_total": sum(outside.values()),
    }


def print_summary(results: dict) -> None:
    summary = results["summary"]
    labels = {"cpu": "İşlemci yükü", "processes": "Süreç artışı", "upload": "Giden trafik"}
    print(f"\nGerçek veri doğrulaması ({results['samples_count']} ölçüm, {results['duration_minutes']} dakika, "
          f"{results['platform']})")
    print("  Yük            | adet  yakalanan  ortanca gecikme (sn)")
    for kind, item in summary["by_kind"].items():
        print(f"  {labels[kind]:<14} | {item['loads']:>4}  {item['detected']:>9}  {item['median_delay_seconds']}")
    print(f"  Yük dışındaki {summary['quiet_minutes']} dakikada üretilen alarm: {summary['alarms_outside_loads_total']}"
          + (f" ({summary['alarms_outside_loads']})" if summary["alarms_outside_loads"] else ""))


def main() -> None:
    parser = argparse.ArgumentParser(description="Tespit kurallarını bu bilgisayarın gerçek ölçümleriyle doğrular.")
    parser.add_argument("--baseline-minutes", type=float, default=6.0, help="Yük öncesi olağan dönem (en az 5,5 dakika)")
    parser.add_argument("--cycles", type=int, default=2, help="Üç yükün kaç kez yineleneceği")
    parser.add_argument("--processes", type=int, default=250, help="Süreç yükünde başlatılacak süreç sayısı")
    parser.add_argument("--upload-mbps", type=float, default=8.0, help="Trafik yükünün hızı, MB/sn")
    parser.add_argument("--no-figures", action="store_true", help="Grafik üretmez")
    args = parser.parse_args()
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    # The anomaly rules stay silent until the baseline holds baseline_min_samples samples.
    if args.baseline_minutes * 60 < (DEFAULTS["baseline_min_samples"] + DEFAULTS["sustained_samples"]) * INTERVAL:
        parser.error("--baseline-minutes en az 5.5 olmalıdır")
    if args.cycles < 1:
        parser.error("--cycles pozitif olmalıdır")

    loads: list[Load] = [CpuLoad(), ProcessLoad(args.processes), UploadLoad(int(args.upload_mbps * 1_000_000))]
    samples, intervals = record(args.baseline_minutes * 60, args.cycles, loads)
    results = {
        "recorded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "platform": f"{platform.system()} {platform.machine()}, {os.cpu_count()} çekirdek",
        "interval_seconds": INTERVAL,
        "defaults": {key: DEFAULTS[key] for key in ("zscore", "sustained_samples", "baseline_min_samples", "cpu_percent")},
        "loads": {"processes": args.processes, "upload_bytes_per_second": int(args.upload_mbps * 1_000_000),
                  "cpu_workers": os.cpu_count()},
        "samples_count": len(samples),
        "duration_minutes": round(len(samples) * INTERVAL / 60, 1),
        "intervals": intervals,
        "summary": evaluate(samples, intervals),
        "samples": samples,
    }
    RESULTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_FILE.write_text(json.dumps(results, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print_summary(results)
    print(f"\nSonuçlar: {RESULTS_FILE.relative_to(ROOT)}")
    if not args.no_figures:
        import plots

        print(f"Grafik:   {plots.real_figure(results).relative_to(ROOT)}")


if __name__ == "__main__":
    main()

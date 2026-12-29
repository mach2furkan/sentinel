"""Tespit algoritmalarının etiketli sentetik veri üzerinde değerlendirilmesi.

Üç deney çalıştırılır ve her birinde sunucunun kullandığı gerçek tespit
fonksiyonları (server/app/detection.py) çağrılır:

  1. İstatistiksel anomali tespiti: z skoru eşiğinin duyarlılık ve yanlış alarm
     üzerindeki etkisi; klasik z skoru, taban değerleri eklenmiş hali ve üretimdeki
     yöntemin (taban değerleri ve ardışık ölçüm şartı) karşılaştırması.
  2. Sürekli eşik aşımı kuralı: ardışık ölçüm sayısının (N) etkisi.
  3. Başarısız oturum açma kuralı: eşik ve zaman penceresinin etkisi.

Çalıştırma (depo kök dizininden):

    python experiments/evaluate_detection.py

Sonuçlar experiments/results/detection.json dosyasına, grafikler docs/figures
dizinine yazılır. Veritabanı gerekmez. Tohum değerleri sabittir; aynı komut
aynı sonuçları üretir.
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
import time
from collections import deque
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import synthetic  # noqa: E402
from app import detection  # noqa: E402
from app.thresholds import DEFAULTS  # noqa: E402

RESULTS_FILE = ROOT / "experiments" / "results" / "detection.json"

# The server evaluates each sample against the last 120 minutes (1440 samples at 5 seconds).
HISTORY_SAMPLES = 1440
ZSCORE_SWEEP = (1.5, 2.0, 2.5, 3.0, 3.5, 4.0, 5.0, 6.0)
SUSTAINED_SWEEP = (1, 2, 3, 4, 5, 6)
LOGIN_THRESHOLDS = (3, 5, 8, 10)
LOGIN_WINDOWS = (5, 10, 30, 60)

RULE_OF_KIND = {"cpu": "anomaly.cpu", "memory": "anomaly.memory", "upload": "anomaly.upload", "processes": "anomaly.processes"}
ATTRIBUTE_OF_KIND = {"cpu": "cpu", "memory": "mem", "upload": "net_sent_rate", "processes": "process_count"}
METRIC_OF_KIND = {"cpu": "cpu_percent", "memory": "mem_percent", "upload": "net_sent_rate", "processes": "process_count"}


def as_history_row(metrics: dict) -> SimpleNamespace:
    return SimpleNamespace(
        cpu=metrics["cpu_percent"], mem=metrics["mem_percent"],
        net_sent_rate=metrics["net_sent_rate"], process_count=metrics["process_count"],
    )


def median(values: list[float]) -> float | None:
    return round(statistics.median(values), 1) if values else None


def percentile(values: list[float], share: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, int(share * len(ordered)))], 1)


# Experiment 1: statistical anomaly detection ----------------------------------


def anomaly_host(arguments: tuple[int, int, int]) -> dict:
    """Score every sample of one host. Returns the scores of the three methods and the static rule output."""
    host_index, length, seed = arguments
    rng = random.Random(seed + host_index)
    samples, intervals = synthetic.anomaly_stream(rng, host_index, length)

    # A threshold close to zero makes the production function report every positive score it computes,
    # so one pass serves the whole threshold sweep. The second configuration switches persistence off
    # (a single sample is enough) to measure what the requirement of consecutive samples contributes.
    report_all = {**DEFAULTS, "zscore": 1e-9}
    single_sample = {**report_all, "sustained_samples": 1}
    robust_baseline = {**report_all, "robust_baseline": True}
    history: deque[SimpleNamespace] = deque(maxlen=HISTORY_SAMPLES)
    production = {kind: [None] * length for kind in synthetic.ANOMALY_KINDS}
    floors = {kind: [None] * length for kind in synthetic.ANOMALY_KINDS}
    robust = {kind: [None] * length for kind in synthetic.ANOMALY_KINDS}
    plain = {kind: [None] * length for kind in synthetic.ANOMALY_KINDS}
    static = {"cpu": [False] * length, "memory": [False] * length}

    for index, metrics in enumerate(samples):
        rows = list(history)
        for finding in detection.performance_findings(metrics, rows, report_all):
            if finding.rule_key.startswith("anomaly."):
                production[finding.rule_key.split(".", 1)[1]][index] = finding.details["zscore"]
            elif finding.rule_key == "perf.cpu":
                static["cpu"][index] = True
            elif finding.rule_key == "perf.memory":
                static["memory"][index] = True
        for finding in detection.performance_findings(metrics, rows, single_sample):
            if finding.rule_key.startswith("anomaly."):
                floors[finding.rule_key.split(".", 1)[1]][index] = finding.details["zscore"]
        for finding in detection.performance_findings(metrics, rows, robust_baseline):
            if finding.rule_key.startswith("anomaly."):
                robust[finding.rule_key.split(".", 1)[1]][index] = finding.details["zscore"]

        # Reference method: the textbook z score, without the deviation floor and the operational floor.
        if len(rows) >= DEFAULTS["baseline_min_samples"]:
            for kind, attribute in ATTRIBUTE_OF_KIND.items():
                values = [getattr(row, attribute) for row in rows]
                deviation = statistics.pstdev(values)
                if deviation > 0:
                    plain[kind][index] = (metrics[METRIC_OF_KIND[kind]] - statistics.fmean(values)) / deviation
        history.appendleft(as_history_row(metrics))

    return {
        "length": length,
        "intervals": [(interval.kind, interval.start, interval.end) for interval in intervals],
        "production": production, "floors": floors, "robust": robust, "plain": plain, "static": static,
    }


def score_alarms(hosts: list[dict], fired) -> dict:
    """Event level recall and delay, sample level false alarms.

    fired(host, kind, index) tells whether the detector of that kind raised an alarm on that sample.
    A run of consecutive false alarm samples counts as one false alarm, as the server keeps a single
    alert open for as long as the condition lasts.
    """
    per_kind = {kind: {"events": 0, "detected": 0, "delays": [], "false_alarms": 0} for kind in synthetic.ANOMALY_KINDS}
    false_samples = normal_samples = 0
    for host in hosts:
        for kind in synthetic.ANOMALY_KINDS:
            own = [(start, end) for name, start, end in host["intervals"] if name == kind]
            inside = [False] * host["length"]
            for start, end in own:
                per_kind[kind]["events"] += 1
                first = next((index for index in range(start, end) if fired(host, kind, index)), None)
                if first is not None:
                    per_kind[kind]["detected"] += 1
                    per_kind[kind]["delays"].append((first - start) * synthetic.SAMPLE_SECONDS)
                for index in range(start, end):
                    inside[index] = True
            previous = False
            for index in range(DEFAULTS["baseline_min_samples"], host["length"]):
                if inside[index]:
                    previous = False
                    continue
                normal_samples += 1
                alarm = fired(host, kind, index)
                if alarm:
                    false_samples += 1
                    if not previous:
                        per_kind[kind]["false_alarms"] += 1
                previous = alarm

    host_days = sum(host["length"] for host in hosts) * synthetic.SAMPLE_SECONDS / synthetic.DAY_SECONDS
    events = sum(item["events"] for item in per_kind.values())
    detected = sum(item["detected"] for item in per_kind.values())
    false_alarms = sum(item["false_alarms"] for item in per_kind.values())
    recall = detected / events if events else 0.0
    precision = detected / (detected + false_alarms) if detected + false_alarms else 0.0
    summary = {
        "recall": round(recall, 4),
        "precision": round(precision, 4),
        "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
        "false_alarms": false_alarms,
        "false_alarms_per_host_day": round(false_alarms / host_days, 2),
        "false_alarm_sample_rate": round(false_samples / normal_samples, 6) if normal_samples else 0.0,
        "median_delay_seconds": median([delay for item in per_kind.values() for delay in item["delays"]]),
        "per_kind": {},
    }
    for kind, item in per_kind.items():
        summary["per_kind"][kind] = {
            "events": item["events"],
            "recall": round(item["detected"] / item["events"], 4) if item["events"] else None,
            "median_delay_seconds": median(item["delays"]),
            "false_alarms_per_host_day": round(item["false_alarms"] / host_days, 2),
        }
    return summary


def run_anomaly_experiment(host_count: int, length: int, seed: int, workers: int | None) -> dict:
    jobs = [(index, length, seed) for index in range(host_count)]
    with ProcessPoolExecutor(max_workers=workers) as pool:
        hosts = list(pool.map(anomaly_host, jobs))

    def above(method: str, threshold: float):
        return lambda host, kind, index: (host[method][kind][index] or 0.0) >= threshold

    sweep = []
    for threshold in ZSCORE_SWEEP:
        sweep.append({
            "zscore": threshold,
            "production": score_alarms(hosts, above("production", threshold)),
            "floors": score_alarms(hosts, above("floors", threshold)),
            "robust": score_alarms(hosts, above("robust", threshold)),
            "plain": score_alarms(hosts, above("plain", threshold)),
        })
    static = score_alarms(hosts, lambda host, kind, index: kind in host["static"] and host["static"][kind][index])
    return {
        "hosts": host_count,
        "hours_per_host": round(length * synthetic.SAMPLE_SECONDS / 3600, 2),
        "samples": host_count * length,
        "injected_events": sum(len(host["intervals"]) for host in hosts),
        "history_samples": HISTORY_SAMPLES,
        "sweep": sweep,
        "static_threshold_rule": static,
    }


# Experiment 2: sustained threshold rule ---------------------------------------


def overload_host(arguments: tuple[int, int, int]) -> dict:
    host_index, length, seed = arguments
    rng = random.Random(seed + host_index)
    samples, intervals = synthetic.overload_stream(rng, length, limit=float(DEFAULTS["cpu_percent"]))
    fired = {}
    for required in SUSTAINED_SWEEP:
        thresholds = {**DEFAULTS, "sustained_samples": required}
        history: deque[SimpleNamespace] = deque(maxlen=8)
        alarms = []
        for metrics in samples:
            findings = detection.performance_findings(metrics, list(history), thresholds)
            alarms.append(any(finding.rule_key == "perf.cpu" for finding in findings))
            history.appendleft(as_history_row(metrics))
        fired[required] = alarms
    return {"length": length, "intervals": [(i.start, i.end) for i in intervals], "fired": fired}


def run_sustained_experiment(host_count: int, length: int, seed: int, workers: int | None) -> dict:
    jobs = [(index, length, seed) for index in range(host_count)]
    with ProcessPoolExecutor(max_workers=workers) as pool:
        hosts = list(pool.map(overload_host, jobs))
    host_days = host_count * length * synthetic.SAMPLE_SECONDS / synthetic.DAY_SECONDS

    rows = []
    for required in SUSTAINED_SWEEP:
        events = detected = false_alarms = 0
        delays = []
        for host in hosts:
            alarms = host["fired"][required]
            inside = [False] * host["length"]
            for start, end in host["intervals"]:
                events += 1
                first = next((index for index in range(start, end) if alarms[index]), None)
                if first is not None:
                    detected += 1
                    delays.append((first - start) * synthetic.SAMPLE_SECONDS)
                for index in range(start, end):
                    inside[index] = True
            previous = False
            for index, alarm in enumerate(alarms):
                if inside[index]:
                    previous = False
                    continue
                if alarm and not previous:
                    false_alarms += 1
                previous = alarm
        rows.append({
            "sustained_samples": required,
            "recall": round(detected / events, 4),
            "median_delay_seconds": median(delays),
            "p95_delay_seconds": percentile(delays, 0.95),
            "false_alarms_per_host_day": round(false_alarms / host_days, 2),
            "precision": round(detected / (detected + false_alarms), 4) if detected + false_alarms else None,
        })
    return {
        "hosts": host_count, "hours_per_host": round(length * synthetic.SAMPLE_SECONDS / 3600, 2),
        "overloads": sum(len(host["intervals"]) for host in hosts), "sweep": rows,
    }


# Experiment 3: failed sign-in rule --------------------------------------------


NEVER = 10**9


def alarm_times(
    times: list[float], threshold: int, window_minutes: int, slow_threshold: int = NEVER, slow_window_minutes: int = 1
) -> list[float]:
    """Moments at which the server would report password guessing, given the failure times of one host.

    Without the slow parameters only the burst window is evaluated, as in the first version of the rule.
    """
    settings = {
        "failed_logins": threshold, "failed_login_window_minutes": window_minutes,
        "failed_logins_slow": slow_threshold, "failed_login_slow_window_minutes": slow_window_minutes,
    }
    burst: deque[float] = deque()
    sustained: deque[float] = deque()
    alarms = []
    for moment in times:
        burst.append(moment)
        sustained.append(moment)
        while burst[0] <= moment - window_minutes * 60:
            burst.popleft()
        while sustained[0] <= moment - slow_window_minutes * 60:
            sustained.popleft()
        if detection.auth_failure_finding(len(burst), {}, settings, len(sustained)) is not None:
            alarms.append(moment)
    return alarms


# (burst threshold, burst window, slow threshold, slow window); None switches the slow window off.
TWO_WINDOW_SETTINGS = (
    (5, 10, None, None),
    (5, 10, 10, 60),
    (8, 10, 10, 60),
    (8, 10, 8, 30),
)


def score_login_rule(benign_days, attack_days, days_per_class: int, *parameters) -> dict:
    false_days = sum(1 for times in benign_days if alarm_times(times, *parameters))
    row = {"false_alerts_per_100_host_days": round(100 * false_days / days_per_class, 1), "attacks": {}}
    for kind, days in attack_days.items():
        delays = []
        for times, start, end in days:
            first = next((moment for moment in alarm_times(times, *parameters) if start <= moment <= end), None)
            if first is not None:
                delays.append(first - start)
        row["attacks"][kind] = {
            "recall": round(len(delays) / days_per_class, 4),
            "median_delay_seconds": median(delays),
        }
    return row


def run_login_experiment(days_per_class: int, seed: int) -> dict:
    rng = random.Random(seed)
    benign_days = [synthetic.benign_failures(rng) for _ in range(days_per_class)]
    attack_days = {}
    for kind in synthetic.ATTACK_KINDS:
        attack_days[kind] = []
        for _ in range(days_per_class):
            attack, start, end = synthetic.attack_failures(rng, kind)
            attack_days[kind].append((sorted(synthetic.benign_failures(rng) + attack), start, end))

    rows = []
    for window in LOGIN_WINDOWS:
        for threshold in LOGIN_THRESHOLDS:
            rows.append({
                "failed_logins": threshold, "window_minutes": window,
                **score_login_rule(benign_days, attack_days, days_per_class, threshold, window),
            })

    two_window = []
    for threshold, window, slow_threshold, slow_window in TWO_WINDOW_SETTINGS:
        parameters = (threshold, window) if slow_threshold is None else (threshold, window, slow_threshold, slow_window)
        two_window.append({
            "failed_logins": threshold, "window_minutes": window,
            "failed_logins_slow": slow_threshold, "slow_window_minutes": slow_window,
            **score_login_rule(benign_days, attack_days, days_per_class, *parameters),
        })
    return {
        "host_days_per_class": days_per_class, "benign_sessions_per_day": 6.0, "sweep": rows, "two_window": two_window,
    }


# Reporting --------------------------------------------------------------------


def print_summary(results: dict) -> None:
    anomaly = results["anomaly"]
    print(f"\n1. İstatistiksel anomali tespiti ({anomaly['hosts']} bilgisayar, {anomaly['hours_per_host']} saat, "
          f"{anomaly['injected_events']} olay, {anomaly['samples']} ölçüm)")
    print("   Yöntemler: A = klasik z skoru, B = A + taban değerleri, C = B + ardışık ölçüm şartı (üretimdeki yöntem)")
    print("   z eşiği |  A: duyarlılık  yanlış alarm/gün |  B: duyarlılık  yanlış alarm/gün |"
          "  C: duyarlılık  kesinlik  F1     yanlış alarm/gün")
    for row in anomaly["sweep"]:
        a, b, c = row["plain"], row["floors"], row["production"]
        print(f"   {row['zscore']:>7} | {a['recall']:>14.3f}  {a['false_alarms_per_host_day']:>16} | "
              f"{b['recall']:>14.3f}  {b['false_alarms_per_host_day']:>16} | "
              f"{c['recall']:>14.3f}  {c['precision']:>8.3f}  {c['f1']:.3f}  {c['false_alarms_per_host_day']:>16}")
    default = next(row for row in anomaly["sweep"] if row["zscore"] == DEFAULTS["zscore"])
    print(f"   Varsayılan eşikte (z = {DEFAULTS['zscore']}) olay türüne göre:")
    for kind, item in default["production"]["per_kind"].items():
        print(f"     {kind:<10} duyarlılık {item['recall']:.3f}  ortanca gecikme {item['median_delay_seconds']} sn  "
              f"yanlış alarm/gün {item['false_alarms_per_host_day']}")
    static = anomaly["static_threshold_rule"]["per_kind"]
    print(f"   Yalnızca sabit eşik kuralı: işlemci duyarlılığı {static['cpu']['recall']:.3f}, "
          f"bellek duyarlılığı {static['memory']['recall']:.3f}")

    sustained = results["sustained"]
    print(f"\n2. Sürekli eşik aşımı kuralı ({sustained['hosts']} bilgisayar, {sustained['overloads']} aşırı yük)")
    print("   N | duyarlılık  ortanca gecikme (sn)  %95 gecikme (sn)  yanlış alarm/gün")
    for row in sustained["sweep"]:
        print(f"   {row['sustained_samples']} | {row['recall']:>10.3f}  {row['median_delay_seconds']:>20}  "
              f"{row['p95_delay_seconds']:>16}  {row['false_alarms_per_host_day']:>16}")

    login = results["login"]
    print(f"\n3. Başarısız oturum açma kuralı (sınıf başına {login['host_days_per_class']} bilgisayar-gün)")
    print("   pencere (dk)  eşik | hızlı  orta   yavaş | yanlış uyarı / 100 bilgisayar-gün")
    for row in login["sweep"]:
        a = row["attacks"]
        print(f"   {row['window_minutes']:>12}  {row['failed_logins']:>4} | {a['fast']['recall']:.2f}   "
              f"{a['medium']['recall']:.2f}   {a['slow']['recall']:.2f}  | {row['false_alerts_per_100_host_days']}")
    print("   İki pencereli kural (kısa pencere + uzun pencere):")
    for row in login["two_window"]:
        a = row["attacks"]
        slow = "yok" if row["failed_logins_slow"] is None else f"{row['failed_logins_slow']} / {row['slow_window_minutes']} dk"
        print(f"   {row['failed_logins']} / {row['window_minutes']} dk + {slow:<12} | {a['fast']['recall']:.2f}   "
              f"{a['medium']['recall']:.2f}   {a['slow']['recall']:.2f}  | {row['false_alerts_per_100_host_days']}"
              f"  (yavaş saldırıda ortanca gecikme: {a['slow']['median_delay_seconds']} sn)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Tespit algoritmalarını sentetik veri üzerinde değerlendirir.")
    parser.add_argument("--hosts", type=int, default=40, help="Benzetilen bilgisayar sayısı (varsayılan 40)")
    parser.add_argument("--hours", type=float, default=4.0, help="Bilgisayar başına süre, saat (varsayılan 4)")
    parser.add_argument("--login-days", type=int, default=300, help="Saldırı sınıfı başına bilgisayar-gün sayısı")
    parser.add_argument("--seed", type=int, default=20261213)
    parser.add_argument("--workers", type=int, default=None, help="Paralel süreç sayısı (varsayılan: çekirdek sayısı)")
    parser.add_argument("--no-figures", action="store_true", help="Grafik üretmez")
    args = parser.parse_args()
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    # Shorter streams cannot hold the warm-up period and three separated incidents.
    if args.hours < 1.5:
        parser.error("--hours en az 1.5 olmalıdır")
    if args.hosts < 1 or args.login_days < 1:
        parser.error("--hosts ve --login-days pozitif olmalıdır")

    length = int(args.hours * 3600 / synthetic.SAMPLE_SECONDS)
    started = time.monotonic()
    results = {
        "seed": args.seed,
        "defaults": {key: DEFAULTS[key] for key in (
            "zscore", "baseline_min_samples", "sustained_samples", "cpu_percent", "failed_logins",
            "failed_login_window_minutes", "failed_logins_slow", "failed_login_slow_window_minutes",
        )},
        "anomaly": run_anomaly_experiment(args.hosts, length, args.seed, args.workers),
        "sustained": run_sustained_experiment(args.hosts, length, args.seed + 1_000_000, args.workers),
        "login": run_login_experiment(args.login_days, args.seed + 2_000_000),
    }
    RESULTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_FILE.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print_summary(results)
    print(f"\nSonuçlar: {RESULTS_FILE.relative_to(ROOT)}  ({time.monotonic() - started:.0f} sn)")

    if not args.no_figures:
        import plots

        for path in plots.detection_figures(results):
            print(f"Grafik:   {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()

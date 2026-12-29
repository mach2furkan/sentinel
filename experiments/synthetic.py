"""Labelled synthetic telemetry for the detection experiments.

Real fleets do not come with ground truth, so the experiments use generated
streams in which the position of every injected incident is known. The
generators deliberately include benign events that resemble incidents (short
processor spikes, upload bursts, mistyped passwords): a detector is only
useful if it stays quiet on those.

All generators are driven by an explicit random.Random instance, so a seed
reproduces a stream exactly.
"""

import math
import random
from dataclasses import dataclass

SAMPLE_SECONDS = 5

# Samples left untouched at the start of a stream so that a baseline can form.
WARMUP_SAMPLES = 360

ANOMALY_KINDS = ("cpu", "memory", "upload", "processes")


@dataclass(frozen=True)
class Interval:
    """A labelled incident. Positions are sample indices, end is exclusive."""

    kind: str
    start: int
    end: int

    def contains(self, index: int) -> bool:
        return self.start <= index < self.end


def baseline_metrics(rng: random.Random, length: int) -> list[dict]:
    """Normal behaviour of one workstation, sampled every five seconds."""
    base_cpu = rng.uniform(8, 35)
    amplitude = rng.uniform(2, 8)
    period = rng.uniform(720, 2160)
    phase = rng.uniform(0, math.tau)
    base_mem = rng.uniform(38, 72)
    base_net = rng.uniform(2e4, 2e5)
    base_processes = rng.uniform(120, 260)

    noise = mem_drift = process_drift = 0.0
    spike_left = burst_left = 0
    spike_height = burst_factor = 0.0
    samples = []
    for index in range(length):
        # Processor load: slow periodic component, autocorrelated noise, brief spikes (application start).
        noise = 0.8 * noise + rng.gauss(0, 2.5)
        cpu = base_cpu + amplitude * math.sin(math.tau * index / period + phase) + noise
        if spike_left == 0 and rng.random() < 0.004:
            spike_left = rng.choice((1, 1, 2))
            spike_height = rng.uniform(20, 45)
        if spike_left:
            cpu += spike_height
            spike_left -= 1

        mem_drift = 0.999 * mem_drift + rng.gauss(0, 0.08)
        mem = base_mem + mem_drift + rng.gauss(0, 0.4)

        # Upload rate: heavy tailed, with occasional legitimate bursts (file upload, cloud synchronisation).
        net = base_net * rng.lognormvariate(0, 0.6)
        if burst_left == 0 and rng.random() < 0.003:
            burst_left = rng.randint(1, 3)
            burst_factor = rng.uniform(5, 20)
        if burst_left:
            net *= burst_factor
            burst_left -= 1

        process_drift = 0.995 * process_drift + rng.gauss(0, 0.6)
        processes = base_processes + process_drift + rng.gauss(0, 2)

        samples.append({
            "cpu_percent": round(min(100.0, max(0.5, cpu)), 1),
            "mem_percent": round(min(99.0, max(5.0, mem)), 1),
            "net_sent_rate": round(net, 1),
            "process_count": max(1, round(processes)),
        })
    return samples


def anomaly_stream(rng: random.Random, host_index: int, length: int, per_host: int = 3) -> tuple[list[dict], list[Interval]]:
    """Baseline behaviour with per_host injected incidents, one in each equal part of the stream.

    cpu        sustained extra load of 35 to 60 points for 1 to 3 minutes (for example a crypto miner)
    upload     3 to 20 MB/s of outbound traffic for 30 to 120 seconds (data exfiltration)
    processes  120 to 400 additional processes for 30 to 120 seconds (runaway process creation)
    memory     a leak that adds 20 to 35 points over 5 to 10 minutes and is then held for 2 minutes
    """
    samples = baseline_metrics(rng, length)
    intervals: list[Interval] = []
    segment = (length - WARMUP_SAMPLES) // per_host
    for slot in range(per_host):
        kind = ANOMALY_KINDS[(host_index * per_host + slot) % len(ANOMALY_KINDS)]
        if kind == "memory":
            ramp, hold = rng.randint(60, 120), 24
            duration = ramp + hold
        elif kind == "cpu":
            duration = rng.randint(12, 36)
        else:
            duration = rng.randint(6, 24)
        start = WARMUP_SAMPLES + slot * segment + rng.randint(0, segment - duration - 60)
        magnitude = {
            "cpu": rng.uniform(35, 60), "memory": rng.uniform(20, 35),
            "upload": rng.uniform(3e6, 2e7), "processes": rng.uniform(120, 400),
        }[kind]
        for offset in range(duration):
            sample = samples[start + offset]
            if kind == "cpu":
                sample["cpu_percent"] = round(min(100.0, sample["cpu_percent"] + magnitude + rng.gauss(0, 3)), 1)
            elif kind == "memory":
                share = min(1.0, (offset + 1) / ramp)
                sample["mem_percent"] = round(min(99.0, sample["mem_percent"] + magnitude * share), 1)
            elif kind == "upload":
                sample["net_sent_rate"] = round(sample["net_sent_rate"] + magnitude * rng.uniform(0.7, 1.3), 1)
            else:
                sample["process_count"] = round(sample["process_count"] + magnitude * rng.uniform(0.9, 1.1))
        intervals.append(Interval(kind, start, start + duration))
    return samples, intervals


def overload_stream(
    rng: random.Random, length: int, limit: float = 90.0, overloads: int = 3
) -> tuple[list[dict], list[Interval]]:
    """Processor load with brief benign peaks above the limit and labelled genuine overloads.

    A benign peak lasts a geometrically distributed number of samples (mean 1.8).
    A genuine overload lasts 1 to 5 minutes; five percent of its samples dip just
    below the limit, as real load does.
    """
    samples = baseline_metrics(rng, length)
    peak_left = 0
    for sample in samples:
        if peak_left == 0 and rng.random() < 0.01:
            peak_left = 1
            while rng.random() > 0.55:
                peak_left += 1
        if peak_left:
            sample["cpu_percent"] = round(rng.uniform(limit + 1, 100), 1)
            peak_left -= 1

    intervals = []
    segment = (length - 60) // overloads
    for slot in range(overloads):
        duration = rng.randint(12, 60)
        start = 60 + slot * segment + rng.randint(0, segment - duration - 30)
        for offset in range(duration):
            dip = rng.random() < 0.05
            samples[start + offset]["cpu_percent"] = round(
                rng.uniform(limit - 10, limit - 0.1) if dip else rng.uniform(limit + 1, 100), 1
            )
        # A quiet margin on both sides keeps benign peaks from merging with the overload.
        for index in list(range(start - 6, start)) + list(range(start + duration, start + duration + 6)):
            if 0 <= index < length:
                samples[index]["cpu_percent"] = round(rng.uniform(20, 60), 1)
        intervals.append(Interval("cpu", start, start + duration))
    return samples, intervals


# Sign-in failures ------------------------------------------------------------

DAY_SECONDS = 86_400
ATTACK_KINDS = ("fast", "medium", "slow")


def benign_failures(rng: random.Random, sessions_per_day: float = 6.0) -> list[float]:
    """Times (seconds within one day) of failed sign-ins caused by users mistyping their password."""
    times: list[float] = []
    clock = rng.expovariate(sessions_per_day / DAY_SECONDS)
    while clock < DAY_SECONDS:
        attempts = rng.choices((1, 2, 3, 4, 5), weights=(60, 25, 10, 4, 1))[0]
        moment = clock
        for _ in range(attempts):
            times.append(moment)
            moment += rng.uniform(5, 20)
        clock += rng.expovariate(sessions_per_day / DAY_SECONDS)
    return sorted(time for time in times if time < DAY_SECONDS)


def attack_failures(rng: random.Random, kind: str) -> tuple[list[float], float, float]:
    """Failed sign-ins of one password guessing attack. Returns (times, start, end).

    fast    20 to 60 attempts per minute for 2 to 5 minutes (automated tool at full speed)
    medium  2 to 4 attempts per minute for 10 to 20 minutes
    slow    one attempt every 3 to 6 minutes for 2 hours (deliberately below typical lockout limits)
    """
    if kind == "fast":
        duration, gap = rng.uniform(120, 300), lambda: rng.expovariate(rng.uniform(20, 60) / 60)
    elif kind == "medium":
        duration, gap = rng.uniform(600, 1200), lambda: rng.expovariate(rng.uniform(2, 4) / 60)
    elif kind == "slow":
        duration, gap = 7200.0, lambda: rng.uniform(180, 360)
    else:
        raise ValueError(kind)
    start = rng.uniform(0, DAY_SECONDS - duration)
    times = []
    moment = start
    while moment < start + duration:
        times.append(moment)
        moment += gap()
    return times, start, start + duration

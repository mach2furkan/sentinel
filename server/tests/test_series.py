"""The sliding window must give the rules the same answers as the plain list it replaces.

ListSeries computes every statistic from the samples with the standard library and is the reference.
SlidingWindow maintains running sums. The sequences below are generated with a fixed seed; they stand
for nothing but numbers of the magnitudes the measures take.
"""

import math
import random
import statistics
from datetime import datetime, timedelta, timezone

import pytest

from app import detection
from app.series import REBUILD_EVERY, RELEASE_AFTER, ListSeries, Sample, SlidingWindow, as_series
from app.thresholds import DEFAULTS

START = datetime(2026, 12, 1, 8, 0, tzinfo=timezone.utc)
MEASURES = ("cpu", "mem", "net_sent_rate", "process_count")


def stream(count: int, seed: int = 7, step: float = 5.0, **levels: tuple[float, float]) -> list[Sample]:
    """Samples every `step` seconds; each measure is drawn around (centre, spread)."""
    rng = random.Random(seed)
    shape = {"cpu": (30.0, 8.0), "mem": (55.0, 3.0), "net_sent_rate": (2e5, 5e4), "process_count": (300.0, 10.0), **levels}
    return [
        Sample(
            *(rng.gauss(*shape[name]) for name in MEASURES), disk=60.0 + index * 0.001,
            ts=START + timedelta(seconds=index * step),
        )
        for index in range(count)
    ]


def both(samples: list[Sample], now: datetime) -> tuple[ListSeries, SlidingWindow]:
    """The same history in both forms: what a query at `now` would return, and the window fed one by one."""
    window = SlidingWindow()
    for sample in samples:
        window.append(sample)
        window.expire(sample.ts)
    window.expire(now)
    kept = [s for s in samples if s.ts >= now - timedelta(minutes=120)][-1500:]
    return ListSeries(kept[::-1]), window


def close(a: float, b: float, scale: float) -> bool:
    return abs(a - b) <= 1e-9 * max(scale, 1.0)


@pytest.mark.parametrize("count", [1, 2, 3, 40, 1440, 1500, 1501, 5000])
def test_window_agrees_with_the_list_on_mean_and_deviation(count):
    samples = stream(count)
    reference, window = both(samples, samples[-1].ts)
    assert len(window) == len(reference)
    for skip in (0, 2):
        if len(reference) - skip < 1:
            continue
        for name in MEASURES:
            expected = reference.centre_and_spread(name, skip, robust=False)
            actual = window.centre_and_spread(name, skip, robust=False)
            assert close(actual[0], expected[0], abs(expected[0])), (name, skip)
            assert close(actual[1], expected[1], abs(expected[0])), (name, skip)
            assert window.centre_and_spread(name, skip, robust=True) == reference.centre_and_spread(name, skip, robust=True)


def test_running_sums_do_not_drift_over_many_window_turnovers():
    """Twenty times the window size: every sample has entered and left, the sums were rebuilt many times."""
    samples = stream(30_000, net_sent_rate=(3e8, 2e3))
    window = SlidingWindow()
    worst = 0.0
    for index, sample in enumerate(samples):
        window.append(sample)
        window.expire(sample.ts)
        if index % 997 == 0 and index > 1500:
            values = [s.net_sent_rate for s in samples[index - len(window) + 1:index + 1]]
            mean, spread = window.centre_and_spread("net_sent_rate", 0, robust=False)
            assert close(mean, statistics.fmean(values), 3e8)
            worst = max(worst, abs(spread - statistics.pstdev(values)) / statistics.pstdev(values))
    assert worst < 1e-6
    assert len(window.times) <= window.limit + RELEASE_AFTER, "released samples must not stay in memory"


def test_large_values_that_barely_vary_keep_their_small_deviation():
    """The case in which sums of raw squares lose every significant digit of the variance."""
    samples = stream(1440, net_sent_rate=(5e9, 0.5))
    reference, window = both(samples, samples[-1].ts)
    expected = reference.centre_and_spread("net_sent_rate", 0, robust=False)
    actual = window.centre_and_spread("net_sent_rate", 0, robust=False)
    assert abs(actual[1] - expected[1]) < 1e-3 and expected[1] > 0.4

    # The same numbers summed as raw squares, for comparison: the result is not usable.
    values = [s.net_sent_rate for s in samples]
    naive = sum(v * v for v in values) / len(values) - (sum(values) / len(values)) ** 2
    assert abs(math.sqrt(max(naive, 0.0)) - expected[1]) > 100 * abs(actual[1] - expected[1])


def test_constant_series_has_zero_deviation_and_never_a_negative_variance():
    window = SlidingWindow()
    for index in range(3000):
        window.append(Sample(0.1, 33.3, 1e7 / 3, 211.0, 50.0, START + timedelta(seconds=5 * index)))
        window.expire(START + timedelta(seconds=5 * index))
    for name in MEASURES:
        mean, spread = window.centre_and_spread(name, 2, robust=False)
        assert spread < 1e-6 and not math.isnan(spread)


def test_samples_leave_by_age_and_by_count():
    samples = stream(2000)
    window = SlidingWindow()
    for sample in samples:
        window.append(sample)
    window.expire(samples[-1].ts)
    assert len(window) == 1441, "two hours of five second samples, both ends included"

    dense = SlidingWindow()
    for sample in stream(2000, step=1.0):
        dense.append(sample)
    dense.expire(START + timedelta(seconds=1999))
    assert len(dense) == 1500

    window.expire(samples[-1].ts + timedelta(hours=3))
    assert len(window) == 0 and window.newest(2) == [] and window.timed(120) == ([], 0, None)
    with pytest.raises(statistics.StatisticsError):
        window.centre_and_spread("cpu", 0, robust=False)
    # A host that returns after a long silence starts a new baseline.
    assert window.append(Sample(10, 20, 30, 40, 50, samples[-1].ts + timedelta(hours=4)))
    assert window.centre_and_spread("cpu", 0, robust=False) == (10.0, 0.0)


def test_older_and_repeated_samples_are_left_out():
    samples = stream(10)
    window = SlidingWindow()
    assert all(window.append(sample) for sample in samples)
    assert window.append(samples[-1]) is False
    assert window.append(samples[3]) is False
    assert len(window) == 10 and window.last_ts == samples[-1].ts


def test_newest_and_thinned_selection_match_the_list():
    samples = stream(1440)
    reference, window = both(samples, samples[-1].ts)
    assert window.newest(2) == reference.newest(2)
    assert window.newest(5000) == reference.newest(5000)
    picked, count, oldest = window.timed(120)
    expected, expected_count, expected_oldest = reference.timed(120)
    assert (picked, count, oldest) == (expected, expected_count, expected_oldest)
    assert as_series(window) is window and isinstance(as_series([]), ListSeries)


def surge(samples: list[Sample], last: int, **values: float) -> list[Sample]:
    """The same samples with the newest `last` replaced by a sustained deviation."""
    changed = [Sample(**{**{f: getattr(s, f) for f in s.__slots__}, **values}) for s in samples[-last:]]
    return samples[:-last] + changed


@pytest.mark.parametrize("robust", [False, True])
def test_rules_reach_the_same_findings_from_both_forms(robust):
    thresholds = {**DEFAULTS, "robust_baseline": robust}
    quiet = stream(1440)
    cases = {
        "quiet": (quiet, {"cpu_percent": 31.0, "mem_percent": 55.0, "net_sent_rate": 2e5, "process_count": 300}),
        "cpu": (surge(quiet, 2, cpu=96.0), {"cpu_percent": 97.0, "mem_percent": 55.0}),
        "upload": (surge(quiet, 2, net_sent_rate=9e6), {"net_sent_rate": 9.5e6, "cpu_percent": 30.0}),
        "processes": (surge(quiet, 2, process_count=900.0), {"process_count": 950, "cpu_percent": 30.0}),
        "single peak": (surge(quiet, 1, cpu=96.0), {"cpu_percent": 20.0}),
        "short": (stream(20), {"cpu_percent": 97.0}),
    }
    seen = set()
    for name, (samples, metrics) in cases.items():
        reference, window = both(samples, samples[-1].ts)
        expected = detection.performance_findings(metrics, reference, thresholds)
        actual = detection.performance_findings(metrics, window, thresholds)
        assert [f.rule_key for f in actual] == [f.rule_key for f in expected], name
        for mine, theirs in zip(actual, expected, strict=True):
            assert mine.severity == theirs.severity and mine.description == theirs.description, name
            assert mine.details == theirs.details, name
        seen.update(f.rule_key for f in actual)
    assert {"anomaly.cpu", "anomaly.upload", "anomaly.processes", "perf.cpu"} <= seen


def test_trend_rule_reaches_the_same_forecast_from_both_forms():
    rising = [
        Sample(20.0, 40.0 + index * 0.025, 1e5, 200.0, 70.0 + index * 0.012, START + timedelta(seconds=5 * index))
        for index in range(1440)
    ]
    now = rising[-1].ts + timedelta(seconds=5)
    reference, window = both(rising, now)
    metrics = {"mem_percent": 76.1, "disks": [{"mount": "/", "percent": 87.3}]}
    expected = detection.trend_findings(metrics, reference, now, DEFAULTS)
    actual = detection.trend_findings(metrics, window, now, DEFAULTS)
    assert {f.rule_key for f in expected} == {"trend.memory", "trend.disk"}
    assert [(f.rule_key, f.severity, f.description, f.details) for f in actual] == [
        (f.rule_key, f.severity, f.description, f.details) for f in expected
    ]


def test_sums_are_rebuilt_after_a_fixed_number_of_updates():
    window = SlidingWindow()
    for sample in stream(REBUILD_EVERY - 1):
        window.append(sample)
    assert window.updates == REBUILD_EVERY - 1
    before = window.reference["cpu"]
    window.append(Sample(30, 55, 2e5, 300, 60, START + timedelta(days=1)))
    assert window.updates == 0 and window.reference["cpu"] != before
    assert abs(window.reference["cpu"] - statistics.fmean(window.columns["cpu"])) < 1e-9

"""The recent measurements of one host, in the two forms the detection rules can read them from.

The rules need three things from the history of a host: the newest samples, the centre and spread of
the samples before those (the baseline), and a thinned out series for the trend fit. ListSeries answers
them from a plain list and computes every statistic from scratch; it is what the tests and the
experiments use, and it defines the expected result. SlidingWindow keeps the same samples in memory
between the reports of a host and maintains running sums, so that the mean and the standard deviation
of a baseline of H samples cost a constant amount of work instead of O(H).

Running sums and precision. The variance is obtained from the sum of the values and the sum of their
squares. Computed naively, subtracting two nearly equal large numbers loses the digits that matter
when the values are large and vary little (a traffic rate around 10^8 bytes per second). Two measures
keep the error bounded. The sums are taken over the distance to a reference value close to the data
rather than over the raw values, which keeps the summed squares small. And the sums are rebuilt from
the stored samples after a fixed number of updates, so that the rounding of individual additions and
subtractions cannot accumulate without limit. Rebuilding costs O(H) once per H updates, which leaves
the cost per update constant on average.
"""

import math
import statistics
from array import array
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol

# Scales the median absolute deviation to the standard deviation of a normal distribution.
MAD_TO_SIGMA = 1.4826
# The measures a baseline is computed for.
STATISTICS = ("cpu", "mem", "net_sent_rate", "process_count")
# Every stored measure. The disk level is only read by the trend rule.
MEASURES = (*STATISTICS, "disk")
WINDOW_MINUTES = 120
WINDOW_SAMPLES = 1500
# Updates of a running sum before it is rebuilt from the stored samples.
REBUILD_EVERY = 1024
# Samples that left the window before their storage is released in one block.
RELEASE_AFTER = 256


@dataclass(frozen=True, slots=True)
class Sample:
    cpu: float
    mem: float
    net_sent_rate: float
    process_count: float
    disk: float
    ts: datetime


class Series(Protocol):
    """History of a host, newest sample first, without the sample that is being evaluated."""

    def __len__(self) -> int: ...

    def available(self, measure: str) -> int: ...

    def newest(self, count: int) -> list[Any]:
        """The newest samples, newest first; fewer when the history is shorter."""

    def centre_and_spread(self, measure: str, skip: int, robust: bool) -> tuple[float, float]:
        """Centre and spread of a measure over every sample except the newest `skip`.

        Mean and population standard deviation, or median and scaled median absolute deviation.
        """

    def timed(self, points: int) -> tuple[list[Any], int, datetime | None]:
        """About `points` evenly spaced samples that carry a time stamp, newest first; the number of
        samples they were picked from; and the time of the oldest of those."""


def centre_and_spread(values: list[float], robust: bool) -> tuple[float, float]:
    """The reference computation, straight from the values."""
    if robust:
        centre = statistics.median(values)
        return centre, MAD_TO_SIGMA * statistics.median([abs(value - centre) for value in values])
    return statistics.fmean(values), statistics.pstdev(values)


class ListSeries:
    """A list of samples, newest first. Each item exposes the measures as attributes."""

    def __init__(self, samples: list[Any]) -> None:
        self.samples = samples

    def __len__(self) -> int:
        return len(self.samples)

    def available(self, measure: str) -> int:
        return sum(getattr(row, measure) != -1 for row in self.samples)

    def newest(self, count: int) -> list[Any]:
        return self.samples[:count]

    def centre_and_spread(self, measure: str, skip: int, robust: bool) -> tuple[float, float]:
        return centre_and_spread([float(getattr(sample, measure)) for sample in self.samples[skip:]
                                  if getattr(sample, measure) != -1], robust)

    def timed(self, points: int) -> tuple[list[Any], int, datetime | None]:
        samples = [sample for sample in self.samples if getattr(sample, "ts", None) is not None]
        return samples[::max(1, len(samples) // points)], len(samples), samples[-1].ts if samples else None


def as_series(history: Any) -> Series:
    return history if hasattr(history, "centre_and_spread") else ListSeries(history)


class SlidingWindow:
    """The samples of the last two hours of one host, with running sums for the baseline statistics.

    Samples are appended in time order and leave at the other end once they are older than the window.
    Each measure is a packed array of doubles (under 100 KB per host for a full window), not a list of
    objects.
    """

    def __init__(self, minutes: int = WINDOW_MINUTES, limit: int = WINDOW_SAMPLES) -> None:
        self.span = timedelta(minutes=minutes)
        self.limit = limit
        self.columns: dict[str, array] = {name: array("d") for name in MEASURES}
        self.times = array("d")
        # Index of the oldest sample still in the window; the entries before it are released in blocks.
        self.start = 0
        # Per measure: the reference value, the sum of the distances to it and the sum of their squares.
        self.reference = dict.fromkeys(STATISTICS, 0.0)
        self.missing = dict.fromkeys(STATISTICS, 0)
        self.total = dict.fromkeys(STATISTICS, 0.0)
        self.squares = dict.fromkeys(STATISTICS, 0.0)
        self.updates = 0
        # Time of the newest sample, exactly as stored in the database.
        self.last_ts: datetime | None = None

    def __len__(self) -> int:
        return len(self.times) - self.start

    def append(self, sample: Any) -> bool:
        """Add a sample newer than everything in the window. An older or repeated one is left out."""
        if self.last_ts is not None and sample.ts <= self.last_ts:
            return False
        if not len(self):
            # The first value is as good a reference as any until the first rebuild.
            for name in STATISTICS:
                self.reference[name] = float(getattr(sample, name))
                self.total[name] = self.squares[name] = 0.0
        for name in MEASURES:
            self.columns[name].append(float(getattr(sample, name)))
        self.times.append(sample.ts.timestamp())
        for name in STATISTICS:
            self.missing[name] += self.columns[name][-1] == -1
            distance = self.columns[name][-1] - self.reference[name]
            self.total[name] += distance
            self.squares[name] += distance * distance
        self.last_ts = sample.ts
        self._updated()
        return True

    def expire(self, now: datetime) -> None:
        """Drop the samples that left the window: older than its span, or beyond its size."""
        horizon = (now - self.span).timestamp()
        while len(self) and (self.times[self.start] < horizon or len(self) > self.limit):
            for name in STATISTICS:
                self.missing[name] -= self.columns[name][self.start] == -1
                distance = self.columns[name][self.start] - self.reference[name]
                self.total[name] -= distance
                self.squares[name] -= distance * distance
            self.start += 1
            self._updated()
        if self.start >= RELEASE_AFTER:
            for column in (*self.columns.values(), self.times):
                del column[:self.start]
            self.start = 0

    def _updated(self) -> None:
        self.updates += 1
        if self.updates >= REBUILD_EVERY:
            self.rebuild()

    def rebuild(self) -> None:
        """Recompute the running sums from the stored samples, around their current mean."""
        self.updates = 0
        for name in STATISTICS:
            values = self.columns[name][self.start:]
            reference = math.fsum(values) / len(values) if values else 0.0
            self.reference[name] = reference
            self.total[name] = math.fsum(value - reference for value in values)
            self.squares[name] = math.fsum((value - reference) ** 2 for value in values)

    def _sample(self, index: int) -> Sample:
        cpu, mem, net_sent_rate, process_count, disk = (self.columns[name][index] for name in MEASURES)
        return Sample(cpu, mem, net_sent_rate, process_count, disk, datetime.fromtimestamp(self.times[index], timezone.utc))

    def available(self, measure: str) -> int:
        return len(self) - self.missing[measure]

    def newest(self, count: int) -> list[Sample]:
        end = len(self.times)
        return [self._sample(index) for index in range(end - 1, max(end - 1 - count, self.start - 1), -1)]

    def centre_and_spread(self, measure: str, skip: int, robust: bool) -> tuple[float, float]:
        column = self.columns[measure]
        end = len(column) - skip
        if self.missing[measure]:
            return centre_and_spread([x for x in column[self.start:end] if x != -1], robust)
        if robust:
            # The median has no running form; it is computed from the stored values, without a query.
            return centre_and_spread(list(column[self.start:end]), robust=True)
        count = end - self.start
        if count < 1:
            raise statistics.StatisticsError("no samples in the baseline")
        reference = self.reference[measure]
        total, squares = self.total[measure], self.squares[measure]
        for value in column[end:]:
            total -= value - reference
            squares -= (value - reference) ** 2
        mean = total / count
        # Rounding can leave a variance of zero slightly negative.
        return reference + mean, math.sqrt(max(squares / count - mean * mean, 0.0))

    def timed(self, points: int) -> tuple[list[Sample], int, datetime | None]:
        count = len(self)
        end = len(self.times)
        picked = [self._sample(index) for index in range(end - 1, self.start - 1, -max(1, count // points))]
        oldest = datetime.fromtimestamp(self.times[self.start], timezone.utc) if count else None
        return picked, count, oldest

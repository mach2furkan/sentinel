"""Keeps the measurement history of each host in memory between its reports.

Every report is evaluated against the last two hours of the same host. Reading those samples from
the database on every report made the cost of a report grow with the length of the history. Here the
window of a host is read once, when its first report after a server start arrives, and from then on
only extended: each report asks the database for the samples stored since the newest one the window
holds. In a single server process that query returns nothing; with several processes it returns what
the others stored, so every process evaluates the same history.

A sample enters the window only after the transaction that stores it has been committed. The window
therefore never holds a measurement the database does not have.
"""

from collections import OrderedDict
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from . import telemetry
from .config import get_settings
from .models import MetricSample
from .series import WINDOW_MINUTES, WINDOW_SAMPLES, ListSeries, Series, SlidingWindow

COLUMNS = (
    MetricSample.cpu, MetricSample.mem, MetricSample.net_sent_rate, MetricSample.process_count,
    MetricSample.disk, MetricSample.ts,
)


async def load_samples(db: AsyncSession, host_id: str, after: datetime, limit: int = WINDOW_SAMPLES) -> list[Any]:
    """Samples of a host newer than a moment, newest first, restricted to the columns the rules read."""
    rows = await db.execute(
        select(*COLUMNS)
        .where(MetricSample.host_id == host_id, MetricSample.ts > after)
        .order_by(MetricSample.ts.desc())
        .limit(limit)
    )
    return list(rows)


class HistoryCache:
    """Sliding windows of the hosts that reported most recently, at most `capacity` of them.

    A host beyond the capacity loses its window and gets it back from the database with its next
    report, so the limit bounds the memory and never changes a result. A capacity of zero turns the
    cache off: every report then reads its history from the database.
    """

    def __init__(self, capacity: int | None = None) -> None:
        self.capacity = get_settings().history_cache_hosts if capacity is None else capacity
        self.windows: OrderedDict[str, SlidingWindow] = OrderedDict()

    async def series(self, db: AsyncSession, host_id: str, now: datetime) -> Series:
        """The history of a host up to now, without the report that is being handled."""
        start = now - timedelta(minutes=WINDOW_MINUTES)
        if self.capacity <= 0:
            return ListSeries(await load_samples(db, host_id, start))

        window = self.windows.get(host_id)
        if window is None:
            telemetry.history_cache["miss"] += 1
            window = SlidingWindow()
            self.windows[host_id] = window
            rows = await load_samples(db, host_id, start)
        else:
            telemetry.history_cache["hit"] += 1
            self.windows.move_to_end(host_id)
            rows = await load_samples(db, host_id, max(window.last_ts or start, start))
        for row in reversed(rows):
            window.append(row)
        window.expire(now)
        while len(self.windows) > self.capacity:
            self.windows.popitem(last=False)
        return window

    def record(self, host_id: str, sample: Any) -> None:
        """Add the sample of a report whose transaction has been committed."""
        window = self.windows.get(host_id)
        if window is not None:
            window.append(sample)

    def discard(self, host_id: str) -> None:
        self.windows.pop(host_id, None)


history_cache = HistoryCache()

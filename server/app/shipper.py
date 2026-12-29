"""Forwards events and metric samples to Elasticsearch in bulk.

Shipping is best effort: PostgreSQL remains the system of record, so a slow or
unavailable Elasticsearch never blocks ingestion. Documents wait in a bounded
queue and the oldest are dropped when it overflows.

A batch that could not be delivered goes back to the queue and is sent again.
Elasticsearch may have indexed such a batch all the same (the request arrived,
the answer did not). Every document therefore gets its identifier and its index
when it is queued, not when it is sent: a second delivery overwrites the first
copy instead of adding another one. A
document that Elasticsearch received and refused (the bulk API answers 200 and
reports such documents one by one) is counted as failed and not sent again: the
same document would be refused every time.
"""

import asyncio
import json
import logging
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any

import httpx

from .config import get_settings

log = logging.getLogger("sentinel.shipper")

MAX_QUEUE = 20_000
BATCH_SIZE = 1_000
FLUSH_SECONDS = 2.0

INDEX_TEMPLATE = {
    "index_patterns": ["{prefix}-*"],
    "template": {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {
            "dynamic_templates": [
                {"strings_as_keywords": {"match_mapping_type": "string", "mapping": {"type": "keyword", "ignore_above": 1024}}}
            ],
            "properties": {
                "@timestamp": {"type": "date"},
                "message": {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 512}}},
                "details": {"type": "flattened"},
            },
        },
    },
}


def rejected_items(answer: Any) -> list[str]:
    """Reasons of the documents a bulk request did not index, one entry per refused document."""
    if not isinstance(answer, dict) or not answer.get("errors"):
        return []
    reasons: list[str] = []
    for item in answer.get("items") or []:
        result: Any = next(iter(item.values()), None) if isinstance(item, dict) else None
        if isinstance(result, dict) and int(result.get("status") or 0) >= 300:
            error = result.get("error")
            reason = error.get("reason") if isinstance(error, dict) else error
            reasons.append(str(reason or f"HTTP {result.get('status')}"))
    return reasons


class Shipper:
    def __init__(
        self, url: str | None = None, prefix: str | None = None, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        settings = get_settings()
        self.url = (settings.elasticsearch_url if url is None else url).rstrip("/")
        self.prefix = settings.elasticsearch_index_prefix if prefix is None else prefix
        self.transport = transport
        # Each entry: the bulk action (index and identifier, fixed when queued) and the document.
        self.queue: deque[tuple[dict[str, str], dict[str, Any]]] = deque(maxlen=MAX_QUEUE)
        self.shipped = 0
        self.failed = 0
        self.last_error: str | None = None
        self._task: asyncio.Task | None = None

    @property
    def enabled(self) -> bool:
        return bool(self.url)

    def enqueue(self, kind: str, document: dict[str, Any]) -> None:
        if self.enabled:
            day = datetime.now(timezone.utc).strftime("%Y.%m.%d")
            self.queue.append(({"_index": f"{self.prefix}-{kind}-{day}", "_id": uuid.uuid4().hex}, document))

    def start(self) -> None:
        if self.enabled and self._task is None:
            self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            self._task = None

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "queued": len(self.queue),
            "shipped": self.shipped,
            "failed": self.failed,
            "last_error": self.last_error,
        }

    async def _run(self) -> None:
        async with httpx.AsyncClient(timeout=10, transport=self.transport) as client:
            template_ready = False
            while True:
                await asyncio.sleep(FLUSH_SECONDS)
                try:
                    if not template_ready:
                        await self.put_template(client)
                        template_ready = True
                        self.last_error = None
                    await self.flush(client)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001 - shipping must never crash the server
                    self.last_error = str(exc)[:300]
                    log.warning("Elasticsearch aktarımı başarısız: %s", self.last_error)
                    await asyncio.sleep(10)

    async def put_template(self, client: httpx.AsyncClient) -> None:
        """Install the index template, so that the daily indices get the intended field types."""
        body = json.loads(json.dumps(INDEX_TEMPLATE).replace("{prefix}", self.prefix))
        response = await client.put(f"{self.url}/_index_template/{self.prefix}", json=body)
        response.raise_for_status()

    async def flush(self, client: httpx.AsyncClient) -> None:
        """Send everything that is queued, in batches. Raises when a batch cannot be delivered; it stays queued."""
        while self.queue:
            batch = [self.queue.popleft() for _ in range(min(BATCH_SIZE, len(self.queue)))]
            lines: list[str] = []
            for action, document in batch:
                lines.append(json.dumps({"index": action}))
                lines.append(json.dumps(document, default=str))
            try:
                response = await client.post(
                    f"{self.url}/_bulk",
                    content="\n".join(lines) + "\n",
                    headers={"Content-Type": "application/x-ndjson"},
                )
                response.raise_for_status()
            except Exception:
                self.queue.extendleft(reversed(batch))
                raise
            try:
                refused = rejected_items(response.json())
            except ValueError:
                refused = []
            self.failed += len(refused)
            self.shipped += len(batch) - len(refused)
            self.last_error = f"Elasticsearch {len(refused)} belgeyi reddetti: {refused[0]}"[:300] if refused else None


shipper = Shipper()

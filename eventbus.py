"""
Internal event bus.

Design decision: services should never know about the database, the
detection engine, or the dashboard. They only publish structured events.
This keeps each fake service a small, testable, single-purpose unit and
lets us add new consumers (e.g. a Slack notifier) without touching any
service code. A simple asyncio pub/sub is enough here; we don't need
Kafka/Redis for a single-process honeypot.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

logger = logging.getLogger("hydratrap.eventbus")

Handler = Callable[["Event"], Awaitable[None]]


@dataclass
class Event:
    """A single observed interaction, emitted by a fake service."""

    event_type: str  # e.g. "auth_attempt", "command", "http_request"
    service: str  # e.g. "ssh", "ftp", "http"
    source_ip: str
    session_id: str
    data: dict[str, Any] = field(default_factory=dict)
    event_id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


class EventBus:
    """Minimal async pub/sub. One process, one bus, many subscribers."""

    def __init__(self) -> None:
        self._subscribers: list[Handler] = []

    def subscribe(self, handler: Handler) -> None:
        self._subscribers.append(handler)

    async def publish(self, event: Event) -> None:
        # Fan out concurrently; one slow/broken subscriber shouldn't block
        # the service loop that produced the event.
        results = await asyncio.gather(
            *(handler(event) for handler in self._subscribers),
            return_exceptions=True,
        )
        for result in results:
            if isinstance(result, Exception):
                logger.exception("Event subscriber raised", exc_info=result)


# Process-wide singleton. A honeypot is a single deployable unit here;
# a DI container would be overkill.
bus = EventBus()

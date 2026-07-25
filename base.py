"""
Shared service base utilities.

Design decision: services are plain asyncio TCP servers rather than a
shared "BaseService" class hierarchy with inheritance — a honeypot
service is really just "accept connection -> emit events -> speak a
protocol". Composition (helper functions) is easier to read and test
than a deep class hierarchy for something this size.
"""

from __future__ import annotations

import asyncio
import random
import time
from uuid import uuid4

from core.config import settings
from core.eventbus import Event, bus

FAKE_HOSTNAMES = [settings.fake_hostname, "db-primary-01", "web-cache-02", "app-node-7"]
FAKE_USERNAMES = ["admin", "deploy", "backup", "svc_monitor", "jenkins", "root"]


def new_session_id() -> str:
    return str(uuid4())


async def realistic_delay() -> None:
    """Sleep a small randomised amount so responses don't come back
    suspiciously instantly (a classic honeypot tell)."""
    low, high = settings.response_delay_ms
    await asyncio.sleep(random.uniform(low, high) / 1000)


async def emit(event_type: str, service: str, source_ip: str, session_id: str, **data) -> None:
    await bus.publish(
        Event(event_type=event_type, service=service, source_ip=source_ip, session_id=session_id, data=data)
    )


class SessionTimer:
    """Tiny helper so every service reports duration the same way."""

    def __init__(self) -> None:
        self.start = time.time()

    def elapsed(self) -> float:
        return round(time.time() - self.start, 3)


def random_fake_username() -> str:
    return random.choice(FAKE_USERNAMES)

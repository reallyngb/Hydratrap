"""
Entrypoint: `python run.py`

Wires the event bus subscribers (persistence, detection engine), starts
the three fake services, and serves the API + dashboard — all in one
process via asyncio. Docker Compose runs this same entrypoint inside a
container; the only thing that changes is DATABASE_URL (Postgres instead
of local SQLite).
"""

from __future__ import annotations

import asyncio
import logging
import logging.handlers
import os

import uvicorn

from core.config import settings
from core.eventbus import bus
from core.persistence import handle_event as persist_event
from database.db import init_db
from detections.engine import DetectionEngine
from services.ftp_service import start_ftp_service
from services.http_service import start_http_service
from services.ssh_service import start_ssh_service


class JsonLogFormatter(logging.Formatter):
    """Real JSON logs (json.dumps, not string-templated) so log shipping
    to something like Elastic/Splunk downstream doesn't need a custom
    grok pattern."""

    def format(self, record: logging.LogRecord) -> str:
        import json as _json

        payload = {
            "time": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exc_info"] = self.formatException(record.exc_info)
        return _json.dumps(payload)


def configure_logging() -> None:
    os.makedirs(settings.log_dir, exist_ok=True)
    handler = logging.handlers.RotatingFileHandler(
        os.path.join(settings.log_dir, "hydratrap.log"), maxBytes=5_000_000, backupCount=5
    )
    handler.setFormatter(JsonLogFormatter())
    root = logging.getLogger("hydratrap")
    root.setLevel(logging.INFO)
    root.addHandler(handler)
    root.addHandler(logging.StreamHandler())


async def main() -> None:
    configure_logging()
    logger = logging.getLogger("hydratrap.main")
    init_db()

    engine = DetectionEngine(rules_dir="rules")
    bus.subscribe(persist_event)
    bus.subscribe(engine.handle_event)

    servers = await asyncio.gather(
        start_ssh_service(),
        start_ftp_service(),
        start_http_service(),
    )
    logger.info(
        "All fake services started: SSH=%d FTP=%d HTTP=%d",
        settings.ssh_port,
        settings.ftp_port,
        settings.http_port,
    )

    config = uvicorn.Config("api.main:app", host=settings.api_host, port=settings.api_port, log_level="info")
    api_server = uvicorn.Server(config)

    try:
        await api_server.serve()
    finally:
        for server in servers:
            server.close()


if __name__ == "__main__":
    asyncio.run(main())

"""
Persistence consumer.

Design decision: this is just another event bus subscriber, not something
services call directly. It owns "what a Session row looks like" so that
logic lives in one place instead of being duplicated across three fake
services.
"""

from __future__ import annotations

import json
import logging

from core.eventbus import Event
from database.db import get_db_session
from database.models import InteractionEvent, Session

logger = logging.getLogger("hydratrap.persistence")


async def handle_event(event: Event) -> None:
    with get_db_session() as db:
        session_row = db.get(Session, event.session_id)
        if session_row is None:
            session_row = Session(
                id=event.session_id,
                service=event.service,
                source_ip=event.source_ip,
            )
            db.add(session_row)
            db.flush()

        if event.event_type == "session_end":
            session_row.ended_at = event.data.get("ended_at")
            session_row.duration_seconds = event.data.get("duration_seconds")

        if event.event_type == "auth_attempt":
            if event.data.get("success"):
                session_row.successful_login = 1
            else:
                session_row.failed_login_count = (session_row.failed_login_count or 0) + 1

        db.add(
            InteractionEvent(
                session_id=event.session_id,
                event_type=event.event_type,
                raw_data=json.dumps(event.data, default=str),
            )
        )
    logger.debug("Persisted event %s (%s)", event.event_id, event.event_type)

import asyncio

from core.eventbus import Event
from database.db import get_db_session
from database.models import Alert, MitreMapping
from detections.engine import DetectionEngine


def test_bruteforce_sequence_raises_alert_with_mitre_mapping():
    engine = DetectionEngine(rules_dir="rules")
    session_id = "test-session-bruteforce"

    async def run():
        for i in range(25):
            event = Event(
                event_type="auth_attempt",
                service="ssh",
                source_ip="198.51.100.23",
                session_id=session_id,
                data={"username": "root", "password": f"guess{i}", "success": False},
            )
            await engine.handle_event(event)

    asyncio.run(run())

    with get_db_session() as db:
        alerts = db.query(Alert).filter(Alert.session_id == session_id).all()
        assert len(alerts) > 0
        # at least one alert should have escalated to credential_stuffing / high severity
        assert any(a.severity in ("high", "critical") for a in alerts)

        mappings = db.query(MitreMapping).join(Alert).filter(Alert.session_id == session_id).all()
        assert len(mappings) > 0
        assert any(m.technique_id.startswith("T1110") for m in mappings)


def test_sql_injection_event_raises_alert():
    engine = DetectionEngine(rules_dir="rules")
    session_id = "test-session-sqli"

    async def run():
        event = Event(
            event_type="http_request",
            service="http",
            source_ip="198.51.100.99",
            session_id=session_id,
            data={"path": "/login", "query": {"id": ["1' UNION SELECT username,password FROM users--"]}},
        )
        await engine.handle_event(event)

    asyncio.run(run())

    with get_db_session() as db:
        alerts = db.query(Alert).filter(Alert.session_id == session_id).all()
        assert any(a.rule_name == "sql_injection" for a in alerts)

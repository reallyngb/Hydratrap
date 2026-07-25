"""
Detection engine.

Design decision: this is the one stateful piece in the detection stack.
It keeps a small rolling window of counters per source IP (failed logins,
distinct services touched, HTTP requests) purely in memory — a honeypot
doesn't need a distributed rate-limiter, and keeping this in-process
keeps the whole detection path dependency-free and fast. Signature
detectors (regex/fingerprint based) and the YAML rule engine (threshold
based) both feed into the same `_raise_alert` path so every alert, no
matter its origin, gets a MITRE mapping and lands in the same table.
"""

from __future__ import annotations

import logging
import time
from collections import defaultdict, deque

from core.eventbus import Event
from database.db import get_db_session
from database.models import Alert, MitreMapping
from detections import mitre as mitre_lookup
from detections.rule_engine import Rule, evaluate, load_rules
from detections.signatures import ALL_DETECTORS

logger = logging.getLogger("hydratrap.detections")


class DetectionEngine:
    def __init__(self, rules_dir: str = "rules") -> None:
        self.rules: list[Rule] = load_rules(rules_dir)
        # per-IP rolling event timestamps, keyed by metric name
        self._failed_logins: dict[str, deque[float]] = defaultdict(deque)
        self._services_touched: dict[str, deque[tuple[float, str]]] = defaultdict(deque)
        self._http_requests: dict[str, deque[float]] = defaultdict(deque)

    # -- rolling window bookkeeping -------------------------------------------------
    @staticmethod
    def _prune(dq: deque[float], window_seconds: int, now: float) -> None:
        while dq and now - dq[0] > window_seconds:
            dq.popleft()

    def _update_counters(self, event: Event, now: float) -> dict[str, float]:
        ip = event.source_ip

        if event.event_type == "auth_attempt" and not event.data.get("success"):
            self._failed_logins[ip].append(now)
        self._prune(self._failed_logins[ip], 60, now)

        if event.event_type == "connection":
            dq = self._services_touched[ip]
            dq.append((now, event.service))
            while dq and now - dq[0][0] > 30:
                dq.popleft()

        if event.event_type == "http_request":
            self._http_requests[ip].append(now)
        self._prune(self._http_requests[ip], 20, now)

        distinct_services = len({svc for _, svc in self._services_touched[ip]})

        return {
            "failed_logins": len(self._failed_logins[ip]),
            "services_touched": distinct_services,
            "http_requests_in_window": len(self._http_requests[ip]),
        }

    # -- main entrypoint, wired as an event bus subscriber --------------------------
    async def handle_event(self, event: Event) -> None:
        now = time.time()
        metrics = self._update_counters(event, now)

        # 1. Signature-based detectors (regex / fingerprint, stateless-ish)
        context = {
            "recent_failed_logins": metrics["failed_logins"],
            "services_touched": metrics["services_touched"],
            "http_requests_in_window": metrics["http_requests_in_window"],
        }
        for detector in ALL_DETECTORS:
            detection = detector(event, context)
            if detection:
                self._raise_alert(
                    session_id=event.session_id,
                    signature_name=detection.signature_name,
                    severity=self._severity_for_confidence(detection.confidence),
                    description=detection.description,
                    confidence=detection.confidence,
                    evidence=str(event.data),
                )

        # 2. Threshold-based YAML rules
        triggered = evaluate(self.rules, metrics)
        for rule in triggered:
            self._raise_alert(
                session_id=event.session_id,
                signature_name=rule.mitre,
                severity=rule.severity,
                description=rule.description,
                confidence=0.85,
                evidence=f"metrics_snapshot={metrics}",
                rule_name=rule.name,
            )

    @staticmethod
    def _severity_for_confidence(confidence: float) -> str:
        if confidence >= 0.85:
            return "high"
        if confidence >= 0.6:
            return "medium"
        return "low"

    def _raise_alert(
        self,
        *,
        session_id: str,
        signature_name: str,
        severity: str,
        description: str,
        confidence: float,
        evidence: str,
        rule_name: str | None = None,
    ) -> None:
        technique = mitre_lookup.lookup(signature_name)
        with get_db_session() as db:
            alert = Alert(
                session_id=session_id,
                rule_name=rule_name or signature_name,
                severity=severity,
                description=description,
                confidence=confidence,
            )
            db.add(alert)
            db.flush()
            if technique:
                db.add(
                    MitreMapping(
                        alert_id=alert.id,
                        technique_id=technique.technique_id,
                        technique_name=technique.name,
                        tactic=technique.tactic,
                        confidence=confidence,
                        evidence=evidence,
                    )
                )
        logger.info(
            "ALERT [%s] session=%s rule=%s severity=%s confidence=%.2f",
            technique.technique_id if technique else "N/A",
            session_id,
            rule_name or signature_name,
            severity,
            confidence,
        )

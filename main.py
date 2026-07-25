"""
REST API.

Design decision: FastAPI gives us Swagger docs for free (a stated
requirement) and Pydantic response models double as documentation of the
data shape without extra boilerplate. This module is read-only against
the database — the API never accepts input that reaches a fake service,
keeping the attack surface of the *management* plane separate from the
honeypot surface.
"""

from __future__ import annotations

import csv
import io
import json
from contextlib import asynccontextmanager
from datetime import datetime

from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select

from database.db import get_db_session, init_db
from database.models import Alert, InteractionEvent, MitreMapping, Session


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="HydraTrap API",
    description="Read-only intelligence API for the HydraTrap adaptive honeypot platform.",
    version="1.0.0",
    lifespan=lifespan,
)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


# ---------------------------------------------------------------- schemas --
class SessionOut(BaseModel):
    id: str
    service: str
    source_ip: str
    started_at: datetime | None
    ended_at: datetime | None
    duration_seconds: float | None
    successful_login: int
    failed_login_count: int

    model_config = ConfigDict(from_attributes=True)


class AlertOut(BaseModel):
    id: int
    session_id: str
    rule_name: str
    severity: str
    description: str | None
    confidence: float
    created_at: datetime | None

    model_config = ConfigDict(from_attributes=True)


class MitreOut(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    count: int


# ----------------------------------------------------------------- routes --
@app.get("/sessions", response_model=list[SessionOut], tags=["sessions"])
def list_sessions(
    service: str | None = None,
    source_ip: str | None = None,
    limit: int = Query(100, le=1000),
):
    with get_db_session() as db:
        stmt = select(Session).order_by(Session.started_at.desc()).limit(limit)
        if service:
            stmt = stmt.where(Session.service == service)
        if source_ip:
            stmt = stmt.where(Session.source_ip == source_ip)
        rows = db.execute(stmt).scalars().all()
        return [SessionOut.model_validate(r) for r in rows]


@app.get("/sessions/{session_id}/replay", tags=["sessions"])
def session_replay(session_id: str):
    """Every event in a session, in order — powers the dashboard's session replay view."""
    with get_db_session() as db:
        events = (
            db.execute(
                select(InteractionEvent)
                .where(InteractionEvent.session_id == session_id)
                .order_by(InteractionEvent.timestamp.asc())
            )
            .scalars()
            .all()
        )
        return [
            {
                "event_type": e.event_type,
                "timestamp": e.timestamp,
                "data": json.loads(e.raw_data) if e.raw_data else {},
            }
            for e in events
        ]


@app.get("/alerts", response_model=list[AlertOut], tags=["alerts"])
def list_alerts(severity: str | None = None, limit: int = Query(100, le=1000)):
    with get_db_session() as db:
        stmt = select(Alert).order_by(Alert.created_at.desc()).limit(limit)
        if severity:
            stmt = stmt.where(Alert.severity == severity)
        rows = db.execute(stmt).scalars().all()
        return [AlertOut.model_validate(r) for r in rows]


@app.get("/intelligence", tags=["intelligence"])
def intelligence_summary():
    """Aggregate view: top usernames/passwords tried, top source IPs, top paths."""
    with get_db_session() as db:
        events = db.execute(select(InteractionEvent)).scalars().all()
        usernames: dict[str, int] = {}
        passwords: dict[str, int] = {}
        paths: dict[str, int] = {}
        for e in events:
            data = json.loads(e.raw_data) if e.raw_data else {}
            if e.event_type == "auth_attempt":
                usernames[data.get("username", "")] = usernames.get(data.get("username", ""), 0) + 1
                passwords[data.get("password", "")] = passwords.get(data.get("password", ""), 0) + 1
            if e.event_type == "http_request":
                paths[data.get("path", "")] = paths.get(data.get("path", ""), 0) + 1

        def top(d: dict, n: int = 10):
            return sorted(d.items(), key=lambda kv: kv[1], reverse=True)[:n]

        return {
            "top_usernames": top(usernames),
            "top_passwords": top(passwords),
            "top_http_paths": top(paths),
        }


@app.get("/statistics", tags=["statistics"])
def statistics():
    with get_db_session() as db:
        total_sessions = db.execute(select(func.count(Session.id))).scalar_one()
        total_alerts = db.execute(select(func.count(Alert.id))).scalar_one()
        by_service = db.execute(
            select(Session.service, func.count(Session.id)).group_by(Session.service)
        ).all()
        by_severity = db.execute(select(Alert.severity, func.count(Alert.id)).group_by(Alert.severity)).all()
        top_ips = db.execute(
            select(Session.source_ip, func.count(Session.id).label("n"))
            .group_by(Session.source_ip)
            .order_by(func.count(Session.id).desc())
            .limit(10)
        ).all()
        return {
            "total_sessions": total_sessions,
            "total_alerts": total_alerts,
            "sessions_by_service": dict(by_service),
            "alerts_by_severity": dict(by_severity),
            "top_source_ips": [{"ip": ip, "sessions": n} for ip, n in top_ips],
        }


@app.get("/mitre", response_model=list[MitreOut], tags=["mitre"])
def mitre_heatmap():
    with get_db_session() as db:
        rows = db.execute(
            select(
                MitreMapping.technique_id,
                MitreMapping.technique_name,
                MitreMapping.tactic,
                func.count(MitreMapping.id).label("count"),
            ).group_by(MitreMapping.technique_id, MitreMapping.technique_name, MitreMapping.tactic)
        ).all()
        return [MitreOut(technique_id=r[0], technique_name=r[1], tactic=r[2], count=r[3]) for r in rows]


@app.get("/export", tags=["export"])
def export_data(format: str = Query("json", pattern="^(json|csv|markdown|stix)$")):
    with get_db_session() as db:
        alerts = db.execute(select(Alert)).scalars().all()
        rows = [
            {
                "id": a.id,
                "session_id": a.session_id,
                "rule_name": a.rule_name,
                "severity": a.severity,
                "confidence": a.confidence,
                "description": a.description,
                "created_at": str(a.created_at),
            }
            for a in alerts
        ]

    if format == "json":
        return rows

    if format == "csv":
        buf = io.StringIO()
        if rows:
            writer = csv.DictWriter(buf, fieldnames=rows[0].keys())
            writer.writeheader()
            writer.writerows(rows)
        return StreamingResponse(
            iter([buf.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=hydratrap_alerts.csv"},
        )

    if format == "markdown":
        lines = ["# HydraTrap Alert Export", ""]
        for r in rows:
            lines.append(
                f"- **[{r['severity'].upper()}]** {r['rule_name']} — {r['description']} "
                f"(session `{r['session_id']}`, confidence {r['confidence']:.2f})"
            )
        return PlainTextResponse("\n".join(lines))

    if format == "stix":
        # Minimal STIX 2.1 bundle: each alert becomes an `indicator` SDO.
        # Not a full STIX implementation, but valid, parseable STIX 2.1 JSON.
        objects = []
        for r in rows:
            objects.append(
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": f"indicator--{r['session_id']}-{r['id']}",
                    "created": r["created_at"],
                    "modified": r["created_at"],
                    "name": r["rule_name"],
                    "description": r["description"],
                    "indicator_types": ["malicious-activity"],
                    "pattern": f"[network-traffic:src_ref.value = '{r['session_id']}']",
                    "pattern_type": "stix",
                    "valid_from": r["created_at"],
                    "confidence": int(r["confidence"] * 100),
                }
            )
        bundle = {"type": "bundle", "id": "bundle--hydratrap-export", "objects": objects}
        return bundle


# Serve the dashboard's static files at /dashboard (index.html, app.js, style.css)
app.mount("/dashboard", StaticFiles(directory="dashboard", html=True), name="dashboard")

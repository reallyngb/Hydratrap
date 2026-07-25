"""
ORM schema.

Design decision: three core tables (Session, InteractionEvent, Alert) plus
a MitreMapping join table. A "Session" groups everything a single source
IP did against a single service within one connection lifecycle, which is
the natural unit analysts think in ("show me what this attacker did").
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import (
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, relationship


class Base(DeclarativeBase):
    pass


def utcnow() -> datetime:
    return datetime.now(UTC)


class Session(Base):
    __tablename__ = "sessions"

    id = Column(String, primary_key=True)  # session_id (uuid)
    service = Column(String, nullable=False, index=True)
    source_ip = Column(String, nullable=False, index=True)
    started_at = Column(DateTime, default=utcnow)
    ended_at = Column(DateTime, nullable=True)
    duration_seconds = Column(Float, nullable=True)
    country = Column(String, nullable=True)
    asn = Column(String, nullable=True)
    user_agent = Column(String, nullable=True)
    successful_login = Column(Integer, default=0)  # 0/1
    failed_login_count = Column(Integer, default=0)

    events = relationship("InteractionEvent", back_populates="session", cascade="all, delete-orphan")
    alerts = relationship("Alert", back_populates="session", cascade="all, delete-orphan")


class InteractionEvent(Base):
    __tablename__ = "events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String, ForeignKey("sessions.id"), index=True)
    event_type = Column(String, nullable=False)
    timestamp = Column(DateTime, default=utcnow)
    raw_data = Column(Text, nullable=True)  # JSON-serialised payload

    session = relationship("Session", back_populates="events")


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String, ForeignKey("sessions.id"), index=True)
    rule_name = Column(String, nullable=False)
    severity = Column(String, nullable=False)  # low/medium/high/critical
    description = Column(Text, nullable=True)
    confidence = Column(Float, default=0.0)
    created_at = Column(DateTime, default=utcnow)

    session = relationship("Session", back_populates="alerts")
    mitre_mappings = relationship("MitreMapping", back_populates="alert", cascade="all, delete-orphan")


class MitreMapping(Base):
    __tablename__ = "mitre_mappings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    alert_id = Column(Integer, ForeignKey("alerts.id"), index=True)
    technique_id = Column(String, nullable=False)  # e.g. T1110
    technique_name = Column(String, nullable=False)
    tactic = Column(String, nullable=False)
    confidence = Column(Float, default=0.0)
    evidence = Column(Text, nullable=True)

    alert = relationship("Alert", back_populates="mitre_mappings")

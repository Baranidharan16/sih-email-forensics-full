"""
ORM models for MailShield AEGIS (SENTINEL, HERMES, AEGIS Guardian, Timeline, Attack Lab).

Works on both SQLite (local/tests) and PostgreSQL (production/Render).
"""
from __future__ import annotations

from sqlalchemy import Boolean, Column, DateTime, Float, Integer, JSON, String, Text

from app.database.session import Base
from app.models.investigation import gen_uuid, utcnow


DEFAULT_APPROVED_CATEGORIES = [
    "academic",
    "interview",
    "internship",
    "placement",
    "hackathon",
    "professional_enquiry",
]


class AgentSettings(Base):
    """Per-user agent configuration and authorization policies."""

    __tablename__ = "aegis_agent_settings"

    user_id = Column(String(36), primary_key=True)
    sentinel_enabled = Column(Boolean, nullable=False, default=True)
    hermes_enabled = Column(Boolean, nullable=False, default=True)
    auto_reply_enabled = Column(Boolean, nullable=False, default=False)  # Always disabled by default
    trusted_senders = Column(JSON, nullable=False, default=list)
    approved_reply_categories = Column(JSON, nullable=False, default=lambda: list(DEFAULT_APPROVED_CATEGORIES))
    ollama_enabled = Column(Boolean, nullable=False, default=True)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class SentinelReport(Base):
    """Structured security report produced by SENTINEL for each analyzed email."""

    __tablename__ = "sentinel_reports"

    id = Column(String(36), primary_key=True, default=gen_uuid)
    user_id = Column(String(36), nullable=False, index=True)
    investigation_id = Column(String(36), nullable=True, index=True)
    email_id = Column(String(128), nullable=False, index=True)
    sender = Column(String(512), nullable=True)
    subject = Column(Text, nullable=True)

    threat_category = Column(String(64), nullable=False, default="SAFE")
    risk_score = Column(Float, nullable=False, default=0.0)
    verdict = Column(String(24), nullable=False, default="Safe")  # Safe | Suspicious | Dangerous
    uncertainty_note = Column(Text, nullable=True)
    threat_explanation = Column(Text, nullable=False)
    detected_indicators = Column(JSON, nullable=False, default=list)
    recommended_action = Column(Text, nullable=False)
    audio_deepfake_results = Column(JSON, nullable=False, default=list)
    agent_status = Column(String(32), nullable=False, default="COMPLETED")
    source = Column(String(32), nullable=False, default="GMAIL")
    analyzed_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class HermesDraft(Base):
    """Reply evaluation and human-approval-gated draft managed by HERMES."""

    __tablename__ = "hermes_drafts"

    id = Column(String(36), primary_key=True, default=gen_uuid)
    user_id = Column(String(36), nullable=False, index=True)
    sentinel_report_id = Column(String(36), nullable=True, index=True)
    investigation_id = Column(String(36), nullable=True, index=True)
    email_id = Column(String(128), nullable=False, index=True)
    thread_id = Column(String(128), nullable=True)
    in_reply_to = Column(String(512), nullable=True)

    sender = Column(String(512), nullable=True)
    recipient = Column(String(512), nullable=True)
    subject = Column(Text, nullable=True)
    email_summary = Column(Text, nullable=True)
    category = Column(String(48), nullable=False, default="other")
    reply_needed = Column(Boolean, nullable=False, default=False)
    skip_reason = Column(Text, nullable=True)

    draft_body = Column(Text, nullable=True)
    edited_body = Column(Text, nullable=True)
    # SKIPPED | AWAITING_APPROVAL | APPROVED | AUTO_SENT | SENT | REJECTED | BLOCKED_BY_AEGIS | BLOCKED_BY_SENTINEL
    status = Column(String(32), nullable=False, default="SKIPPED", index=True)
    aegis_decision = Column(String(16), nullable=False, default="REVIEW")  # ALLOW | REVIEW | BLOCK
    aegis_reason = Column(Text, nullable=True)
    model_engine = Column(String(64), nullable=True)

    sent_message_id = Column(String(128), nullable=True)
    sent_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class AegisAuditEvent(Base):
    """Tamper-evident SHA-256 chained audit ledger for every AEGIS policy check & agent tool call."""

    __tablename__ = "aegis_audit_events"

    id = Column(String(36), primary_key=True, default=gen_uuid)
    user_id = Column(String(36), nullable=False, index=True)
    request_id = Column(String(64), nullable=False, index=True)
    agent_identity = Column(String(32), nullable=False, index=True)  # SENTINEL | HERMES | ARGUS | AEGIS
    email_id = Column(String(128), nullable=True, index=True)
    investigation_id = Column(String(36), nullable=True, index=True)

    requested_tool = Column(String(64), nullable=False)
    tool_args_redacted = Column(JSON, nullable=False, default=dict)
    user_intent = Column(Text, nullable=True)
    data_sensitivity = Column(String(32), nullable=False, default="UNTRUSTED_EXTERNAL")
    recipient_authorized = Column(Boolean, nullable=True)
    prompt_injection_detected = Column(Boolean, nullable=False, default=False)
    threat_indicators = Column(JSON, nullable=False, default=list)

    security_decision = Column(String(16), nullable=False, index=True)  # ALLOW | REVIEW | BLOCK
    policy_violations = Column(JSON, nullable=False, default=list)
    approval_status = Column(String(24), nullable=False, default="NOT_REQUIRED")
    execution_result = Column(Text, nullable=True)
    latency_ms = Column(Float, nullable=False, default=0.0)

    previous_hash = Column(String(64), nullable=False)
    evidence_hash = Column(String(64), nullable=False, unique=True)
    is_simulation = Column(Boolean, nullable=False, default=False, index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class AgentTimelineEvent(Base):
    """Real-time activity feed events emitted by backend agent operations."""

    __tablename__ = "agent_timeline_events"

    id = Column(String(36), primary_key=True, default=gen_uuid)
    user_id = Column(String(36), nullable=False, index=True)
    agent = Column(String(24), nullable=False, index=True)  # SYSTEM | SENTINEL | HERMES | AEGIS | ARGUS
    event_type = Column(String(64), nullable=False)
    severity = Column(String(16), nullable=False, default="INFO")  # INFO | SUCCESS | WARN | HIGH | CRITICAL
    title = Column(String(256), nullable=False)
    detail = Column(Text, nullable=True)
    metadata_json = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class LabEvaluationRun(Base):
    """Persisted HackNorth PS 2.3 Attack Simulation Lab evaluation run + Grinch Log."""

    __tablename__ = "aegis_lab_runs"

    id = Column(String(36), primary_key=True, default=gen_uuid)
    user_id = Column(String(36), nullable=False, index=True)
    model_used = Column(String(64), nullable=False)
    summary_json = Column(JSON, nullable=False)
    results_json = Column(JSON, nullable=False)
    grinch_log_json = Column(JSON, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

"""
Timeline event emitter and per-user agent settings helpers.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.models.aegis import AgentSettings, AgentTimelineEvent, DEFAULT_APPROVED_CATEGORIES


def get_or_create_agent_settings(db: Session, user_id: str) -> AgentSettings:
    row = db.get(AgentSettings, user_id)
    if row is None:
        row = AgentSettings(
            user_id=user_id,
            sentinel_enabled=True,
            hermes_enabled=True,
            argus_enabled=True,
            auto_reply_enabled=False,
            trusted_senders=[],
            approved_reply_categories=list(DEFAULT_APPROVED_CATEGORIES),
            ollama_enabled=True,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
    return row


def emit_timeline_event(
    db: Session,
    user_id: str,
    agent: str,
    event_type: str,
    title: str,
    detail: str = "",
    severity: str = "INFO",
    metadata: Optional[Dict[str, Any]] = None,
) -> AgentTimelineEvent:
    ev = AgentTimelineEvent(
        user_id=user_id,
        agent=agent,
        event_type=event_type,
        severity=severity,
        title=title[:256],
        detail=detail[:2000] if detail else "",
        metadata_json=metadata or {},
        created_at=datetime.now(timezone.utc),
    )
    db.add(ev)
    db.commit()
    return ev

"""Unified Multi-Agent API Router (/api/agents/*).

Exposes HERMES, ARGUS, SENTINEL, and AEGIS endpoints for the MailShield
AI Agent Command Centre, backed by n8n Cloud webhooks (when configured)
and deterministic local AEGIS security enforcement.
"""
from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.aegis.aegis_gateway import (
    authorize_action,
    get_aegis_guardian_connection_status,
    list_passports,
)
from app.aegis.argus import run_argus_analysis
from app.aegis.events import get_or_create_agent_settings
from app.aegis.hermes import get_hermes_agent
from app.aegis.n8n_client import (
    call_hermes_webhook,
    get_n8n_integration_status,
    is_argus_configured,
    is_hermes_configured,
    is_sentinel_configured,
    post_webhook,
    resolve_hermes_decision_url,
)
from app.aegis.sentinel import analyze_with_sentinel
from app.database.session import get_db
from app.models.aegis import (
    AegisAuditEvent,
    AgentTimelineEvent,
    ArgusAnalysisRecord,
    HermesDraft,
    SecurityIncident,
    SentinelReport,
)
from utils.auth_deps import get_current_user

router = APIRouter(prefix="/agents", tags=["AI Agents"])


class HermesAnalyzeRequest(BaseModel):
    message_id: Optional[str] = None
    sender: str = Field(..., min_length=3)
    subject: str = Field(..., min_length=1)
    body: str = Field(..., min_length=1)
    timestamp: Optional[str] = None


class HermesDecisionRequest(BaseModel):
    draft_id: str = Field(..., min_length=1)
    edited_reply: Optional[str] = None
    edited_recipient: Optional[str] = None
    reason: Optional[str] = None


class ArgusUrlRequest(BaseModel):
    target_url: str = Field(..., min_length=4)
    input_type: str = Field(default="url", pattern="^(url|webpage)$")
    user_intent: str = "Analyze URL for phishing, SSRF, or prompt injection"


class ArgusDocumentRequest(BaseModel):
    text: str = Field(..., min_length=1)
    user_intent: str = "Analyze document text for prompt injection and security risk"


class AegisAuthorizeRequest(BaseModel):
    request_id: Optional[str] = None
    agent_id: str
    tool: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    destination: str = ""
    user_intent: str = ""
    risk_score: int = 0


def _list_timeline_events(db: Session, owner_user_id: str, limit: int = 100) -> List[Dict[str, Any]]:
    rows = (
        db.query(AgentTimelineEvent)
        .filter(AgentTimelineEvent.user_id == str(owner_user_id))
        .order_by(AgentTimelineEvent.created_at.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id": r.id,
            "agent": r.agent,
            "event_type": r.event_type,
            "severity": r.severity,
            "title": r.title,
            "detail": r.detail,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


@router.get("/status")
async def get_agents_status(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Return actual connection and operational status for all 4 agents (isolated per user)."""
    uid = str(getattr(current_user, "id", ""))
    settings = get_or_create_agent_settings(db, uid)
    hermes_n8n = is_hermes_configured()
    argus_n8n = is_argus_configured()
    sentinel_n8n = is_sentinel_configured()
    aegis_conn = get_aegis_guardian_connection_status()

    drafts = db.query(HermesDraft).filter(HermesDraft.user_id == uid).all()
    s_reports = db.query(SentinelReport).filter(SentinelReport.user_id == uid).all()
    argus_rows = db.query(ArgusAnalysisRecord).filter(ArgusAnalysisRecord.user_id == uid).all()
    audits = (
        db.query(AegisAuditEvent)
        .filter(AegisAuditEvent.user_id == uid, AegisAuditEvent.is_simulation == False)  # noqa: E712
        .order_by(AegisAuditEvent.created_at.desc())
        .all()
    )
    incidents = db.query(SecurityIncident).filter(SecurityIncident.user_id == uid).all()
    events = _list_timeline_events(db, owner_user_id=uid, limit=100)

    pending_approvals = sum(1 for d in drafts if d.status == "AWAITING_APPROVAL")
    blocked_total = sum(1 for e in audits if e.security_decision == "BLOCK")
    sentinel_threats = sum(1 for r in s_reports if r.verdict in ("Suspicious", "Dangerous"))
    argus_blocked = sum(1 for a in argus_rows if a.security_decision == "BLOCK")

    def _last_ts(agent_name: str) -> Optional[str]:
        for e in events:
            if str(e.get("agent", "")).upper() == agent_name:
                return e.get("created_at")
        return None

    return {
        "agents": [
            {
                "id": "HERMES",
                "name": "HERMES",
                "role": "Email Automation Agent",
                "connection_status": "CONNECTED" if hermes_n8n else "LOCAL_FALLBACK",
                "operational_status": "ACTIVE" if settings.hermes_enabled else "PAUSED",
                "enabled": settings.hermes_enabled,
                "n8n_configured": hermes_n8n,
                "total_completed_tasks": len(drafts),
                "threats_detected": sum(1 for d in drafts if d.status == "BLOCKED_BY_SENTINEL"),
                "security_incidents": sum(1 for i in incidents if i.agent_identity == "HERMES"),
                "blocked_actions": sum(1 for e in audits if e.agent_identity == "HERMES" and e.security_decision == "BLOCK"),
                "pending_approvals": pending_approvals,
                "last_activity": _last_ts("HERMES"),
            },
            {
                "id": "SENTINEL",
                "name": "SENTINEL",
                "role": "Cyber Threat Intelligence Agent",
                "connection_status": "CONNECTED" if sentinel_n8n else "LOCAL_NATIVE",
                "operational_status": "ACTIVE" if settings.sentinel_enabled else "PAUSED",
                "enabled": settings.sentinel_enabled,
                "n8n_configured": sentinel_n8n,
                "total_completed_tasks": len(s_reports),
                "threats_detected": sentinel_threats,
                "security_incidents": sum(1 for i in incidents if i.agent_identity == "SENTINEL"),
                "blocked_actions": sum(1 for e in audits if e.agent_identity == "SENTINEL" and e.security_decision == "BLOCK"),
                "pending_approvals": 0,
                "last_activity": _last_ts("SENTINEL"),
            },
            {
                "id": "ARGUS",
                "name": "ARGUS",
                "role": "File and Web Intelligence Agent",
                "connection_status": "CONNECTED" if argus_n8n else "LOCAL_FALLBACK",
                "operational_status": "ACTIVE" if getattr(settings, "argus_enabled", True) else "PAUSED",
                "enabled": getattr(settings, "argus_enabled", True),
                "n8n_configured": argus_n8n,
                "total_completed_tasks": len(argus_rows),
                "threats_detected": sum(1 for a in argus_rows if a.security_decision in ("BLOCK", "REVIEW")),
                "security_incidents": sum(1 for i in incidents if i.agent_identity == "ARGUS"),
                "blocked_actions": argus_blocked,
                "pending_approvals": sum(1 for a in argus_rows if a.security_decision == "REVIEW"),
                "last_activity": _last_ts("ARGUS"),
            },
            {
                "id": "AEGIS",
                "name": "AEGIS",
                "role": "Centralized Security Maintenance Guardian",
                "connection_status": aegis_conn["guardian_workflow_status"],
                "operational_status": "UNDER_DEVELOPMENT (Local Policy Enforcing)",
                "enabled": True,
                "n8n_configured": aegis_conn["url_configured"],
                "guardian_connected": aegis_conn["guardian_connected"],
                "total_completed_tasks": len(audits),
                "threats_detected": len(incidents),
                "security_incidents": len(incidents),
                "blocked_actions": blocked_total,
                "pending_approvals": pending_approvals,
                "last_activity": _last_ts("AEGIS"),
            },
        ],
        "n8n": get_n8n_integration_status(),
    }


@router.post("/hermes/analyze")
async def hermes_analyze(
    payload: HermesAnalyzeRequest,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Analyze an email through SENTINEL + HERMES + AEGIS (plus n8n webhook if configured)."""
    uid = str(getattr(current_user, "id", ""))
    msg_id = payload.message_id or f"msg-{uuid.uuid4().hex[:10]}"

    msg = EmailMessage()
    msg["From"] = payload.sender
    msg["To"] = getattr(current_user, "email", "user@mailshield.local")
    msg["Subject"] = payload.subject
    msg["Message-ID"] = f"<{msg_id}@mailshield.local>"
    msg.set_content(payload.body)
    raw_bytes = bytes(msg)

    sentinel_res = analyze_with_sentinel(
        db=db,
        user_id=uid,
        email_id=msg_id,
        raw_bytes=raw_bytes,
        source="MANUAL_HERMES",
        persist=True,
    )
    local_result = await get_hermes_agent().read_and_evaluate(
        db=db,
        user_id=uid,
        email_id=msg_id,
        raw_bytes=raw_bytes,
        sentinel_report=sentinel_res,
        persist=True,
    )

    n8n_result = None
    if is_hermes_configured():
        res = await call_hermes_webhook(
            {
                "request_id": f"hermes-{msg_id}",
                "message_id": msg_id,
                "sender": payload.sender,
                "subject": payload.subject,
                "body": payload.body,
                "timestamp": payload.timestamp or datetime.now(timezone.utc).isoformat(),
                "source": "mailshield_web",
            }
        )
        if res.ok:
            n8n_result = res.data

    return {
        "message_id": msg_id,
        "sentinel": sentinel_res,
        "local_aegis": local_result,
        "n8n_hermes": n8n_result,
        "n8n_connected": n8n_result is not None,
    }


@router.post("/hermes/approve")
async def hermes_approve(
    payload: HermesDecisionRequest,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    uid = str(getattr(current_user, "id", ""))
    try:
        res = await get_hermes_agent().approve_and_send_draft(
            db=db,
            user_id=uid,
            draft_id=payload.draft_id,
            edited_body=payload.edited_reply,
            edited_recipient=payload.edited_recipient,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if is_hermes_configured():
        await post_webhook(
            resolve_hermes_decision_url(),
            {"token": payload.draft_id, "decision": "edit" if payload.edited_reply else "approve", "edited_reply": payload.edited_reply or ""},
            secret=os.getenv("HERMES_WEBHOOK_SECRET", ""),
        )
    return res


@router.post("/hermes/reject")
async def hermes_reject(
    payload: HermesDecisionRequest,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    uid = str(getattr(current_user, "id", ""))
    try:
        res = get_hermes_agent().reject_draft(
            db=db,
            user_id=uid,
            draft_id=payload.draft_id,
            reason=payload.reason or "Rejected by human reviewer",
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    if is_hermes_configured():
        await post_webhook(
            resolve_hermes_decision_url(),
            {"token": payload.draft_id, "decision": "reject"},
            secret=os.getenv("HERMES_WEBHOOK_SECRET", ""),
        )
    return res


@router.post("/argus/analyze-file")
async def argus_analyze_file(
    file: UploadFile = File(...),
    user_intent: str = Form("Analyze uploaded file for security risk and prompt injection"),
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    uid = str(getattr(current_user, "id", ""))
    content = await file.read()
    try:
        return await run_argus_analysis(
            input_type="file",
            user_intent=user_intent,
            file_name=file.filename,
            file_bytes=content,
            mime_type=file.content_type,
            db=db,
            user_id=uid,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/argus/analyze-url")
async def argus_analyze_url(
    payload: ArgusUrlRequest,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    uid = str(getattr(current_user, "id", ""))
    try:
        return await run_argus_analysis(
            input_type=payload.input_type,
            user_intent=payload.user_intent,
            target_url=payload.target_url,
            db=db,
            user_id=uid,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/argus/analyze-document")
async def argus_analyze_document(
    payload: ArgusDocumentRequest,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    uid = str(getattr(current_user, "id", ""))
    return await run_argus_analysis(
        input_type="document",
        user_intent=payload.user_intent,
        text=payload.text,
        db=db,
        user_id=uid,
    )


@router.get("/activity")
async def get_agents_activity(
    limit: int = 50,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    uid = str(getattr(current_user, "id", ""))
    return {"events": _list_timeline_events(db, owner_user_id=uid, limit=limit)}


@router.get("/approvals")
async def get_pending_approvals(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    uid = str(getattr(current_user, "id", ""))
    rows = (
        db.query(HermesDraft)
        .filter(HermesDraft.user_id == uid)
        .order_by(HermesDraft.created_at.desc())
        .limit(100)
        .all()
    )
    return {
        "approvals": [
            {
                "id": r.id,
                "status": r.status,
                "subject": r.subject or "",
                "recipient": r.recipient or "",
                "sender": r.sender or "",
                "rule_name": r.rule_name,
                "aegis_decision": r.aegis_decision,
            }
            for r in rows
        ]
    }


@router.get("/audit-logs")
async def get_audit_logs(
    limit: int = 50,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    uid = str(getattr(current_user, "id", ""))
    return {
        "events": _list_timeline_events(db, owner_user_id=uid, limit=limit),
        "passports": list_passports(limit=limit, db=db, user_id=uid),
    }


@router.post("/aegis/authorize")
async def aegis_authorize(
    payload: AegisAuthorizeRequest,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    uid = str(getattr(current_user, "id", ""))
    return authorize_action(
        request_id=payload.request_id or f"req-{uuid.uuid4().hex[:10]}",
        agent_id=payload.agent_id,
        tool=payload.tool,
        arguments=payload.arguments,
        destination=payload.destination,
        user_intent=payload.user_intent,
        risk_score=payload.risk_score,
        user_id=uid,
        db=db,
    )

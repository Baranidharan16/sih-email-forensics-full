"""Unified Multi-Agent API Router (/api/agents/*).

Exposes HERMES, ARGUS, SENTINEL, and AEGIS endpoints for the MailShield
AI Agent Command Centre, backed by n8n Cloud webhooks (when configured)
and deterministic local AEGIS security enforcement.
"""
from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.aegis.aegis_gateway import authorize_action, list_passports
from app.aegis.argus import run_argus_analysis
from app.aegis.events import AgentTimelineEvent
from app.aegis.hermes import HermesDraft, get_hermes_agent
from app.aegis.n8n_client import (
    is_argus_configured,
    is_hermes_configured,
    post_webhook,
    resolve_hermes_decision_url,
    resolve_hermes_url,
)
from app.database.session import get_db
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


def _list_timeline_events(db: Session, owner_user_id: Optional[int], limit: int = 100) -> List[Dict[str, Any]]:
    q = db.query(AgentTimelineEvent)
    rows = q.order_by(AgentTimelineEvent.id.desc()).limit(limit).all()
    return [
        {
            "id": r.id,
            "agent": getattr(r, "agent", ""),
            "action": getattr(r, "action", getattr(r, "event_type", "")),
            "decision": getattr(r, "decision", ""),
            "created_at": r.created_at.isoformat() if getattr(r, "created_at", None) else None,
        }
        for r in rows
    ]


@router.get("/status")
async def get_agents_status(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Return actual connection and operational status for all 4 agents."""
    hermes_n8n = is_hermes_configured()
    argus_n8n = is_argus_configured()
    drafts = db.query(HermesDraft).limit(100).all()
    pending_approvals = sum(1 for d in drafts if d.status == "pending_review")
    events = _list_timeline_events(db, owner_user_id=getattr(current_user, "id", None), limit=200)
    blocked_count = sum(1 for e in events if str(e.get("decision", "")).upper() == "BLOCK")

    return {
        "agents": [
            {
                "id": "HERMES",
                "name": "HERMES",
                "role": "Email Automation Agent",
                "connection_status": "CONNECTED" if hermes_n8n else "LOCAL_FALLBACK",
                "operational_status": "ACTIVE",
                "n8n_configured": hermes_n8n,
                "total_completed_tasks": len(drafts),
                "security_incidents": blocked_count,
                "blocked_actions": blocked_count,
                "pending_approvals": pending_approvals,
                "last_activity": events[0]["created_at"] if events else None,
            },
            {
                "id": "SENTINEL",
                "name": "SENTINEL",
                "role": "Cyber Threat Intelligence Agent",
                "connection_status": "CONNECTED",
                "operational_status": "ACTIVE",
                "n8n_configured": False,
                "total_completed_tasks": len(events),
                "security_incidents": blocked_count,
                "blocked_actions": blocked_count,
                "pending_approvals": 0,
                "last_activity": events[0]["created_at"] if events else None,
            },
            {
                "id": "ARGUS",
                "name": "ARGUS",
                "role": "File and Web Intelligence Agent",
                "connection_status": "CONNECTED" if argus_n8n else "LOCAL_FALLBACK",
                "operational_status": "ACTIVE",
                "n8n_configured": argus_n8n,
                "total_completed_tasks": 0,
                "security_incidents": 0,
                "blocked_actions": 0,
                "pending_approvals": 0,
                "last_activity": None,
            },
            {
                "id": "AEGIS",
                "name": "AEGIS",
                "role": "Centralized Security Guardian",
                "connection_status": "CONNECTED",
                "operational_status": "ENFORCING",
                "n8n_configured": bool(os.getenv("AEGIS_GUARDIAN_URL")),
                "total_completed_tasks": len(list_passports(100)),
                "security_incidents": blocked_count,
                "blocked_actions": blocked_count,
                "pending_approvals": pending_approvals,
                "last_activity": events[0]["created_at"] if events else None,
            },
        ]
    }


@router.post("/hermes/analyze")
async def hermes_analyze(
    payload: HermesAnalyzeRequest,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Analyze a single email through HERMES (n8n webhook if configured, plus local AEGIS guard)."""
    msg_id = payload.message_id or f"msg-{uuid.uuid4().hex[:10]}"
    n8n_result = None
    if is_hermes_configured():
        res = await post_webhook(
            resolve_hermes_url(),
            {
                "message_id": msg_id,
                "sender": payload.sender,
                "subject": payload.subject,
                "body": payload.body,
                "timestamp": payload.timestamp or datetime.now(timezone.utc).isoformat(),
                "source": "mailshield_web",
            },
            secret=os.getenv("HERMES_WEBHOOK_SECRET", ""),
        )
        if res.ok:
            n8n_result = res.data

    local_result = get_hermes_agent().process_email(
        db,
        sender=payload.sender,
        subject=payload.subject,
        body=payload.body,
        owner_user_id=getattr(current_user, "id", None),
        source="mailshield_web",
    )
    return {
        "message_id": msg_id,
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
    res = get_hermes_agent().approve_draft(
        db,
        draft_id=payload.draft_id,
        edited_body=payload.edited_reply,
        owner_user_id=getattr(current_user, "id", None),
    )
    if res.get("error"):
        raise HTTPException(status_code=400, detail=res["error"])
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
    res = get_hermes_agent().reject_draft(
        db,
        draft_id=payload.draft_id,
        reason=payload.reason or "Rejected by human reviewer",
        owner_user_id=getattr(current_user, "id", None),
    )
    if res.get("error"):
        raise HTTPException(status_code=400, detail=res["error"])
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
    current_user=Depends(get_current_user),
):
    content = await file.read()
    try:
        return await run_argus_analysis(
            input_type="file",
            user_intent=user_intent,
            file_name=file.filename,
            file_bytes=content,
            mime_type=file.content_type,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/argus/analyze-url")
async def argus_analyze_url(
    payload: ArgusUrlRequest,
    current_user=Depends(get_current_user),
):
    try:
        return await run_argus_analysis(
            input_type=payload.input_type,
            user_intent=payload.user_intent,
            target_url=payload.target_url,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/argus/analyze-document")
async def argus_analyze_document(
    payload: ArgusDocumentRequest,
    current_user=Depends(get_current_user),
):
    return await run_argus_analysis(
        input_type="document",
        user_intent=payload.user_intent,
        text=payload.text,
    )


@router.get("/activity")
async def get_agents_activity(
    limit: int = 50,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    return {"events": _list_timeline_events(db, owner_user_id=getattr(current_user, "id", None), limit=limit)}


@router.get("/approvals")
async def get_pending_approvals(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    rows = db.query(HermesDraft).order_by(HermesDraft.id.desc()).limit(100).all()
    return {"approvals": [{"id": r.id, "status": r.status, "subject": getattr(r, "subject", ""), "recipient": getattr(r, "recipient", "")} for r in rows]}


@router.get("/audit-logs")
async def get_audit_logs(
    limit: int = 50,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    return {
        "events": _list_timeline_events(db, owner_user_id=getattr(current_user, "id", None), limit=limit),
        "passports": list_passports(limit=limit),
    }


@router.post("/aegis/authorize")
async def aegis_authorize(
    payload: AegisAuthorizeRequest,
    current_user=Depends(get_current_user),
):
    return authorize_action(
        request_id=payload.request_id or f"req-{uuid.uuid4().hex[:10]}",
        agent_id=payload.agent_id,
        tool=payload.tool,
        arguments=payload.arguments,
        destination=payload.destination,
        user_intent=payload.user_intent,
        risk_score=payload.risk_score,
    )

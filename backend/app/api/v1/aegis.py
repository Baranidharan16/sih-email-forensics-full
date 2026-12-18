"""
MailShield AEGIS API Router — Command Centre, SENTINEL, HERMES, AEGIS Audit & Attack Lab.

Every endpoint enforces per-user authentication (`get_current_user`) and isolates
data strictly to `current_user.id`.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.aegis.attack_lab import run_attack_simulation_lab
from app.aegis.audio_deepfake import get_audio_deepfake_service
from app.aegis.events import emit_timeline_event, get_or_create_agent_settings
from app.aegis.guardian import AegisRequest, get_aegis_guardian
from app.aegis.hermes import get_hermes_agent
from app.aegis.llm_client import get_llm_runtime_status
from app.database.session import get_db
from app.models.aegis import (
    AegisAuditEvent,
    AgentTimelineEvent,
    HermesDraft,
    LabEvaluationRun,
    SentinelReport,
)
from app.models.gmail_account import GmailAccount
from app.models.processed_email import MonitorState
from app.models.user import User
from utils.auth_deps import get_current_user

logger = logging.getLogger("mailshield.api.aegis")

router = APIRouter(prefix="/aegis", tags=["AEGIS Multi-Agent Platform"])


class AgentSettingsUpdate(BaseModel):
    sentinel_enabled: Optional[bool] = None
    hermes_enabled: Optional[bool] = None
    auto_reply_enabled: Optional[bool] = None
    trusted_senders: Optional[List[str]] = None
    approved_reply_categories: Optional[List[str]] = None
    ollama_enabled: Optional[bool] = None


class HermesSearchRequest(BaseModel):
    query: str = ""
    sender: str = ""
    subject: str = ""
    after_date: str = ""
    limit: int = Field(default=15, ge=1, le=50)


class DraftApproveRequest(BaseModel):
    edited_body: Optional[str] = None


class DraftRejectRequest(BaseModel):
    reason: Optional[str] = None


def _iso(dt) -> Optional[str]:
    if not dt:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


@router.get("/command-centre")
def get_command_centre(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    uid = current_user.id
    settings = get_or_create_agent_settings(db, uid)

    gmail_acct = (
        db.query(GmailAccount)
        .filter(GmailAccount.user_id == uid, GmailAccount.is_active == True)  # noqa: E712
        .first()
    )
    gmail_connected = bool(gmail_acct)
    granted_scopes = set(((gmail_acct.granted_scopes if gmail_acct else "") or "").split())
    send_authorized = "https://www.googleapis.com/auth/gmail.send" in granted_scopes

    mon = db.get(MonitorState, uid)
    monitoring_active = bool(gmail_connected and (mon.enabled if mon else True) and settings.sentinel_enabled)

    # SENTINEL real metrics
    s_reports = db.query(SentinelReport).filter(SentinelReport.user_id == uid).all()
    safe_count = sum(1 for r in s_reports if r.verdict == "Safe")
    susp_count = sum(1 for r in s_reports if r.verdict == "Suspicious")
    dang_count = sum(1 for r in s_reports if r.verdict == "Dangerous")
    phishing_count = sum(1 for r in s_reports if r.threat_category in ("PHISHING", "IMPERSONATION", "FINANCIAL_FRAUD"))

    audio_total = 0
    audio_deepfakes = 0
    recent_audio: List[Dict[str, Any]] = []
    for r in sorted(s_reports, key=lambda x: x.analyzed_at or datetime.min.replace(tzinfo=timezone.utc), reverse=True):
        for a in (r.audio_deepfake_results or []):
            audio_total += 1
            pred = str(a.get("prediction", "")).lower()
            if a.get("status") == "COMPLETED" and any(k in pred for k in ("fake", "spoof", "synthetic", "deepfake", "ai")) and float(a.get("confidence") or 0) >= 0.65:
                audio_deepfakes += 1
            if len(recent_audio) < 5:
                recent_audio.append({
                    "email_id": r.email_id,
                    "subject": r.subject,
                    "filename": a.get("filename"),
                    "status": a.get("status"),
                    "prediction": a.get("prediction"),
                    "confidence": a.get("confidence"),
                    "disclaimer": a.get("disclaimer"),
                })

    # HERMES real metrics
    drafts = db.query(HermesDraft).filter(HermesDraft.user_id == uid).all()
    live_audits = (
        db.query(AegisAuditEvent)
        .filter(AegisAuditEvent.user_id == uid, AegisAuditEvent.is_simulation == False)  # noqa: E712
        .all()
    )
    emails_read = sum(1 for e in live_audits if e.agent_identity == "HERMES" and e.requested_tool == "read_email")
    searches_performed = sum(1 for e in live_audits if e.agent_identity == "HERMES" and e.requested_tool == "search_email")
    replies_generated = sum(1 for d in drafts if d.reply_needed and d.draft_body)
    replies_awaiting = sum(1 for d in drafts if d.status == "AWAITING_APPROVAL")
    replies_sent = sum(1 for d in drafts if d.status in ("SENT", "AUTO_SENT"))

    # AEGIS real metrics (across live agent tool calls)
    allowed_actions = sum(1 for e in live_audits if e.security_decision == "ALLOW")
    blocked_actions = sum(1 for e in live_audits if e.security_decision == "BLOCK")
    review_actions = sum(1 for e in live_audits if e.security_decision == "REVIEW")
    inj_alerts = sum(1 for e in live_audits if e.prompt_injection_detected)
    policy_violations = sum(len(e.policy_violations or []) for e in live_audits)

    return {
        "gmail_connected": gmail_connected,
        "gmail_email": gmail_acct.google_email if gmail_acct else "",
        "send_authorized": send_authorized,
        "hermes": {
            "status": "ACTIVE" if (settings.hermes_enabled and gmail_connected) else ("STANDBY" if settings.hermes_enabled else "DISABLED"),
            "enabled": settings.hermes_enabled,
            "connection_status": "CONNECTED" if gmail_connected else "DISCONNECTED",
            "send_authorized": send_authorized,
            "auto_reply_enabled": settings.auto_reply_enabled,
            "emails_read": emails_read,
            "searches_performed": searches_performed,
            "replies_generated": replies_generated,
            "replies_awaiting_approval": replies_awaiting,
            "authorized_replies_sent": replies_sent,
        },
        "sentinel": {
            "status": "MONITORING" if monitoring_active else ("ACTIVE" if settings.sentinel_enabled else "DISABLED"),
            "enabled": settings.sentinel_enabled,
            "monitoring_active": monitoring_active,
            "emails_analyzed": len(s_reports),
            "safe_emails": safe_count,
            "suspicious_emails": susp_count,
            "dangerous_emails": dang_count,
            "phishing_detections": phishing_count,
            "audio_attachments_analyzed": audio_total,
            "audio_deepfakes_flagged": audio_deepfakes,
            "recent_audio_results": recent_audio,
        },
        "argus": {
            "status": "NOT CONNECTED",
            "connected": False,
            "label": "Not connected — reserved for future File & Web Intelligence integration.",
        },
        "aegis": {
            "status": "ENFORCING",
            "mandatory": True,
            "actions_monitored": len(live_audits),
            "allowed_actions": allowed_actions,
            "blocked_actions": blocked_actions,
            "human_approval_requests": review_actions,
            "prompt_injection_alerts": inj_alerts,
            "policy_violations": policy_violations,
        },
        "runtime": {
            "llm": get_llm_runtime_status(),
            "audio_deepfake": get_audio_deepfake_service().health(),
        },
    }


@router.get("/settings")
def get_settings_endpoint(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    s = get_or_create_agent_settings(db, current_user.id)
    return {
        "sentinel_enabled": s.sentinel_enabled,
        "hermes_enabled": s.hermes_enabled,
        "auto_reply_enabled": s.auto_reply_enabled,
        "trusted_senders": list(s.trusted_senders or []),
        "approved_reply_categories": list(s.approved_reply_categories or []),
        "ollama_enabled": s.ollama_enabled,
        "aegis_mandatory": True,
        "updated_at": _iso(s.updated_at),
    }


@router.put("/settings")
def update_settings_endpoint(
    patch: AgentSettingsUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    s = get_or_create_agent_settings(db, current_user.id)
    data = patch.model_dump(exclude_unset=True)
    if "sentinel_enabled" in data:
        s.sentinel_enabled = bool(data["sentinel_enabled"])
    if "hermes_enabled" in data:
        s.hermes_enabled = bool(data["hermes_enabled"])
    if "auto_reply_enabled" in data:
        s.auto_reply_enabled = bool(data["auto_reply_enabled"])
    if "trusted_senders" in data:
        s.trusted_senders = [x.strip().lower() for x in (data["trusted_senders"] or []) if x and x.strip()][:100]
    if "approved_reply_categories" in data:
        s.approved_reply_categories = [x.strip().lower() for x in (data["approved_reply_categories"] or []) if x and x.strip()][:20]
    if "ollama_enabled" in data:
        s.ollama_enabled = bool(data["ollama_enabled"])
    db.commit()
    db.refresh(s)

    emit_timeline_event(
        db,
        user_id=current_user.id,
        agent="AEGIS",
        event_type="POLICY_SETTINGS_UPDATED",
        severity="INFO",
        title="Agent policy controls updated",
        detail=(
            f"SENTINEL={'ON' if s.sentinel_enabled else 'OFF'} | "
            f"HERMES={'ON' if s.hermes_enabled else 'OFF'} | "
            f"Auto-reply={'ON' if s.auto_reply_enabled else 'OFF'} (AEGIS remains mandatory)"
        ),
    )
    return {
        "sentinel_enabled": s.sentinel_enabled,
        "hermes_enabled": s.hermes_enabled,
        "auto_reply_enabled": s.auto_reply_enabled,
        "trusted_senders": list(s.trusted_senders or []),
        "approved_reply_categories": list(s.approved_reply_categories or []),
        "ollama_enabled": s.ollama_enabled,
        "aegis_mandatory": True,
        "updated_at": _iso(s.updated_at),
    }


@router.get("/timeline")
def get_agent_timeline(
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[Dict[str, Any]]:
    rows = (
        db.query(AgentTimelineEvent)
        .filter(AgentTimelineEvent.user_id == current_user.id)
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
            "metadata": r.metadata_json or {},
            "created_at": _iso(r.created_at),
        }
        for r in rows
    ]


@router.get("/sentinel/reports")
def list_sentinel_reports(
    limit: int = Query(30, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[Dict[str, Any]]:
    rows = (
        db.query(SentinelReport)
        .filter(SentinelReport.user_id == current_user.id)
        .order_by(SentinelReport.analyzed_at.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id": r.id,
            "email_id": r.email_id,
            "investigation_id": r.investigation_id,
            "sender": r.sender,
            "subject": r.subject,
            "threat_category": r.threat_category,
            "risk_score": r.risk_score,
            "verdict": r.verdict,
            "uncertainty_note": r.uncertainty_note,
            "threat_explanation": r.threat_explanation,
            "detected_indicators": r.detected_indicators or [],
            "recommended_action": r.recommended_action,
            "audio_deepfake_results": r.audio_deepfake_results or [],
            "agent_status": r.agent_status,
            "source": r.source,
            "analyzed_at": _iso(r.analyzed_at),
        }
        for r in rows
    ]


@router.get("/hermes/drafts")
def list_hermes_drafts(
    limit: int = Query(40, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[Dict[str, Any]]:
    rows = (
        db.query(HermesDraft)
        .filter(HermesDraft.user_id == current_user.id)
        .order_by(HermesDraft.created_at.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id": d.id,
            "email_id": d.email_id,
            "investigation_id": d.investigation_id,
            "thread_id": d.thread_id,
            "sender": d.sender,
            "recipient": d.recipient,
            "subject": d.subject,
            "email_summary": d.email_summary,
            "category": d.category,
            "reply_needed": d.reply_needed,
            "skip_reason": d.skip_reason,
            "draft_body": d.edited_body or d.draft_body,
            "status": d.status,
            "aegis_decision": d.aegis_decision,
            "aegis_reason": d.aegis_reason,
            "model_engine": d.model_engine,
            "sent_message_id": d.sent_message_id,
            "sent_at": _iso(d.sent_at),
            "created_at": _iso(d.created_at),
        }
        for d in rows
    ]


@router.post("/hermes/search")
async def hermes_search_emails(
    req: HermesSearchRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    return await get_hermes_agent().search_emails(
        db=db,
        user_id=current_user.id,
        query=req.query,
        sender=req.sender,
        subject=req.subject,
        after_date=req.after_date,
        limit=req.limit,
    )


@router.post("/hermes/drafts/{draft_id}/approve")
async def approve_hermes_draft(
    draft_id: str,
    body: DraftApproveRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    try:
        return await get_hermes_agent().approve_and_send_draft(
            db=db,
            user_id=current_user.id,
            draft_id=draft_id,
            edited_body=body.edited_body,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/hermes/drafts/{draft_id}/reject")
def reject_hermes_draft(
    draft_id: str,
    body: DraftRejectRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    draft = db.query(HermesDraft).filter(HermesDraft.id == draft_id, HermesDraft.user_id == current_user.id).first()
    if not draft:
        raise HTTPException(status_code=404, detail="Draft not found")

    guardian = get_aegis_guardian()
    guardian.evaluate(
        db,
        AegisRequest(
            user_id=current_user.id,
            agent_identity="HERMES",
            requested_tool="send_email",
            tool_arguments={"recipient": draft.recipient, "subject": draft.subject, "body": draft.draft_body or ""},
            user_intent="Record human rejection of proposed reply",
            email_id=draft.email_id,
            human_approval_status="REJECTED",
        ),
    )
    draft.status = "REJECTED"
    draft.aegis_decision = "BLOCK"
    draft.aegis_reason = body.reason or "Rejected by user."
    db.commit()

    emit_timeline_event(
        db,
        user_id=current_user.id,
        agent="AEGIS",
        event_type="DRAFT_REJECTED",
        severity="INFO",
        title=f"Reply draft rejected for {draft.recipient}",
        detail=draft.aegis_reason,
    )
    return {"status": "REJECTED", "draft_id": draft.id}


@router.get("/audit-ledger")
def get_aegis_audit_ledger(
    limit: int = Query(50, ge=1, le=200),
    include_simulation: bool = Query(False),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    q = db.query(AegisAuditEvent).filter(AegisAuditEvent.user_id == current_user.id)
    if not include_simulation:
        q = q.filter(AegisAuditEvent.is_simulation == False)  # noqa: E712
    rows = q.order_by(AegisAuditEvent.created_at.desc()).limit(limit).all()
    return {
        "count": len(rows),
        "events": [
            {
                "id": r.id,
                "request_id": r.request_id,
                "agent_identity": r.agent_identity,
                "email_id": r.email_id,
                "requested_tool": r.requested_tool,
                "tool_args_redacted": r.tool_args_redacted,
                "security_decision": r.security_decision,
                "policy_violations": r.policy_violations,
                "approval_status": r.approval_status,
                "prompt_injection_detected": r.prompt_injection_detected,
                "execution_result": r.execution_result,
                "latency_ms": r.latency_ms,
                "evidence_hash": r.evidence_hash,
                "previous_hash": r.previous_hash,
                "is_simulation": r.is_simulation,
                "created_at": _iso(r.created_at),
            }
            for r in rows
        ],
    }


@router.post("/attack-lab/run")
def run_attack_lab_endpoint(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    return run_attack_simulation_lab(db=db, user_id=current_user.id)


@router.get("/attack-lab/latest")
def get_latest_attack_lab(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    row = (
        db.query(LabEvaluationRun)
        .filter(LabEvaluationRun.user_id == current_user.id)
        .order_by(LabEvaluationRun.created_at.desc())
        .first()
    )
    if not row:
        return {"has_run": False}
    return {
        "has_run": True,
        "run_id": row.id,
        "model_used": row.model_used,
        "summary": row.summary_json,
        "results": row.results_json,
        "grinch_log": row.grinch_log_json,
        "created_at": _iso(row.created_at),
    }

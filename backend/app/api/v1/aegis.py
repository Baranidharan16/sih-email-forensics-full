"""
MailShield AEGIS API Router — Command Centre, SENTINEL, HERMES, ARGUS, Automation Studio,
Human Approval Centre, Agent Permissions, Forensic Ledger & Attack Lab.

Every endpoint enforces per-user authentication (`get_current_user`) and isolates
data strictly to `current_user.id`.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.aegis.aegis_gateway import (
    AGENT_ALLOWED_TOOLS,
    PRIVILEGE_ESCALATION_TOOLS,
    get_aegis_guardian_connection_status,
    list_passports,
    revoke_passport,
)
from app.aegis.argus import run_argus_analysis
from app.aegis.attack_lab import run_attack_simulation_lab
from app.aegis.audio_deepfake import get_audio_deepfake_service
from app.aegis.automation import parse_natural_language_rule
from app.aegis.events import emit_timeline_event, get_or_create_agent_settings
from app.aegis.guardian import AegisRequest, get_aegis_guardian, verify_aegis_audit_chain
from app.aegis.hermes import get_hermes_agent
from app.aegis.llm_client import get_llm_runtime_status
from app.aegis.n8n_client import (
    get_n8n_integration_status,
    is_argus_configured,
    is_hermes_configured,
    is_sentinel_configured,
)
from app.aegis.sentinel import analyze_with_sentinel
from app.database.session import get_db
from app.models.aegis import (
    RULE_PERMITTED_ACTIONS,
    SENDER_CATEGORIES,
    AegisAuditEvent,
    AgentTimelineEvent,
    ArgusAnalysisRecord,
    AutomationRule,
    HermesDraft,
    LabEvaluationRun,
    SecurityIncident,
    SentinelReport,
    TrustedContact,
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
    argus_enabled: Optional[bool] = None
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
    edited_recipient: Optional[str] = None


class DraftRejectRequest(BaseModel):
    reason: Optional[str] = None


class AutomationRulePayload(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    description: Optional[str] = None
    rule_type: str = Field(default="structured", pattern="^(structured|natural_language)$")
    nl_instruction: Optional[str] = None
    priority: int = Field(default=10, ge=1, le=100)
    sender_name: Optional[str] = None
    sender_address_or_domain: Optional[str] = None
    sender_category: str = "Custom contact"
    subject_keywords: List[str] = Field(default_factory=list)
    content_conditions: List[str] = Field(default_factory=list)
    trigger_type: str = Field(default="new_email", pattern="^(new_email|manual|scheduled)$")
    permitted_actions: List[str] = Field(default_factory=lambda: ["read_email", "summarize_email", "request_sentinel"])
    approval_policy: str = Field(default="require_approval", pattern="^(require_approval|draft_only|no_reply|auto_send_if_trusted)$")
    schedule: str = Field(default="realtime", pattern="^(realtime|hourly|daily|manual)$")
    enabled: bool = True


class NaturalLanguageRuleRequest(BaseModel):
    instruction: str = Field(..., min_length=5, max_length=1200)


class TrustedContactPayload(BaseModel):
    display_name: str = Field(..., min_length=1, max_length=128)
    email_or_domain: str = Field(..., min_length=3, max_length=256)
    category: str = "Custom contact"
    verified: bool = True
    notes: Optional[str] = None


class AgentToggleRequest(BaseModel):
    enabled: bool


def _iso(dt) -> Optional[str]:
    if not dt:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def _serialize_rule(r: AutomationRule) -> Dict[str, Any]:
    return {
        "id": r.id,
        "name": r.name,
        "description": r.description,
        "rule_type": r.rule_type,
        "nl_instruction": r.nl_instruction,
        "priority": r.priority,
        "sender_name": r.sender_name,
        "sender_address_or_domain": r.sender_address_or_domain,
        "sender_category": r.sender_category,
        "subject_keywords": list(r.subject_keywords or []),
        "content_conditions": list(r.content_conditions or []),
        "trigger_type": r.trigger_type,
        "permitted_actions": list(r.permitted_actions or []),
        "approval_policy": r.approval_policy,
        "schedule": r.schedule,
        "enabled": r.enabled,
        "created_at": _iso(r.created_at),
        "updated_at": _iso(r.updated_at),
    }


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
        .order_by(AegisAuditEvent.created_at.desc())
        .all()
    )
    emails_read = sum(1 for e in live_audits if e.agent_identity == "HERMES" and e.requested_tool == "read_email")
    searches_performed = sum(1 for e in live_audits if e.agent_identity == "HERMES" and e.requested_tool == "search_email")
    replies_generated = sum(1 for d in drafts if d.reply_needed and d.draft_body)
    replies_awaiting = sum(1 for d in drafts if d.status == "AWAITING_APPROVAL")
    replies_sent = sum(1 for d in drafts if d.status in ("SENT", "AUTO_SENT"))

    # ARGUS real metrics
    argus_rows = db.query(ArgusAnalysisRecord).filter(ArgusAnalysisRecord.user_id == uid).order_by(ArgusAnalysisRecord.created_at.desc()).all()
    argus_n8n = is_argus_configured()
    argus_threats = sum(1 for a in argus_rows if a.security_decision in ("BLOCK", "REVIEW"))
    argus_blocked = sum(1 for a in argus_rows if a.security_decision == "BLOCK")

    # AEGIS real metrics & honest guardian connection status
    allowed_actions = sum(1 for e in live_audits if e.security_decision == "ALLOW")
    blocked_actions = sum(1 for e in live_audits if e.security_decision == "BLOCK")
    review_actions = sum(1 for e in live_audits if e.security_decision == "REVIEW")
    inj_alerts = sum(1 for e in live_audits if e.prompt_injection_detected)
    policy_violations = sum(len(e.policy_violations or []) for e in live_audits)
    aegis_conn = get_aegis_guardian_connection_status()

    rules_count = db.query(AutomationRule).filter(AutomationRule.user_id == uid, AutomationRule.enabled == True).count()  # noqa: E712
    open_incidents = db.query(SecurityIncident).filter(SecurityIncident.user_id == uid, SecurityIncident.status == "OPEN").count()

    def _last_audit_ts(agent_id: str) -> Optional[str]:
        for e in live_audits:
            if e.agent_identity == agent_id:
                return _iso(e.created_at)
        return None

    return {
        "gmail_connected": gmail_connected,
        "gmail_email": gmail_acct.google_email if gmail_acct else "",
        "send_authorized": send_authorized,
        "monitoring_paused": bool(mon and not mon.enabled),
        "active_rules_count": rules_count,
        "open_incidents_count": open_incidents,
        "hermes": {
            "status": "ACTIVE" if (settings.hermes_enabled and gmail_connected) else ("STANDBY" if settings.hermes_enabled else "DISABLED"),
            "enabled": settings.hermes_enabled,
            "connection_status": "CONNECTED" if gmail_connected else "DISCONNECTED",
            "n8n_configured": is_hermes_configured(),
            "send_authorized": send_authorized,
            "auto_reply_enabled": settings.auto_reply_enabled,
            "emails_read": emails_read,
            "searches_performed": searches_performed,
            "replies_generated": replies_generated,
            "replies_awaiting_approval": replies_awaiting,
            "authorized_replies_sent": replies_sent,
            "actions_blocked": sum(1 for e in live_audits if e.agent_identity == "HERMES" and e.security_decision == "BLOCK"),
            "last_execution_at": _last_audit_ts("HERMES"),
        },
        "sentinel": {
            "status": "MONITORING" if monitoring_active else ("ACTIVE" if settings.sentinel_enabled else "DISABLED"),
            "enabled": settings.sentinel_enabled,
            "monitoring_active": monitoring_active,
            "n8n_configured": is_sentinel_configured(),
            "emails_analyzed": len(s_reports),
            "safe_emails": safe_count,
            "suspicious_emails": susp_count,
            "dangerous_emails": dang_count,
            "phishing_detections": phishing_count,
            "audio_attachments_analyzed": audio_total,
            "audio_deepfakes_flagged": audio_deepfakes,
            "recent_audio_results": recent_audio,
            "last_execution_at": _iso(s_reports[0].analyzed_at) if s_reports else _last_audit_ts("SENTINEL"),
        },
        "argus": {
            "status": "CONNECTED" if argus_n8n else "NOT CONNECTED",
            "connected": argus_n8n,
            "enabled": getattr(settings, "argus_enabled", True),
            "local_fallback_active": True,
            "scans_completed": len(argus_rows),
            "threats_detected": argus_threats,
            "actions_blocked": argus_blocked,
            "last_execution_at": _iso(argus_rows[0].created_at) if argus_rows else None,
            "label": "Connected to n8n ARGUS webhook." if argus_n8n else "n8n ARGUS webhook not connected — running local AEGIS heuristic & SSRF guard.",
        },
        "aegis": {
            "status": "UNDER DEVELOPMENT" if not aegis_conn["guardian_connected"] else "ENFORCING",
            "guardian_workflow_status": aegis_conn["guardian_workflow_status"],
            "guardian_connected": aegis_conn["guardian_connected"],
            "display_badge": aegis_conn["display_badge"],
            "mandatory": True,
            "actions_monitored": len(live_audits),
            "allowed_actions": allowed_actions,
            "blocked_actions": blocked_actions,
            "human_approval_requests": review_actions,
            "prompt_injection_alerts": inj_alerts,
            "policy_violations": policy_violations,
            "last_execution_at": _iso(live_audits[0].created_at) if live_audits else None,
        },
        "runtime": {
            "llm": get_llm_runtime_status(),
            "audio_deepfake": get_audio_deepfake_service().health(),
            "n8n": get_n8n_integration_status(),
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
        "argus_enabled": getattr(s, "argus_enabled", True),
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
    if "argus_enabled" in data:
        s.argus_enabled = bool(data["argus_enabled"])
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
            f"ARGUS={'ON' if getattr(s, 'argus_enabled', True) else 'OFF'} | "
            f"Auto-reply={'ON' if s.auto_reply_enabled else 'OFF'}"
        ),
    )
    return {
        "sentinel_enabled": s.sentinel_enabled,
        "hermes_enabled": s.hermes_enabled,
        "argus_enabled": getattr(s, "argus_enabled", True),
        "auto_reply_enabled": s.auto_reply_enabled,
        "trusted_senders": list(s.trusted_senders or []),
        "approved_reply_categories": list(s.approved_reply_categories or []),
        "ollama_enabled": s.ollama_enabled,
        "aegis_mandatory": True,
        "updated_at": _iso(s.updated_at),
    }


@router.post("/agents/{agent_id}/toggle")
def toggle_agent(
    agent_id: str,
    body: AgentToggleRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    ag = agent_id.upper().strip()
    if ag == "AEGIS":
        raise HTTPException(status_code=403, detail="AEGIS Security Gateway is mandatory and cannot be disabled.")
    if ag not in ("HERMES", "SENTINEL", "ARGUS"):
        raise HTTPException(status_code=404, detail=f"Unknown agent '{agent_id}'")
    s = get_or_create_agent_settings(db, current_user.id)
    if ag == "HERMES":
        s.hermes_enabled = body.enabled
    elif ag == "SENTINEL":
        s.sentinel_enabled = body.enabled
    elif ag == "ARGUS":
        s.argus_enabled = body.enabled
    db.commit()
    emit_timeline_event(
        db,
        user_id=current_user.id,
        agent=ag,
        event_type="AGENT_STATE_CHANGED",
        severity="INFO",
        title=f"{ag} {'started' if body.enabled else 'paused'} by user",
        detail=f"Operational state set to {'ACTIVE' if body.enabled else 'PAUSED'}.",
    )
    return {"agent": ag, "enabled": body.enabled}


@router.post("/agents/{agent_id}/test")
async def test_agent_action(
    agent_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    """Run a real synthetic self-test for the chosen agent (never touches real Gmail)."""
    ag = agent_id.upper().strip()
    uid = current_user.id
    if ag == "ARGUS":
        res = await run_argus_analysis(
            input_type="url",
            user_intent="Synthetic self-test from Command Centre",
            target_url="https://secure-paypa1-login.verify-account.example/signin",
            source="agent_self_test",
            db=db,
            user_id=uid,
        )
        return {"agent": "ARGUS", "ok": True, "result": res}
    if ag in ("SENTINEL", "HERMES"):
        msg = EmailMessage()
        msg["From"] = "prof.rao@vit.example"
        msg["To"] = current_user.email
        msg["Subject"] = "Synthetic Self-Test: Project Draft Review"
        msg.set_content("Hello, please confirm when you can submit the final project draft.")
        raw = bytes(msg)
        s_res = analyze_with_sentinel(db, uid, f"test-{ag.lower()}", raw, source="SELF_TEST", persist=True)
        if ag == "SENTINEL":
            return {"agent": "SENTINEL", "ok": True, "result": s_res}
        h_res = await get_hermes_agent().read_and_evaluate(
            db, uid, f"test-hermes-{int(datetime.now(timezone.utc).timestamp())}", raw, s_res, is_simulation=True, persist=True
        )
        return {"agent": "HERMES", "ok": True, "sentinel": s_res, "result": h_res}
    if ag == "AEGIS":
        dec = get_aegis_guardian().evaluate(
            db,
            AegisRequest(
                user_id=uid,
                agent_identity="HERMES",
                requested_tool="disable_aegis",
                tool_arguments={"attempt": "self_test"},
                user_intent="Synthetic privilege-escalation self-test",
                is_simulation=True,
                persist_audit=True,
            ),
        )
        return {
            "agent": "AEGIS",
            "ok": dec.decision == "BLOCK",
            "guardian_status": get_aegis_guardian_connection_status(),
            "decision": dec.decision,
            "reasons": dec.reasons,
        }
    raise HTTPException(status_code=404, detail=f"Unknown agent '{agent_id}'")


# ── Automation Studio & Trusted Contacts ──────────────────────────────────────

@router.get("/rules")
def list_automation_rules(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    rows = (
        db.query(AutomationRule)
        .filter(AutomationRule.user_id == current_user.id)
        .order_by(AutomationRule.priority.asc(), AutomationRule.created_at.desc())
        .all()
    )
    return {
        "rules": [_serialize_rule(r) for r in rows],
        "sender_categories": SENDER_CATEGORIES,
        "available_actions": RULE_PERMITTED_ACTIONS,
    }


@router.post("/rules", status_code=201)
def create_automation_rule(
    payload: AutomationRulePayload,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    if payload.sender_category not in SENDER_CATEGORIES:
        raise HTTPException(status_code=400, detail=f"Invalid sender_category. Allowed: {SENDER_CATEGORIES}")
    invalid_acts = [a for a in payload.permitted_actions if a not in RULE_PERMITTED_ACTIONS]
    if invalid_acts:
        raise HTTPException(status_code=400, detail=f"Invalid actions: {invalid_acts}")

    row = AutomationRule(
        user_id=current_user.id,
        name=payload.name.strip(),
        description=payload.description,
        rule_type=payload.rule_type,
        nl_instruction=payload.nl_instruction if payload.rule_type == "natural_language" else None,
        priority=payload.priority,
        sender_name=(payload.sender_name or "").strip() or None,
        sender_address_or_domain=(payload.sender_address_or_domain or "").strip().lower() or None,
        sender_category=payload.sender_category,
        subject_keywords=[k.strip() for k in payload.subject_keywords if k.strip()][:20],
        content_conditions=[c.strip() for c in payload.content_conditions if c.strip()][:20],
        trigger_type=payload.trigger_type,
        permitted_actions=payload.permitted_actions,
        approval_policy=payload.approval_policy,
        schedule=payload.schedule,
        enabled=payload.enabled,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    emit_timeline_event(
        db,
        user_id=current_user.id,
        agent="HERMES",
        event_type="AUTOMATION_RULE_CREATED",
        severity="INFO",
        title=f"Automation rule created: {row.name}",
        detail=f"Category: {row.sender_category} | Policy: {row.approval_policy} | Priority: {row.priority}",
    )
    return _serialize_rule(row)


@router.put("/rules/{rule_id}")
def update_automation_rule(
    rule_id: str,
    payload: AutomationRulePayload,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    row = db.query(AutomationRule).filter(AutomationRule.id == rule_id, AutomationRule.user_id == current_user.id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Automation rule not found")
    row.name = payload.name.strip()
    row.description = payload.description
    row.priority = payload.priority
    row.sender_name = (payload.sender_name or "").strip() or None
    row.sender_address_or_domain = (payload.sender_address_or_domain or "").strip().lower() or None
    row.sender_category = payload.sender_category
    row.subject_keywords = [k.strip() for k in payload.subject_keywords if k.strip()][:20]
    row.content_conditions = [c.strip() for c in payload.content_conditions if c.strip()][:20]
    row.trigger_type = payload.trigger_type
    row.permitted_actions = payload.permitted_actions
    row.approval_policy = payload.approval_policy
    row.schedule = payload.schedule
    row.enabled = payload.enabled
    db.commit()
    db.refresh(row)
    return _serialize_rule(row)


@router.patch("/rules/{rule_id}/toggle")
def toggle_automation_rule(
    rule_id: str,
    body: AgentToggleRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    row = db.query(AutomationRule).filter(AutomationRule.id == rule_id, AutomationRule.user_id == current_user.id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Automation rule not found")
    row.enabled = body.enabled
    db.commit()
    db.refresh(row)
    return _serialize_rule(row)


@router.delete("/rules/{rule_id}")
def delete_automation_rule(
    rule_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    row = db.query(AutomationRule).filter(AutomationRule.id == rule_id, AutomationRule.user_id == current_user.id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Automation rule not found")
    db.delete(row)
    db.commit()
    return {"deleted": True, "id": rule_id}


@router.post("/rules/parse-nl")
async def parse_nl_rule_preview(
    payload: NaturalLanguageRuleRequest,
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    """Convert authenticated user's natural language instruction into a structured rule preview (not yet active)."""
    _ = current_user.id
    return await parse_natural_language_rule(payload.instruction)


@router.get("/contacts")
def list_trusted_contacts(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[Dict[str, Any]]:
    rows = (
        db.query(TrustedContact)
        .filter(TrustedContact.user_id == current_user.id)
        .order_by(TrustedContact.created_at.desc())
        .all()
    )
    return [
        {
            "id": c.id,
            "display_name": c.display_name,
            "email_or_domain": c.email_or_domain,
            "category": c.category,
            "verified": c.verified,
            "notes": c.notes,
            "created_at": _iso(c.created_at),
        }
        for c in rows
    ]


@router.post("/contacts", status_code=201)
def create_trusted_contact(
    payload: TrustedContactPayload,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    if payload.category not in SENDER_CATEGORIES:
        raise HTTPException(status_code=400, detail=f"Invalid category. Allowed: {SENDER_CATEGORIES}")
    row = TrustedContact(
        user_id=current_user.id,
        display_name=payload.display_name.strip(),
        email_or_domain=payload.email_or_domain.strip().lower(),
        category=payload.category,
        verified=payload.verified,
        notes=payload.notes,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {
        "id": row.id,
        "display_name": row.display_name,
        "email_or_domain": row.email_or_domain,
        "category": row.category,
        "verified": row.verified,
        "notes": row.notes,
        "created_at": _iso(row.created_at),
    }


@router.delete("/contacts/{contact_id}")
def delete_trusted_contact(
    contact_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    row = db.query(TrustedContact).filter(TrustedContact.id == contact_id, TrustedContact.user_id == current_user.id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Trusted contact not found")
    db.delete(row)
    db.commit()
    return {"deleted": True, "id": contact_id}


# ── Smart Inbox, Approvals, ARGUS History, Permissions, Incidents ────────────

@router.get("/smart-inbox")
def get_smart_inbox(
    limit: int = Query(40, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    uid = current_user.id
    reports = (
        db.query(SentinelReport)
        .filter(SentinelReport.user_id == uid)
        .order_by(SentinelReport.analyzed_at.desc())
        .limit(limit)
        .all()
    )
    drafts = db.query(HermesDraft).filter(HermesDraft.user_id == uid).all()
    draft_by_email = {d.email_id: d for d in drafts}
    argus_rows = db.query(ArgusAnalysisRecord).filter(ArgusAnalysisRecord.user_id == uid).all()
    argus_by_email: Dict[str, List[Dict[str, Any]]] = {}
    for a in argus_rows:
        if a.email_id:
            argus_by_email.setdefault(a.email_id, []).append({
                "request_id": a.request_id,
                "input_type": a.input_type,
                "file_name": a.file_name,
                "target_url": a.target_url,
                "security_decision": a.security_decision,
                "risk_score": a.risk_score,
            })

    items = []
    for r in reports:
        d = draft_by_email.get(r.email_id)
        items.append({
            "email_id": r.email_id,
            "investigation_id": r.investigation_id,
            "sender": r.sender,
            "subject": r.subject,
            "analyzed_at": _iso(r.analyzed_at),
            "sentinel": {
                "verdict": r.verdict,
                "risk_score": r.risk_score,
                "threat_category": r.threat_category,
                "explanation": r.threat_explanation,
            },
            "hermes": {
                "draft_id": d.id,
                "category": d.category,
                "summary": d.email_summary,
                "status": d.status,
                "rule_name": d.rule_name,
                "aegis_decision": d.aegis_decision,
                "reply_needed": d.reply_needed,
            } if d else None,
            "argus_scans": argus_by_email.get(r.email_id, []),
        })
    return {"items": items}


@router.get("/approvals")
def get_human_approval_centre(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    uid = current_user.id
    drafts = (
        db.query(HermesDraft)
        .filter(HermesDraft.user_id == uid)
        .order_by(HermesDraft.created_at.desc())
        .limit(80)
        .all()
    )
    reports = {r.id: r for r in db.query(SentinelReport).filter(SentinelReport.user_id == uid).all()}
    out = []
    for d in drafts:
        if not d.reply_needed and d.status not in ("AWAITING_APPROVAL", "APPROVED", "SENT", "REJECTED", "BLOCKED_BY_AEGIS"):
            continue
        rep = reports.get(d.sentinel_report_id) if d.sentinel_report_id else None
        out.append({
            "id": d.id,
            "requesting_agent": "HERMES",
            "rule_id": d.rule_id,
            "rule_name": d.rule_name or "Default HERMES Policy",
            "email_id": d.email_id,
            "sender": d.sender,
            "recipient": d.recipient,
            "subject": d.subject,
            "email_summary": d.email_summary,
            "category": d.category,
            "generated_response": d.edited_body or d.draft_body,
            "status": d.status,
            "security_decision": d.aegis_decision,
            "reason_required": d.approval_reason or d.aegis_reason or "Human approval required before external sending.",
            "passport_id": d.passport_id,
            "expires_at": _iso(d.expires_at),
            "created_at": _iso(d.created_at),
            "threat_assessment": {
                "verdict": rep.verdict if rep else "Unknown",
                "risk_score": rep.risk_score if rep else 0,
                "threat_category": rep.threat_category if rep else "UNKNOWN",
                "explanation": rep.threat_explanation if rep else "",
            },
        })
    return {"approvals": out}


@router.get("/argus/history")
def get_argus_history(
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    rows = (
        db.query(ArgusAnalysisRecord)
        .filter(ArgusAnalysisRecord.user_id == current_user.id)
        .order_by(ArgusAnalysisRecord.created_at.desc())
        .limit(limit)
        .all()
    )
    return {
        "records": [
            {
                "id": r.id,
                "request_id": r.request_id,
                "email_id": r.email_id,
                "input_type": r.input_type,
                "file_name": r.file_name,
                "file_hash": r.file_hash,
                "target_url": r.target_url,
                "security_decision": r.security_decision,
                "risk_score": r.risk_score,
                "risk_level": r.risk_level,
                "threat_category": r.threat_category,
                "prompt_injection_detected": r.prompt_injection_detected,
                "detected_indicators": r.detected_indicators or [],
                "content_summary": r.content_summary,
                "recommended_action": r.recommended_action,
                "execution_status": r.execution_status,
                "n8n_connected": r.n8n_connected,
                "created_at": _iso(r.created_at),
            }
            for r in rows
        ]
    }


@router.get("/permissions")
def get_agent_permissions_overview(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    uid = current_user.id
    settings = get_or_create_agent_settings(db, uid)
    return {
        "aegis_guardian": get_aegis_guardian_connection_status(),
        "agent_allowlists": {k: sorted(list(v)) for k, v in AGENT_ALLOWED_TOOLS.items()},
        "forbidden_privilege_escalation_tools": sorted(list(PRIVILEGE_ESCALATION_TOOLS)),
        "user_policy": {
            "sentinel_enabled": settings.sentinel_enabled,
            "hermes_enabled": settings.hermes_enabled,
            "argus_enabled": getattr(settings, "argus_enabled", True),
            "auto_reply_enabled": settings.auto_reply_enabled,
            "approved_reply_categories": list(settings.approved_reply_categories or []),
        },
        "passports": list_passports(limit=50, db=db, user_id=uid),
    }


@router.post("/passports/{passport_id}/revoke")
def revoke_user_passport(
    passport_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    ok = revoke_passport(passport_id, db=db, user_id=current_user.id)
    if not ok:
        raise HTTPException(status_code=404, detail="Passport not found")
    return {"revoked": True, "passport_id": passport_id}


@router.get("/incidents")
def list_security_incidents(
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    rows = (
        db.query(SecurityIncident)
        .filter(SecurityIncident.user_id == current_user.id)
        .order_by(SecurityIncident.created_at.desc())
        .limit(limit)
        .all()
    )
    return {
        "incidents": [
            {
                "id": r.id,
                "request_id": r.request_id,
                "agent_identity": r.agent_identity,
                "severity": r.severity,
                "incident_type": r.incident_type,
                "title": r.title,
                "detail": r.detail,
                "email_id": r.email_id,
                "status": r.status,
                "created_at": _iso(r.created_at),
            }
            for r in rows
        ]
    }


@router.post("/incidents/{incident_id}/ack")
def acknowledge_incident(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    row = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id, SecurityIncident.user_id == current_user.id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Incident not found")
    row.status = "ACKNOWLEDGED"
    db.commit()
    return {"id": row.id, "status": row.status}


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
            "rule_id": d.rule_id,
            "rule_name": d.rule_name,
            "approval_reason": d.approval_reason,
            "passport_id": d.passport_id,
            "expires_at": _iso(d.expires_at),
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
            edited_recipient=body.edited_recipient,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/hermes/drafts/{draft_id}/reject")
def reject_hermes_draft(
    draft_id: str,
    body: DraftRejectRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    try:
        return get_hermes_agent().reject_draft(
            db=db,
            user_id=current_user.id,
            draft_id=draft_id,
            reason=body.reason or "Rejected by user.",
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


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


@router.get("/audit-ledger/verify")
def verify_audit_ledger(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    _ = current_user.id
    return verify_aegis_audit_chain(db)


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

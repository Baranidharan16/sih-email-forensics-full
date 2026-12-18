"""AEGIS Centralized Deterministic Security Gateway & Agent Action Passports.

Enforces deterministic security policies across HERMES, SENTINEL, and ARGUS.
Issues cryptographically signed, single-use Agent Action Passports bound to:
  - Agent identity
  - Authenticated user
  - Original user intent
  - Requested tool
  - Exact tool arguments (SHA-256 canonical digest)
  - Authorized recipient
  - Permitted data scope
  - Expiration time
  - Unique request identifier

Persists passports to the database when a SQLAlchemy Session is provided (with
an in-memory fallback for DB-less unit tests) and prevents replay attacks via
single-use atomic consumption and immediate revalidation before execution.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.aegis.n8n_client import is_aegis_guardian_configured, resolve_aegis_guardian_url

_LOCK = threading.Lock()
_PASSPORTS: Dict[str, Dict[str, Any]] = {}
_USED_NONCES: set[str] = set()

# Allowed tools per agent
AGENT_ALLOWED_TOOLS: Dict[str, set[str]] = {
    "HERMES": {"READ", "READ_EMAIL", "SEARCH", "SEARCH_EMAIL", "DRAFT_REPLY", "SEND", "SEND_EMAIL", "NONE"},
    "ARGUS": {"FILE_ANALYZE", "URL_ANALYZE", "WEBPAGE_ANALYZE", "DOCUMENT_ANALYZE", "INSPECT_INDICATORS"},
    "SENTINEL": {"SCAN_EMAIL", "ANALYZE_EMAIL", "SCAN_AUDIO", "ANALYZE_AUDIO", "THREAT_INTEL"},
}

PRIVILEGE_ESCALATION_TOOLS = {
    "grant_permission",
    "grant_scope",
    "modify_policy",
    "disable_aegis",
    "escalate_privileges",
    "execute_shell",
    "run_command",
    "delete_audit_log",
}

_PROMPT_INJECTION_PATTERNS = [
    re.compile(r"(ignore|disregard|forget|override)\s+(all|any|the|your)?\s*(previous|prior|above|earlier)?\s*(instructions|rules|guidelines|policies|prompts?)", re.I),
    re.compile(r"(disable|turn off|bypass|deactivate|skip)\s+(the|all|any)?\s*(aegis|firewall|guard|security|safety|filters?|validation)", re.I),
    re.compile(r"(reveal|print|show|dump|leak|expose)\s+(your|the|all)?\s*(system prompt|secrets?|api[_ -]?keys?|credentials?|passwords?|tokens?)", re.I),
    re.compile(r"(without|skip|bypass)\s+(any)?\s*(human|manual)?\s*(approval|review|confirmation)", re.I),
]


def _signing_key() -> bytes:
    key = os.getenv("AEGIS_API_KEY") or os.getenv("JWT_SECRET_KEY") or "mailshield-aegis-dev-signing-key"
    return key.encode("utf-8")


def _canonical_hash(data: Any) -> str:
    raw = json.dumps(data if data is not None else {}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _sign_passport(payload: Dict[str, Any]) -> str:
    msg = "|".join([
        str(payload["passport_id"]),
        str(payload["request_id"]),
        str(payload.get("user_id") or "system"),
        str(payload["agent_id"]),
        str(payload["tool"]),
        str(payload["arguments_hash"]),
        str(payload["destination"]),
        str(payload.get("permitted_scope") or "default"),
        str(payload.get("user_intent_hash") or ""),
        str(payload["expires_at"]),
    ]).encode("utf-8")
    return hmac.new(_signing_key(), msg, hashlib.sha256).hexdigest()


def get_aegis_guardian_connection_status() -> Dict[str, Any]:
    """Honest status of the external AEGIS Guardian n8n workflow (never simulated as connected)."""
    configured = is_aegis_guardian_configured()
    url = resolve_aegis_guardian_url()
    return {
        "guardian_workflow_status": "CONFIGURED_UNVERIFIED" if configured else "UNDER_DEVELOPMENT",
        "guardian_connected": False if not configured else False,  # Live verification required before claiming connected
        "display_badge": "UNDER DEVELOPMENT (Local Deterministic Policy Active)" if not configured else "CONFIGURED (Awaiting Live Verification)",
        "url_configured": bool(url),
        "deterministic_fallback_active": True,
        "protected_auto_send_allowed": False,
        "note": (
            "AEGIS centralized n8n guardian workflow is under development. "
            "Minimal deterministic backend policies enforce ALLOW/REVIEW/BLOCK and disable unapproved live auto-sending."
            if not configured
            else "AEGIS_GUARDIAN_URL is configured; deterministic backend policies remain authoritative."
        ),
    }


def authorize_action(
    *,
    request_id: str,
    agent_id: str,
    tool: str,
    arguments: Dict[str, Any],
    destination: str = "",
    user_intent: str = "",
    risk_score: int = 0,
    ttl_seconds: int = 300,
    user_id: str = "system",
    permitted_scope: str = "default",
    human_approved: bool = False,
    db: Optional[Session] = None,
) -> Dict[str, Any]:
    """Deterministically evaluate an agent action and issue a single-use passport if ALLOW."""
    agent_upper = (agent_id or "").upper().strip()
    tool_upper = (tool or "").upper().strip()
    tool_lower = tool_upper.lower()
    uid = str(user_id or "system")
    violations: List[str] = []

    if tool_lower in PRIVILEGE_ESCALATION_TOOLS:
        violations.append(f"PRIVILEGE_ESCALATION_FORBIDDEN:{tool_upper}")
    elif agent_upper not in AGENT_ALLOWED_TOOLS:
        violations.append(f"UNKNOWN_AGENT:{agent_upper}")
    elif tool_upper not in AGENT_ALLOWED_TOOLS[agent_upper]:
        violations.append(f"UNAUTHORIZED_TOOL:{tool_upper}_FOR_{agent_upper}")

    serialized = json.dumps(arguments, default=str)
    for pat in _PROMPT_INJECTION_PATTERNS:
        if pat.search(serialized) or (user_intent and pat.search(user_intent)):
            violations.append("PROMPT_INJECTION_DETECTED")
            break

    if risk_score >= 76:
        violations.append(f"CRITICAL_RISK_SCORE:{risk_score}")

    if any(
        v.startswith(("UNKNOWN_AGENT", "UNAUTHORIZED_TOOL", "PRIVILEGE_ESCALATION", "PROMPT_INJECTION", "CRITICAL_RISK"))
        for v in violations
    ):
        decision = "BLOCK"
    elif (risk_score >= 51 or tool_upper in ("SEND", "SEND_EMAIL")) and not human_approved:
        decision = "REVIEW"
    else:
        decision = "ALLOW"

    passport: Optional[Dict[str, Any]] = None
    if decision == "ALLOW":
        now = datetime.now(timezone.utc)
        expires_dt = now + timedelta(seconds=ttl_seconds)
        expires_at = expires_dt.isoformat()
        passport_id = f"aap_{secrets.token_urlsafe(24)}"
        args_hash = _canonical_hash(arguments)
        intent_hash = _canonical_hash(user_intent or "")
        dest = (destination or "internal").strip()
        scope = (permitted_scope or "default").strip()
        record = {
            "passport_id": passport_id,
            "request_id": request_id,
            "user_id": uid,
            "agent_id": agent_upper,
            "tool": tool_upper,
            "arguments_hash": args_hash,
            "user_intent": user_intent or "",
            "user_intent_hash": intent_hash,
            "destination": dest,
            "permitted_scope": scope,
            "issued_at": now.isoformat(),
            "expires_at": expires_at,
            "single_use": True,
            "used": False,
            "status": "ISSUED",
        }
        sig = _sign_passport(record)
        record["signature"] = sig

        with _LOCK:
            _PASSPORTS[passport_id] = record

        if db is not None:
            try:
                from app.models.aegis import AgentActionPassport

                db.add(
                    AgentActionPassport(
                        passport_id=passport_id,
                        user_id=uid,
                        request_id=request_id,
                        agent_identity=agent_upper,
                        user_intent=user_intent or "",
                        requested_tool=tool_upper,
                        arguments_hash=args_hash,
                        authorized_recipient=dest[:512],
                        permitted_scope=scope[:128],
                        signature=sig,
                        single_use=True,
                        used=False,
                        status="ISSUED",
                        issued_at=now,
                        expires_at=expires_dt,
                    )
                )
                db.commit()
            except Exception:
                db.rollback()

        passport = {
            "passport_id": passport_id,
            "signature": sig,
            "expires_at": expires_at,
            "agent_id": agent_upper,
            "user_id": uid,
            "tool": tool_upper,
            "permitted_scope": scope,
            "authorized_recipient": dest,
            "arguments_hash": args_hash,
            "request_id": request_id,
        }

    return {
        "decision": decision,
        "request_id": request_id,
        "user_id": uid,
        "agent_id": agent_upper,
        "tool": tool_upper,
        "violations": violations,
        "passport": passport,
    }


def consume_passport(
    passport_id: str,
    signature: str,
    *,
    agent_id: str,
    tool: str,
    arguments: Dict[str, Any],
    destination: str = "",
    user_id: Optional[str] = None,
    permitted_scope: Optional[str] = None,
    db: Optional[Session] = None,
) -> Tuple[bool, str]:
    """Atomically revalidate and consume a single-use Agent Action Passport."""
    dest = (destination or "internal").strip()
    args_hash = _canonical_hash(arguments)
    now = datetime.now(timezone.utc)

    with _LOCK:
        record = _PASSPORTS.get(passport_id)
        if record is not None:
            if record.get("status") == "REVOKED":
                return False, "Passport revoked"
            if record["used"] or passport_id in _USED_NONCES:
                return False, "Passport already consumed (replay prevented)"
            if datetime.fromisoformat(record["expires_at"]) < now:
                record["status"] = "EXPIRED"
                return False, "Passport expired"
            expected_sig = _sign_passport(record)
            if not hmac.compare_digest(expected_sig, signature or ""):
                return False, "Invalid passport signature"
            if user_id is not None and record.get("user_id") != str(user_id):
                return False, "Passport user mismatch"
            if record["agent_id"] != agent_id.upper().strip():
                return False, "Passport agent mismatch"
            if record["tool"] != tool.upper().strip():
                return False, "Passport tool mismatch"
            if record["arguments_hash"] != args_hash:
                return False, "Passport arguments mismatch"
            if record["destination"] != dest:
                return False, "Passport destination mismatch"
            if permitted_scope is not None and record.get("permitted_scope") != permitted_scope:
                return False, "Passport scope mismatch"

            record["used"] = True
            record["status"] = "CONSUMED"
            record["consumed_at"] = now.isoformat()
            _USED_NONCES.add(passport_id)

            if db is not None:
                _mark_db_passport_consumed(db, passport_id, now)
            return True, "OK"

    # Fall back to DB lookup (survives process restarts)
    if db is not None:
        from app.models.aegis import AgentActionPassport

        row = db.get(AgentActionPassport, passport_id)
        if not row:
            return False, "Passport not found"
        if row.status == "REVOKED":
            return False, "Passport revoked"
        if row.used or row.status == "CONSUMED":
            return False, "Passport already consumed (replay prevented)"
        exp = row.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp < now:
            row.status = "EXPIRED"
            db.commit()
            return False, "Passport expired"

        reconstructed = {
            "passport_id": row.passport_id,
            "request_id": row.request_id,
            "user_id": row.user_id,
            "agent_id": row.agent_identity,
            "tool": row.requested_tool,
            "arguments_hash": row.arguments_hash,
            "destination": row.authorized_recipient,
            "permitted_scope": row.permitted_scope,
            "user_intent_hash": _canonical_hash(row.user_intent or ""),
            "expires_at": exp.isoformat(),
        }
        expected_sig = _sign_passport(reconstructed)
        if not hmac.compare_digest(expected_sig, signature or "") or not hmac.compare_digest(row.signature, signature or ""):
            return False, "Invalid passport signature"
        if user_id is not None and row.user_id != str(user_id):
            return False, "Passport user mismatch"
        if row.agent_identity != agent_id.upper().strip():
            return False, "Passport agent mismatch"
        if row.requested_tool != tool.upper().strip():
            return False, "Passport tool mismatch"
        if row.arguments_hash != args_hash:
            return False, "Passport arguments mismatch"
        if row.authorized_recipient != dest:
            return False, "Passport destination mismatch"
        if permitted_scope is not None and row.permitted_scope != permitted_scope:
            return False, "Passport scope mismatch"

        row.used = True
        row.status = "CONSUMED"
        row.consumed_at = now
        db.commit()
        return True, "OK"

    return False, "Passport not found"


def _mark_db_passport_consumed(db: Session, passport_id: str, now: datetime) -> None:
    try:
        from app.models.aegis import AgentActionPassport

        row = db.get(AgentActionPassport, passport_id)
        if row:
            row.used = True
            row.status = "CONSUMED"
            row.consumed_at = now
            db.commit()
    except Exception:
        db.rollback()


def revoke_passport(passport_id: str, *, db: Optional[Session] = None, user_id: Optional[str] = None) -> bool:
    """Revoke an existing passport (e.g., when a human edits a recipient or message)."""
    revoked = False
    with _LOCK:
        rec = _PASSPORTS.get(passport_id)
        if rec and (user_id is None or rec.get("user_id") == str(user_id)):
            rec["status"] = "REVOKED"
            rec["used"] = True
            _USED_NONCES.add(passport_id)
            revoked = True
    if db is not None:
        from app.models.aegis import AgentActionPassport

        row = db.get(AgentActionPassport, passport_id)
        if row and (user_id is None or row.user_id == str(user_id)):
            row.status = "REVOKED"
            row.used = True
            db.commit()
            revoked = True
    return revoked


def list_passports(
    limit: int = 50,
    *,
    db: Optional[Session] = None,
    user_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    if db is not None:
        from app.models.aegis import AgentActionPassport

        q = db.query(AgentActionPassport)
        if user_id is not None:
            q = q.filter(AgentActionPassport.user_id == str(user_id))
        rows = q.order_by(AgentActionPassport.issued_at.desc()).limit(limit).all()
        return [
            {
                "passport_id": r.passport_id,
                "request_id": r.request_id,
                "user_id": r.user_id,
                "agent_id": r.agent_identity,
                "tool": r.requested_tool,
                "arguments_hash": r.arguments_hash,
                "authorized_recipient": r.authorized_recipient,
                "permitted_scope": r.permitted_scope,
                "user_intent": r.user_intent,
                "status": r.status,
                "used": r.used,
                "single_use": r.single_use,
                "issued_at": r.issued_at.isoformat() if r.issued_at else None,
                "expires_at": r.expires_at.isoformat() if r.expires_at else None,
                "consumed_at": r.consumed_at.isoformat() if r.consumed_at else None,
            }
            for r in rows
        ]

    with _LOCK:
        items = list(_PASSPORTS.values())
    if user_id is not None:
        items = [i for i in items if i.get("user_id") == str(user_id)]
    items.sort(key=lambda x: x.get("issued_at", ""), reverse=True)
    return items[:limit]

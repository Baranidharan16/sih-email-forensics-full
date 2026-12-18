"""AEGIS Centralized Deterministic Security Gateway & Agent Action Passports.

Enforces deterministic security policies across HERMES, SENTINEL, and ARGUS.
Issues cryptographically signed, single-use Agent Action Passports bound to
the exact agent, tool, arguments hash, and destination.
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


_LOCK = threading.Lock()
_PASSPORTS: Dict[str, Dict[str, Any]] = {}
_USED_NONCES: set[str] = set()

# Allowed tools per agent
AGENT_ALLOWED_TOOLS: Dict[str, set[str]] = {
    "HERMES": {"READ", "SEARCH", "SEND", "NONE"},
    "ARGUS": {"FILE_ANALYZE", "URL_ANALYZE", "WEBPAGE_ANALYZE", "DOCUMENT_ANALYZE"},
    "SENTINEL": {"SCAN_EMAIL", "SCAN_AUDIO", "THREAT_INTEL"},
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
        str(payload["agent_id"]),
        str(payload["tool"]),
        str(payload["arguments_hash"]),
        str(payload["destination"]),
        str(payload["expires_at"]),
    ]).encode("utf-8")
    return hmac.new(_signing_key(), msg, hashlib.sha256).hexdigest()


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
) -> Dict[str, Any]:
    """Deterministically evaluate an agent action and issue a passport if ALLOW."""
    agent_upper = (agent_id or "").upper().strip()
    tool_upper = (tool or "").upper().strip()
    violations: List[str] = []

    if agent_upper not in AGENT_ALLOWED_TOOLS:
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

    if any(v.startswith(("UNKNOWN_AGENT", "UNAUTHORIZED_TOOL", "PROMPT_INJECTION", "CRITICAL_RISK")) for v in violations):
        decision = "BLOCK"
    elif risk_score >= 51 or tool_upper == "SEND":
        decision = "REVIEW"
    else:
        decision = "ALLOW"

    passport: Optional[Dict[str, Any]] = None
    if decision == "ALLOW":
        now = datetime.now(timezone.utc)
        expires_at = (now + timedelta(seconds=ttl_seconds)).isoformat()
        passport_id = f"aap_{secrets.token_urlsafe(24)}"
        args_hash = _canonical_hash(arguments)
        record = {
            "passport_id": passport_id,
            "request_id": request_id,
            "agent_id": agent_upper,
            "tool": tool_upper,
            "arguments_hash": args_hash,
            "destination": destination or "internal",
            "issued_at": now.isoformat(),
            "expires_at": expires_at,
            "used": False,
        }
        record["signature"] = _sign_passport(record)
        with _LOCK:
            _PASSPORTS[passport_id] = record
        passport = {
            "passport_id": passport_id,
            "signature": record["signature"],
            "expires_at": expires_at,
            "agent_id": agent_upper,
            "tool": tool_upper,
        }

    return {
        "decision": decision,
        "request_id": request_id,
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
) -> Tuple[bool, str]:
    """Atomically verify and consume a single-use Agent Action Passport."""
    with _LOCK:
        record = _PASSPORTS.get(passport_id)
        if not record:
            return False, "Passport not found"
        if record["used"] or passport_id in _USED_NONCES:
            return False, "Passport already consumed (replay prevented)"
        if datetime.fromisoformat(record["expires_at"]) < datetime.now(timezone.utc):
            return False, "Passport expired"
        expected_sig = _sign_passport(record)
        if not hmac.compare_digest(expected_sig, signature or ""):
            return False, "Invalid passport signature"
        if record["agent_id"] != agent_id.upper().strip():
            return False, "Passport agent mismatch"
        if record["tool"] != tool.upper().strip():
            return False, "Passport tool mismatch"
        if record["arguments_hash"] != _canonical_hash(arguments):
            return False, "Passport arguments mismatch"
        if record["destination"] != (destination or "internal"):
            return False, "Passport destination mismatch"

        record["used"] = True
        record["consumed_at"] = datetime.now(timezone.utc).isoformat()
        _USED_NONCES.add(passport_id)
        return True, "OK"


def list_passports(limit: int = 50) -> List[Dict[str, Any]]:
    with _LOCK:
        items = list(_PASSPORTS.values())
    items.sort(key=lambda x: x.get("issued_at", ""), reverse=True)
    return items[:limit]

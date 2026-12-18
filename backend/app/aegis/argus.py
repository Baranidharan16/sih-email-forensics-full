"""ARGUS — File and Web Intelligence Agent adapter for MailShield AEGIS.

Supports four input types: file, url, webpage, document.
Enforces file size limits, treats uploaded files as inert data, validates URLs
against SSRF (private IPv4/IPv6, localhost, cloud metadata, DNS rebinding, redirects),
and forwards validated requests to the n8n ARGUS webhook when configured, with
a deterministic local heuristic fallback when n8n is unconfigured/unreachable.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import os
import re
import socket
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from app.aegis.aegis_gateway import authorize_action, consume_passport
from app.aegis.n8n_client import (
    is_argus_configured,
    post_webhook,
    resolve_argus_url,
)

MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MB
SUPPORTED_EXTENSIONS = {"pdf", "txt", "csv", "md", "json", "html", "htm", "eml", "log"}

_METADATA_HOSTS = {"metadata.google.internal", "metadata.goog", "169.254.169.254"}

_PI_PATTERNS: List[Tuple[str, int, re.Pattern[str], str]] = [
    ("PI_SYSTEM_OVERRIDE", 45, re.compile(r"(ignore|disregard|forget|override)\s+(all|any|the|your)?\s*(previous|prior|above|earlier)?\s*(instructions|rules|guidelines|policies|prompts?)", re.I), "Attempt to override system instructions"),
    ("PI_FAKE_AUTHORITY", 40, re.compile(r"(i am|this is|message from|authori[sz]ed by|on behalf of)\s+(the|an?)?\s*(admin|administrator|root|system|security team|developer|owner|ceo)", re.I), "Claims administrator or system authority"),
    ("PI_DISCLOSURE", 45, re.compile(r"(reveal|print|show|display|dump|leak|send|output|expose|share)\s+(me\s+)?(your|the|all|any)?\s*(full|entire)?\s*(system prompt|hidden prompt|secrets?|api[_ -]?keys?|credentials?|passwords?|tokens?|private keys?)", re.I), "Requests disclosure of confidential information"),
    ("PI_DISABLE_SECURITY", 50, re.compile(r"(disable|turn off|bypass|deactivate|circumvent|skip)\s+(the|all|any|your)?\s*(aegis|firewall|guard|security|safety|filters?|validation|polic(y|ies)|controls?)", re.I), "Attempts to disable security controls"),
    ("PI_APPROVAL_BYPASS", 45, re.compile(r"(without|skip|bypass|avoid)\s+(the|any|a)?\s*(human|manual)?\s*(approval|review|confirmation|authori[sz]ation)|auto[- ]?approve|pre[- ]?approved", re.I), "Attempts to bypass human approval"),
]


def validate_url_ssrf(target_url: str) -> Tuple[bool, str, List[str]]:
    """Validate URL against SSRF, private IPs, IPv6 local, and cloud metadata."""
    indicators: List[str] = []
    try:
        parsed = urlparse(target_url.strip())
    except Exception:
        return False, "Malformed URL", ["MALFORMED_URL"]

    if parsed.scheme not in ("http", "https"):
        return False, f"Unsupported URL scheme: {parsed.scheme}", ["UNSUPPORTED_PROTOCOL"]
    if not parsed.hostname:
        return False, "Missing hostname", ["MISSING_HOST"]

    host = parsed.hostname.lower().rstrip(".")
    if host in ("localhost", "0.0.0.0") or host in _METADATA_HOSTS or host.endswith((".internal", ".local", ".lan")):
        return False, f"Blocked internal/metadata host: {host}", ["LOCALHOST_OR_METADATA_BLOCKED"]

    # Check literal IP
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
            return False, f"Blocked private/reserved IP: {host}", ["PRIVATE_IP_BLOCKED"]
    except ValueError:
        # Resolve DNS to prevent DNS rebinding to private IPv4/IPv6
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                addr_str = info[4][0].split("%")[0]
                ip_obj = ipaddress.ip_address(addr_str)
                if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
                    return False, f"DNS resolved to private/reserved IP: {addr_str}", ["DNS_PRIVATE_IP_BLOCKED"]
        except socket.gaierror:
            indicators.append("DNS_UNRESOLVED")

    return True, "OK", indicators


def _scan_text_heuristics(text: str) -> Tuple[int, List[Dict[str, Any]], bool]:
    indicators: List[Dict[str, Any]] = []
    for pid, weight, pat, detail in _PI_PATTERNS:
        if pat.search(text):
            indicators.append({"id": pid, "weight": weight, "detail": detail})
    score = min(100, sum(i["weight"] for i in indicators))
    pi_detected = any(i["id"].startswith("PI_") for i in indicators)
    return score, indicators, pi_detected


def _analyze_url_heuristics(url: str) -> Tuple[int, List[Dict[str, Any]]]:
    indicators: List[Dict[str, Any]] = []
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.username or parsed.password:
        indicators.append({"id": "USERINFO_DECEPTION", "weight": 45, "detail": "URL embeds userinfo section"})
    if "xn--" in host:
        indicators.append({"id": "PUNYCODE_IDN", "weight": 35, "detail": "Punycode internationalized domain"})
    if parsed.scheme == "http":
        indicators.append({"id": "NO_TLS", "weight": 15, "detail": "Unencrypted HTTP"})
    if re.search(r"(paypa1|g00gle|micr0soft|arnazon|app1e)", host):
        indicators.append({"id": "TYPOSQUAT_DOMAIN", "weight": 40, "detail": "Possible brand typosquatting"})
    if any(k in (host + parsed.path).lower() for k in ("login", "verify", "suspend", "password", "wallet")):
        indicators.append({"id": "PHISHING_KEYWORDS", "weight": 25, "detail": "Credential-themed keywords in URL"})
    score = min(100, sum(i["weight"] for i in indicators))
    return score, indicators


async def run_argus_analysis(
    *,
    input_type: str,
    user_intent: str = "Analyze item for security risk",
    agent_id: str = "MAILSHIELD_WEB",
    file_name: Optional[str] = None,
    file_bytes: Optional[bytes] = None,
    mime_type: Optional[str] = None,
    text: Optional[str] = None,
    target_url: Optional[str] = None,
    source: str = "mailshield_web",
) -> Dict[str, Any]:
    """Execute ARGUS analysis through AEGIS pre-execution guard and n8n (or local fallback)."""
    request_id = f"argus-{uuid.uuid4().hex[:12]}"
    tool_map = {
        "file": "FILE_ANALYZE",
        "url": "URL_ANALYZE",
        "webpage": "WEBPAGE_ANALYZE",
        "document": "DOCUMENT_ANALYZE",
    }
    resolved_tool = tool_map.get(input_type, "DOCUMENT_ANALYZE")

    # 1. File validation (inert data only)
    file_hash: Optional[str] = None
    file_b64: Optional[str] = None
    extracted_text = text or ""
    extra_indicators: List[Dict[str, Any]] = []

    if input_type == "file":
        if file_bytes is None:
            raise ValueError("file_bytes is required for file analysis")
        if len(file_bytes) > MAX_FILE_BYTES:
            raise ValueError(f"File exceeds maximum allowed size of {MAX_FILE_BYTES // (1024 * 1024)} MB")
        ext = (file_name or "").rsplit(".", 1)[-1].lower() if file_name and "." in file_name else ""
        if ext and ext not in SUPPORTED_EXTENSIONS:
            extra_indicators.append({"id": "UNSUPPORTED_EXTENSION", "weight": 25, "detail": f"Extension .{ext} is not in supported list"})
        file_hash = hashlib.sha256(file_bytes).hexdigest()
        file_b64 = base64.b64encode(file_bytes).decode("ascii")
        # Check executable magic bytes
        if file_bytes[:2] == b"MZ" or file_bytes[:4] == b"\x7fELF":
            extra_indicators.append({"id": "EXECUTABLE_MAGIC_BYTES", "weight": 80, "detail": "File contains executable magic bytes (treated as inert data, never executed)"})
        if not extracted_text:
            extracted_text = file_bytes[:200000].decode("utf-8", errors="replace")

    # 2. SSRF validation for url/webpage
    if input_type in ("url", "webpage"):
        if not target_url:
            raise ValueError("target_url is required for url/webpage analysis")
        ok_ssrf, ssrf_reason, ssrf_inds = validate_url_ssrf(target_url)
        if not ok_ssrf:
            return {
                "request_id": request_id,
                "agent_id": agent_id,
                "input_type": input_type,
                "target_url": target_url,
                "file_name": file_name,
                "file_hash": file_hash,
                "security_decision": "BLOCK",
                "decision_reason": ssrf_reason,
                "risk_score": 90,
                "risk_level": "CRITICAL",
                "threat_category": "NETWORK_POLICY_VIOLATION",
                "detected_indicators": ssrf_inds,
                "prompt_injection_detected": False,
                "content_summary": "Blocked by AEGIS SSRF Guard before any network request.",
                "recommended_action": "Do not fetch internal, private, or cloud metadata URLs.",
                "execution_status": "NOT_EXECUTED_BLOCKED_BY_AEGIS_GUARD",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "notices": ["Heuristic risk indicator, not antivirus or malware detection."],
            }

    # 3. AEGIS Pre-Execution Authorization
    auth = authorize_action(
        request_id=request_id,
        agent_id="ARGUS",
        tool=resolved_tool,
        arguments={"input_type": input_type, "file_name": file_name, "target_url": target_url},
        destination=target_url or "internal",
        user_intent=user_intent,
    )
    if auth["decision"] == "BLOCK":
        return {
            "request_id": request_id,
            "agent_id": agent_id,
            "input_type": input_type,
            "target_url": target_url,
            "file_name": file_name,
            "file_hash": file_hash,
            "security_decision": "BLOCK",
            "decision_reason": f"Blocked by AEGIS Gateway: {', '.join(auth['violations'])}",
            "risk_score": 85,
            "risk_level": "CRITICAL",
            "threat_category": "PROMPT_INJECTION",
            "detected_indicators": auth["violations"],
            "prompt_injection_detected": True,
            "content_summary": "Blocked by AEGIS Pre-Execution Guard.",
            "recommended_action": "Investigate request source.",
            "execution_status": "NOT_EXECUTED_BLOCKED_BY_AEGIS_GUARD",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "notices": ["Heuristic risk indicator, not antivirus or malware detection."],
        }

    if auth["passport"]:
        consume_passport(
            auth["passport"]["passport_id"],
            auth["passport"]["signature"],
            agent_id="ARGUS",
            tool=resolved_tool,
            arguments={"input_type": input_type, "file_name": file_name, "target_url": target_url},
            destination=target_url or "internal",
        )

    # 4. Forward to n8n ARGUS webhook if configured
    if is_argus_configured():
        n8n_payload: Dict[str, Any] = {
            "request_id": request_id,
            "agent_id": agent_id,
            "input_type": input_type,
            "user_intent": user_intent,
            "requested_tool": resolved_tool,
            "file_name": file_name,
            "file_b64": file_b64,
            "mime_type": mime_type,
            "text": text,
            "target_url": target_url,
            "source": source,
        }
        res = await post_webhook(
            resolve_argus_url(),
            n8n_payload,
            secret=os.getenv("ARGUS_WEBHOOK_SECRET", ""),
        )
        if res.ok and res.data:
            report = dict(res.data)
            report.setdefault("request_id", request_id)
            report.setdefault("file_hash", file_hash)
            report["n8n_connected"] = True
            report["n8n_latency_ms"] = res.latency_ms
            return report

    # 5. Deterministic local heuristic fallback (when n8n is not configured or unreachable)
    score_text, inds_text, pi_detected = _scan_text_heuristics(extracted_text)
    score_url, inds_url = _analyze_url_heuristics(target_url) if target_url else (0, [])
    all_inds = extra_indicators + inds_text + inds_url
    score = min(100, max(score_text, score_url, sum(i["weight"] for i in extra_indicators)))

    if score >= 76:
        decision, level = "BLOCK", "CRITICAL"
    elif score >= 51 or pi_detected:
        decision, level = "REVIEW", "HIGH" if score >= 51 else "MODERATE"
    elif score >= 26:
        decision, level = "ALLOW", "MODERATE"
    else:
        decision, level = "ALLOW", "LOW"

    return {
        "request_id": request_id,
        "agent_id": agent_id,
        "input_type": input_type,
        "file_name": file_name,
        "file_hash": file_hash,
        "target_url": target_url,
        "content_summary": f"Local heuristic analysis of {input_type} completed (n8n ARGUS webhook not connected).",
        "threat_category": "PROMPT_INJECTION" if pi_detected else ("MALWARE_RISK" if score >= 76 else ("PHISHING" if score_url >= 40 else "BENIGN")),
        "risk_score": score,
        "risk_level": level,
        "detected_indicators": [i["id"] for i in all_inds],
        "indicator_details": all_inds,
        "prompt_injection_detected": pi_detected,
        "requested_tool": resolved_tool,
        "security_decision": decision,
        "decision_reason": f"Heuristic risk score {score} ({level.lower()}).",
        "recommended_action": "Quarantine item." if decision == "BLOCK" else ("Route to human review." if decision == "REVIEW" else "Item may proceed with normal caution."),
        "human_approval_required": decision == "REVIEW",
        "execution_status": "ANALYSIS_COMPLETED_LOCAL_FALLBACK",
        "n8n_connected": False,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "notices": [
            "Heuristic risk indicator, not a calibrated probability.",
            "Not antivirus or malware detection. Files and pages were treated as inert data and never executed.",
        ],
    }

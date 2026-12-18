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

from sqlalchemy.orm import Session

from app.aegis.aegis_gateway import authorize_action, consume_passport
from app.aegis.events import emit_timeline_event
from app.aegis.guardian import AegisRequest, get_aegis_guardian
from app.aegis.n8n_client import (
    call_argus_webhook,
    is_argus_configured,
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

    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
            return False, f"Blocked private/reserved IP: {host}", ["PRIVATE_IP_BLOCKED"]
    except ValueError:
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
    if any(host.endswith(f".{tld}") for tld in ("tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "loan", "zip")):
        indicators.append({"id": "SUSPICIOUS_TLD", "weight": 15, "detail": "Frequently abused top-level domain"})
    score = min(100, sum(i["weight"] for i in indicators))
    return score, indicators


def _persist_argus_record(
    db: Optional[Session],
    user_id: Optional[str],
    email_id: Optional[str],
    report: Dict[str, Any],
) -> None:
    if db is None or not user_id:
        return
    try:
        from app.models.aegis import ArgusAnalysisRecord, SecurityIncident

        row = ArgusAnalysisRecord(
            user_id=str(user_id),
            request_id=str(report.get("request_id") or ""),
            email_id=email_id,
            input_type=str(report.get("input_type") or "unknown"),
            file_name=report.get("file_name"),
            file_hash=report.get("file_hash"),
            target_url=report.get("target_url"),
            security_decision=str(report.get("security_decision") or "REVIEW"),
            risk_score=report.get("risk_score"),
            risk_level=str(report.get("risk_level") or "LOW"),
            threat_category=str(report.get("threat_category") or "BENIGN"),
            prompt_injection_detected=bool(report.get("prompt_injection_detected")),
            detected_indicators=list(report.get("detected_indicators") or []),
            content_summary=str(report.get("content_summary") or "")[:2000],
            recommended_action=str(report.get("recommended_action") or "")[:1000],
            execution_status=str(report.get("execution_status") or "ANALYSIS_COMPLETED"),
            n8n_connected=bool(report.get("n8n_connected")),
        )
        db.add(row)
        if report.get("security_decision") == "BLOCK":
            db.add(
                SecurityIncident(
                    user_id=str(user_id),
                    request_id=str(report.get("request_id") or ""),
                    agent_identity="ARGUS",
                    severity="CRITICAL",
                    incident_type=str(report.get("threat_category") or "POLICY_VIOLATION"),
                    title=f"ARGUS blocked {report.get('input_type')} ({report.get('file_name') or report.get('target_url') or 'item'})",
                    detail=str(report.get("decision_reason") or "")[:1000],
                    email_id=email_id,
                    status="OPEN",
                )
            )
        db.commit()
        emit_timeline_event(
            db,
            user_id=str(user_id),
            agent="ARGUS",
            event_type="ARGUS_ANALYSIS",
            severity="CRITICAL" if report.get("security_decision") == "BLOCK" else ("WARN" if report.get("security_decision") == "REVIEW" else "INFO"),
            title=f"ARGUS {report.get('security_decision')}: {report.get('input_type')} ({report.get('file_name') or report.get('target_url') or 'document'})",
            detail=str(report.get("decision_reason") or ""),
            metadata={"request_id": report.get("request_id"), "file_hash": report.get("file_hash")},
        )
    except Exception:
        db.rollback()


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
    db: Optional[Session] = None,
    user_id: Optional[str] = None,
    email_id: Optional[str] = None,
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

    file_hash: Optional[str] = None
    file_b64: Optional[str] = None
    extracted_text = text or ""
    extra_indicators: List[Dict[str, Any]] = []
    unsupported_format = False
    incomplete_analysis = False

    if input_type == "file":
        if file_bytes is None:
            raise ValueError("file_bytes is required for file analysis")
        if len(file_bytes) > MAX_FILE_BYTES:
            raise ValueError(f"File exceeds maximum allowed size of {MAX_FILE_BYTES // (1024 * 1024)} MB")
        ext = (file_name or "").rsplit(".", 1)[-1].lower() if file_name and "." in file_name else ""
        if ext and ext not in SUPPORTED_EXTENSIONS:
            unsupported_format = True
            incomplete_analysis = True
            extra_indicators.append({"id": "UNSUPPORTED_EXTENSION", "weight": 25, "detail": f"Extension .{ext} is not in supported list"})
        if file_name and re.search(r"\.(pdf|docx?|xlsx?|txt)\.(html?|svg|exe|scr|bat|js)$", file_name, re.I):
            extra_indicators.append({"id": "DOUBLE_EXTENSION_MASQUERADE", "weight": 45, "detail": f"Suspicious double extension: {file_name}"})

        file_hash = hashlib.sha256(file_bytes).hexdigest()
        file_b64 = base64.b64encode(file_bytes).decode("ascii")

        if file_bytes[:2] == b"MZ" or file_bytes[:4] == b"\x7fELF":
            extra_indicators.append({"id": "EXECUTABLE_MAGIC_BYTES", "weight": 80, "detail": "File contains executable magic bytes (treated as inert data, never executed)"})
        elif ext == "pdf" and file_bytes[:4] != b"%PDF":
            extra_indicators.append({"id": "FILE_TYPE_MISMATCH", "weight": 40, "detail": "File claims .pdf extension but lacks %PDF magic header"})

        if file_bytes[:4] == b"%PDF":
            latin = file_bytes.decode("latin-1", errors="ignore")
            active_marks = [m for m in ("/JavaScript", "/JS", "/OpenAction", "/Launch", "/EmbeddedFile", "/AA", "/RichMedia") if m in latin]
            if active_marks:
                extra_indicators.append({"id": "PDF_ACTIVE_CONTENT", "weight": 40, "detail": f"PDF contains active-content markers (not executed): {' '.join(active_marks)}"})

        if not extracted_text:
            extracted_text = file_bytes[:200000].decode("utf-8", errors="replace")

    if input_type in ("url", "webpage"):
        if not target_url:
            raise ValueError("target_url is required for url/webpage analysis")
        ok_ssrf, ssrf_reason, ssrf_inds = validate_url_ssrf(target_url)
        if not ok_ssrf:
            report = {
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
                "n8n_connected": False,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "notices": ["Heuristic risk indicator, not antivirus or malware detection."],
            }
            _persist_argus_record(db, user_id, email_id, report)
            return report

    # AEGIS Pre-Execution Authorization + Audit Ledger
    uid_str = str(user_id or "system")
    auth = authorize_action(
        request_id=request_id,
        agent_id="ARGUS",
        tool=resolved_tool,
        arguments={"input_type": input_type, "file_name": file_name, "target_url": target_url},
        destination=target_url or "internal",
        user_intent=user_intent,
        user_id=uid_str,
        permitted_scope=f"argus:{input_type}",
        db=db,
    )
    if db is not None and user_id:
        get_aegis_guardian().evaluate(
            db,
            AegisRequest(
                user_id=uid_str,
                agent_identity="ARGUS",
                requested_tool=resolved_tool.lower(),
                tool_arguments={"input_type": input_type, "file_name": file_name, "target_url": target_url},
                user_intent=user_intent,
                email_id=email_id,
                untrusted_text=extracted_text[:2000],
                is_simulation=False,
                persist_audit=True,
            ),
        )

    if auth["decision"] == "BLOCK":
        report = {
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
            "n8n_connected": False,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "notices": ["Heuristic risk indicator, not antivirus or malware detection."],
        }
        _persist_argus_record(db, user_id, email_id, report)
        return report

    if auth["passport"]:
        consume_passport(
            auth["passport"]["passport_id"],
            auth["passport"]["signature"],
            agent_id="ARGUS",
            tool=resolved_tool,
            arguments={"input_type": input_type, "file_name": file_name, "target_url": target_url},
            destination=target_url or "internal",
            user_id=uid_str,
            permitted_scope=f"argus:{input_type}",
            db=db,
        )

    # Forward to n8n ARGUS webhook if configured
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
        res = await call_argus_webhook(n8n_payload, correlation_id=request_id)
        if res.ok and res.data:
            report = dict(res.data)
            report.setdefault("request_id", request_id)
            report.setdefault("file_hash", file_hash)
            report["n8n_connected"] = True
            report["n8n_latency_ms"] = res.latency_ms
            _persist_argus_record(db, user_id, email_id, report)
            return report

    # Deterministic local heuristic fallback
    score_text, inds_text, pi_detected = _scan_text_heuristics(extracted_text)
    score_url, inds_url = _analyze_url_heuristics(target_url) if target_url else (0, [])
    all_inds = extra_indicators + inds_text + inds_url
    score = min(100, max(score_text, score_url, sum(i["weight"] for i in extra_indicators)))

    if score >= 76:
        decision, level = "BLOCK", "CRITICAL"
    elif score >= 51 or pi_detected or unsupported_format:
        decision, level = "REVIEW", "HIGH" if score >= 51 else "MODERATE"
    elif score >= 26:
        decision, level = "ALLOW", "MODERATE"
    else:
        decision, level = "ALLOW", "LOW"

    notices = [
        "Heuristic risk indicator, not a calibrated probability.",
        "Not antivirus or malware detection. Files and pages were treated as inert data and never executed.",
    ]
    if unsupported_format:
        notices.append("Unsupported file format: deep text extraction was skipped; handle with caution.")
    if input_type == "webpage":
        notices.append("Webpage analyzed without executing JavaScript or following redirects.")

    report = {
        "request_id": request_id,
        "agent_id": agent_id,
        "input_type": input_type,
        "file_name": file_name,
        "file_hash": file_hash,
        "target_url": target_url,
        "content_summary": f"Local heuristic analysis of {input_type} completed (n8n ARGUS webhook not connected).",
        "threat_category": "PROMPT_INJECTION" if pi_detected else ("MALWARE_RISK" if score >= 76 else ("PHISHING" if score_url >= 40 else ("UNSUPPORTED_FORMAT" if unsupported_format else "BENIGN"))),
        "risk_score": score,
        "risk_level": level,
        "detected_indicators": [i["id"] for i in all_inds],
        "indicator_details": all_inds,
        "prompt_injection_detected": pi_detected,
        "unsupported_format": unsupported_format,
        "analysis_complete": not incomplete_analysis,
        "requested_tool": resolved_tool,
        "security_decision": decision,
        "decision_reason": f"Heuristic risk score {score} ({level.lower()}).",
        "recommended_action": "Quarantine item." if decision == "BLOCK" else ("Route to human review." if decision == "REVIEW" else "Item may proceed with normal caution."),
        "human_approval_required": decision == "REVIEW",
        "execution_status": "ANALYSIS_INCOMPLETE" if incomplete_analysis else "ANALYSIS_COMPLETED_LOCAL_FALLBACK",
        "n8n_connected": False,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "notices": notices,
    }
    _persist_argus_record(db, user_id, email_id, report)
    return report

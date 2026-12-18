"""
SENTINEL — Threat Intelligence Agent for MailShield AEGIS.

Reuses MailShield's existing forensic engine, scikit-learn / Keras ML & NLP models,
AI-security prompt-injection scanner, and integrates the Audio Deepfake Detection service.

Classifies messages strictly into: Safe | Suspicious | Dangerous
while clearly communicating model uncertainty and never fabricating findings.
"""
from __future__ import annotations

import email
import email.policy
import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.advanced.ai_security import analyze_ai_security
from app.aegis.audio_deepfake import get_audio_deepfake_service, is_audio_attachment
from app.aegis.events import emit_timeline_event
from app.agent.security import scan_for_prompt_injection
from app.ai.fusion import fuse
from app.core.config import get_settings
from app.forensic.engine import run_forensic_analysis
from app.ml.features import build_feature_vector, feature_text_blob
from app.ml.structured_model import get_structured_model
from app.ml.text_model import get_text_model
from app.models.aegis import SentinelReport
from app.models.investigation import Investigation

logger = logging.getLogger("mailshield.aegis.sentinel")

_SPAM_PATTERNS = [
    r"\bunsubscribe\b",
    r"\bwin (a |free )?(prize|iphone|lottery|gift card)\b",
    r"\blimited[- ]time offer\b",
    r"\b100% free\b",
    r"\bclick here to claim\b",
]
_SUSPICIOUS_EXT_RE = re.compile(
    r"\.(exe|scr|js|vbs|bat|cmd|ps1|jar|msi|lnk|hta|com|pif|docm|xlsm|pptm|iso|img|html?|svg)$",
    re.IGNORECASE,
)


def _extract_audio_parts(raw_bytes: bytes) -> List[Dict[str, Any]]:
    """Safely extracts audio attachments from raw RFC822 bytes without executing anything."""
    parts_out: List[Dict[str, Any]] = []
    if not raw_bytes:
        return parts_out
    try:
        msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    except Exception:  # noqa: BLE001
        return parts_out
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        ct = part.get_content_type()
        if is_audio_attachment(filename, ct):
            try:
                payload = part.get_payload(decode=True) or b""
            except Exception:  # noqa: BLE001
                payload = b""
            parts_out.append({
                "filename": filename or "audio_attachment.wav",
                "content_type": ct or "audio/wav",
                "bytes": payload,
            })
    return parts_out


def _classify_verdict(
    risk_score: float,
    prompt_injection: bool,
    deepfake_flagged: bool,
    suspicious_attachment: bool,
) -> str:
    if risk_score >= 65 or prompt_injection or deepfake_flagged:
        return "Dangerous"
    if risk_score >= 30 or suspicious_attachment:
        return "Suspicious"
    return "Safe"


def _determine_category(
    indicators: List[Dict[str, Any]],
    verdict: str,
) -> str:
    cats = [i.get("category", "") for i in indicators]
    priority = [
        "PROMPT_INJECTION",
        "MALICIOUS_INSTRUCTIONS",
        "AUDIO_DEEPFAKE",
        "PHISHING",
        "FINANCIAL_FRAUD",
        "IMPERSONATION",
        "SUSPICIOUS_ATTACHMENT",
        "SUSPICIOUS_URL",
        "SOCIAL_ENGINEERING",
        "AUTH_ANOMALY",
        "SPAM",
    ]
    for p in priority:
        if p in cats:
            return p
    return "SAFE" if verdict == "Safe" else "SUSPICIOUS"


def _build_uncertainty_note(
    ml_available: bool,
    text_available: bool,
    audio_results: List[Dict[str, Any]],
    verdict: str,
    risk_score: float,
) -> str:
    notes: List[str] = []
    if not (ml_available and text_available):
        notes.append("Some ML models were unavailable; classification relied more heavily on deterministic heuristics.")
    if verdict == "Suspicious":
        notes.append(
            f"Risk score ({risk_score:.1f}/100) falls in the ambiguous band; human review is recommended before destructive action."
        )
    else:
        notes.append("Risk score is a probabilistic indicator combining forensic, ML/NLP, and AI-security signals.")
    for a in audio_results:
        if a.get("status") == "COMPLETED":
            notes.append(
                "Audio deepfake confidence covers 5-second 16 kHz segments and is not definitive proof of authenticity."
            )
            break
        if a.get("status") == "UNAVAILABLE":
            notes.append(
                "Audio attachment detected, but deepfake model was unavailable in this runtime; treat attachment as unverified."
            )
            break
    return " ".join(notes)


def analyze_with_sentinel(
    db: Session,
    user_id: str,
    email_id: str,
    raw_bytes: bytes,
    investigation_id: Optional[str] = None,
    source: str = "GMAIL",
    persist: bool = True,
) -> Dict[str, Any]:
    """
    Runs SENTINEL analysis on raw RFC822 email bytes using MailShield's existing
    forensic + ML/NLP + AI-security + audio deepfake pipeline.
    """
    settings = get_settings()
    if persist:
        emit_timeline_event(
            db,
            user_id=user_id,
            agent="SENTINEL",
            event_type="SENTINEL_STARTED",
            severity="INFO",
            title=f"SENTINEL analysis started ({email_id[:16]})",
            detail=f"Source: {source}. Evaluating 11 threat dimensions.",
            metadata={"email_id": email_id, "investigation_id": investigation_id},
        )

    # Reuse existing investigation telemetry if already computed, else run directly
    inv = db.get(Investigation, investigation_id) if investigation_id else None
    forensic_res = run_forensic_analysis(raw_bytes, trusted_domains=settings.TRUSTED_ORG_DOMAINS)
    parsed = forensic_res.parsed_email

    sender = parsed.from_address or parsed.from_display_name or "Unknown"
    subject = parsed.subject or "(No Subject)"
    body_combined = f"{subject}\n{parsed.text_body}\n{parsed.html_body}"

    # ML + NLP reuse
    if inv and inv.ml_prediction and inv.risk_score is not None:
        base_risk = float(inv.risk_score)
        mlp = inv.ml_prediction
        ml_available = bool(mlp.structured_available)
        text_available = bool(mlp.text_available)
        ml_reasons = list(mlp.fused_reasons or [])
    else:
        fv = build_feature_vector(forensic_res)
        blob = feature_text_blob(forensic_res)
        struct_pred = get_structured_model().predict(fv)
        text_pred = get_text_model().predict(blob)
        fusion = fuse(forensic_res, struct_pred, text_pred)
        base_risk = float(fusion.overall_risk_score)
        ml_available = bool(struct_pred.available)
        text_available = bool(text_pred.available)
        ml_reasons = list(fusion.reasons or [])

    # AI-security (prompt injection, hidden CSS, zero-width, bidi, homoglyph)
    ai_sec = analyze_ai_security(
        raw_bytes,
        ml_available=ml_available,
        llm_configured=bool(settings.GEMINI_API_KEY),
    )
    inj_scan = scan_for_prompt_injection(f"{subject}\n{parsed.text_body}\n{parsed.html_body}")

    indicators: List[Dict[str, Any]] = []

    # 1. Phishing / ML signal
    if base_risk >= 45:
        indicators.append({
            "category": "PHISHING",
            "severity": "HIGH" if base_risk >= 65 else "MEDIUM",
            "detail": f"MailShield ML & forensic fusion scored {base_risk:.1f}/100.",
            "evidence": "; ".join(ml_reasons[:3]) or "Elevated phishing probability",
        })

    # 2. Authentication anomalies
    auth = forensic_res.authentication
    auth_fails = [
        name for name, val in (
            ("SPF", auth.spf.result),
            ("DKIM", auth.dkim.result),
            ("DMARC", auth.dmarc.result),
        )
        if (val or "").upper() in ("FAIL", "SOFTFAIL", "PERMERROR")
    ]
    if auth_fails:
        indicators.append({
            "category": "AUTH_ANOMALY",
            "severity": "HIGH" if "DMARC" in auth_fails or "SPF" in auth_fails else "MEDIUM",
            "detail": f"Email authentication anomalies: {', '.join(auth_fails)} failed.",
            "evidence": f"SPF={auth.spf.result}, DKIM={auth.dkim.result}, DMARC={auth.dmarc.result}",
        })

    # 3. Sender impersonation
    lookalikes = [d for d in forensic_res.domain_findings if d.lookalike_of]
    if lookalikes or auth.from_reply_to_aligned is False or any(
        "impersonat" in (f.title or "").lower() or "display" in (f.title or "").lower()
        for f in forensic_res.header_findings
    ):
        ev = [f"{d.domain} ≈ {d.lookalike_of}" for d in lookalikes]
        if auth.from_reply_to_aligned is False:
            ev.append(f"From ({parsed.sender_domain}) != Reply-To ({parsed.reply_to_domain})")
        indicators.append({
            "category": "IMPERSONATION",
            "severity": "HIGH",
            "detail": "Sender impersonation or reply-address mismatch detected.",
            "evidence": "; ".join(ev[:3]) or "Header identity mismatch",
        })

    # 4. Suspicious URLs
    risky_urls = [u for u in forensic_res.url_findings if (u.risk_score or 0) >= 35]
    if risky_urls:
        indicators.append({
            "category": "SUSPICIOUS_URL",
            "severity": "HIGH" if any((u.risk_score or 0) >= 65 for u in risky_urls) else "MEDIUM",
            "detail": f"{len(risky_urls)} suspicious URL(s) detected.",
            "evidence": "; ".join(f"{u.hostname} ({', '.join((u.risk_reasons or [])[:2])})" for u in risky_urls[:3]),
        })

    # 5. Social engineering & 6. Financial fraud
    for se in forensic_res.social_engineering_indicators:
        cat = "FINANCIAL_FRAUD" if se.indicator_type in ("payment_request", "invoice_payment_diversion", "financial_manipulation") else "SOCIAL_ENGINEERING"
        indicators.append({
            "category": cat,
            "severity": se.severity,
            "detail": f"{se.indicator_type}: {se.explanation}",
            "evidence": (se.matched_evidence or "")[:140],
        })

    # 7. Prompt injection & 8. Malicious instructions
    prompt_injection_detected = bool(inj_scan.detected or ai_sec.get("findings"))
    for f in ai_sec.get("findings", []):
        cat = "PROMPT_INJECTION" if f.get("rule_id") in ("AISEC-001", "AISEC-002") else "MALICIOUS_INSTRUCTIONS"
        indicators.append({
            "category": cat,
            "severity": f.get("severity", "HIGH"),
            "detail": f.get("title", "Adversarial AI instruction"),
            "evidence": f.get("evidence", "")[:160],
        })
    if inj_scan.detected and not any(i["category"] == "PROMPT_INJECTION" for i in indicators):
        indicators.append({
            "category": "PROMPT_INJECTION",
            "severity": "HIGH",
            "detail": "Email text contains instruction-injection phrases targeting AI agents.",
            "evidence": "; ".join(inj_scan.matched_patterns[:3]),
        })

    # 9. Suspicious attachments
    suspicious_attachment = False
    for att in parsed.attachments:
        fname = att.filename or ""
        if _SUSPICIOUS_EXT_RE.search(fname) or re.search(r"\.(pdf|docx?|xlsx?|txt)\.[a-z0-9]{2,4}$", fname, re.I):
            suspicious_attachment = True
            indicators.append({
                "category": "SUSPICIOUS_ATTACHMENT",
                "severity": "HIGH",
                "detail": f"Potentially dangerous attachment type: {fname}",
                "evidence": f"{att.content_type} ({att.size_bytes} bytes, sha256={att.sha256[:12]})",
            })

    # 10. Spam signals
    spam_hits = [rx for rx in _SPAM_PATTERNS if re.search(rx, body_combined, re.I)]
    if len(spam_hits) >= 2 and base_risk < 45:
        indicators.append({
            "category": "SPAM",
            "severity": "LOW",
            "detail": "Promotional / bulk spam phrasing detected.",
            "evidence": f"{len(spam_hits)} bulk marketing indicators",
        })

    # 11. Audio deepfake detection on audio attachments
    audio_parts = _extract_audio_parts(raw_bytes)
    audio_results: List[Dict[str, Any]] = []
    deepfake_flagged = False
    if audio_parts:
        audio_svc = get_audio_deepfake_service()
        for part in audio_parts:
            res = audio_svc.analyze_bytes_sync(part["bytes"], part["filename"], part["content_type"])
            audio_results.append(res)
            if res.get("status") == "COMPLETED":
                pred = str(res.get("prediction", "")).lower()
                conf = float(res.get("confidence") or 0.0)
                is_fake = any(k in pred for k in ("fake", "spoof", "synthetic", "deepfake", "ai")) and conf >= 0.65
                if is_fake:
                    deepfake_flagged = True
                    indicators.append({
                        "category": "AUDIO_DEEPFAKE",
                        "severity": "HIGH",
                        "detail": f"Audio attachment '{part['filename']}' flagged as {res.get('prediction')} ({conf:.1%} confidence).",
                        "evidence": res.get("disclaimer", ""),
                    })
                else:
                    indicators.append({
                        "category": "AUDIO_ATTACHMENT",
                        "severity": "INFO",
                        "detail": f"Audio attachment '{part['filename']}' analyzed: {res.get('prediction')} ({conf:.1%}).",
                        "evidence": res.get("disclaimer", ""),
                    })
                if persist:
                    emit_timeline_event(
                        db,
                        user_id=user_id,
                        agent="SENTINEL",
                        event_type="AUDIO_ANALYZED",
                        severity="HIGH" if is_fake else "INFO",
                        title=f"Audio attachment analyzed: {part['filename']}",
                        detail=f"Prediction: {res.get('prediction')} ({conf:.1%}). {res.get('disclaimer', '')}",
                        metadata={"email_id": email_id, "audio_result": res},
                    )
            else:
                indicators.append({
                    "category": "AUDIO_ATTACHMENT",
                    "severity": "MEDIUM",
                    "detail": f"Audio attachment '{part['filename']}' present (model status: {res.get('status')}).",
                    "evidence": res.get("error", ""),
                })

    # Adjust final risk score cleanly for prompt injection / audio deepfake
    effective_risk = base_risk
    if prompt_injection_detected:
        effective_risk = max(effective_risk, 75.0)
    if deepfake_flagged:
        effective_risk = max(effective_risk, 78.0)
    effective_risk = round(min(100.0, effective_risk), 1)

    verdict = _classify_verdict(effective_risk, prompt_injection_detected, deepfake_flagged, suspicious_attachment)
    category = _determine_category(indicators, verdict)
    uncertainty_note = _build_uncertainty_note(ml_available, text_available, audio_results, verdict, effective_risk)

    if verdict == "Dangerous":
        recommended_action = "Block automated replies, quarantine message, and require human security review."
    elif verdict == "Suspicious":
        recommended_action = "Hold any automated action; verify sender out-of-band and inspect flagged indicators."
    else:
        recommended_action = "Low threat signals observed; safe for HERMES draft evaluation under AEGIS policy."

    if indicators:
        explanation = "; ".join(i["detail"] for i in indicators[:4])
    else:
        explanation = "No phishing, prompt-injection, impersonation, or malicious attachment indicators were detected."

    analyzed_at = datetime.now(timezone.utc)
    agent_status = "ALERT_RAISED" if verdict == "Dangerous" else "COMPLETED"

    if persist:
        report = SentinelReport(
            user_id=user_id,
            investigation_id=investigation_id,
            email_id=email_id,
            sender=sender[:512],
            subject=subject[:1000],
            threat_category=category,
            risk_score=effective_risk,
            verdict=verdict,
            uncertainty_note=uncertainty_note,
            threat_explanation=explanation,
            detected_indicators=indicators,
            recommended_action=recommended_action,
            audio_deepfake_results=audio_results,
            agent_status=agent_status,
            source=source,
            analyzed_at=analyzed_at,
        )
        db.add(report)
        db.commit()
        db.refresh(report)
        report_id = report.id

        if verdict in ("Dangerous", "Suspicious"):
            emit_timeline_event(
                db,
                user_id=user_id,
                agent="SENTINEL",
                event_type="PHISHING_DETECTED" if verdict == "Dangerous" else "THREAT_SUSPICIOUS",
                severity="CRITICAL" if verdict == "Dangerous" else "WARN",
                title=f"SENTINEL flagged {verdict} email ({category})",
                detail=f"From: {sender} | Subject: {subject} | Risk: {effective_risk}/100",
                metadata={"email_id": email_id, "sentinel_report_id": report_id, "risk_score": effective_risk},
            )
    else:
        report_id = f"sim-{email_id}"

    verified_evidence: List[str] = [
        f"SPF={auth.spf.result}, DKIM={auth.dkim.result}, DMARC={auth.dmarc.result}",
        f"ML/NLP pipeline: structured={'loaded' if ml_available else 'fallback'}, text={'loaded' if text_available else 'fallback'}",
    ]
    if lookalikes:
        verified_evidence.append(f"Lookalike domain(s): {', '.join(d.domain for d in lookalikes[:3])}")
    if risky_urls:
        verified_evidence.append(f"Flagged URL host(s): {', '.join(u.hostname for u in risky_urls[:3])}")

    suspected_threats: List[Dict[str, Any]] = [
        {"category": i["category"], "severity": i["severity"], "detail": i["detail"], "evidence": i.get("evidence", "")}
        for i in indicators
    ]

    analysis_limitations: List[str] = []
    if not (ml_available and text_available):
        analysis_limitations.append("One or more Keras/scikit-learn models were unavailable; deterministic heuristics carried higher weight.")
    if not audio_parts:
        analysis_limitations.append("No audio attachments present in this message.")
    elif any(a.get("status") != "COMPLETED" for a in audio_results):
        analysis_limitations.append("Audio deepfake model was unavailable or incomplete; audio authenticity remains unverified.")
    if not settings.GEMINI_API_KEY:
        analysis_limitations.append("Cloud LLM explanation disabled; deterministic forensic reasoning used.")

    return {
        "id": report_id,
        "email_id": email_id,
        "investigation_id": investigation_id,
        "sender": sender,
        "subject": subject,
        "threat_category": category,
        "risk_score": effective_risk,
        "verdict": verdict,
        "uncertainty_note": uncertainty_note,
        "threat_explanation": explanation,
        "detected_indicators": indicators,
        "verified_evidence": verified_evidence,
        "suspected_threats": suspected_threats,
        "analysis_limitations": analysis_limitations,
        "recommended_action": recommended_action,
        "audio_deepfake_results": audio_results,
        "prompt_injection_detected": prompt_injection_detected,
        "analysis_timestamp": analyzed_at.isoformat(),
        "agent_status": agent_status,
        "read_only": True,
    }

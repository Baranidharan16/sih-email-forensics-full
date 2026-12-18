"""
Multi-Agent Collaboration Pipeline: SENTINEL -> HERMES -> AEGIS -> Forensic Audit Ledger.
"""
from __future__ import annotations

import logging
import re
from email import policy
from email.parser import BytesParser
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.aegis.argus import run_argus_analysis
from app.aegis.events import emit_timeline_event, get_or_create_agent_settings
from app.aegis.guardian import AegisRequest, get_aegis_guardian
from app.aegis.hermes import get_hermes_agent
from app.aegis.sentinel import analyze_with_sentinel
from app.models.investigation import AuditLog

logger = logging.getLogger("mailshield.aegis.collaboration")


async def run_agent_collaboration(
    db: Session,
    user_id: str,
    email_id: str,
    raw_bytes: bytes,
    investigation_id: Optional[str] = None,
    thread_id: Optional[str] = None,
    source: str = "GMAIL",
) -> Dict[str, Any]:
    """
    Executes the full collaborative workflow:
      1. SENTINEL analyzes email (including audio attachments).
      2. AEGIS logs/validates SENTINEL analysis.
      3. HERMES evaluates reply necessity & generates draft (if enabled and safe).
      4. AEGIS validates any proposed tool action & requests human approval where required.
      5. Audit records & timeline events are persisted.
    """
    settings = get_or_create_agent_settings(db, user_id)
    guardian = get_aegis_guardian()

    emit_timeline_event(
        db,
        user_id=user_id,
        agent="SYSTEM",
        event_type="EMAIL_RECEIVED",
        severity="INFO",
        title=f"Email ingested for multi-agent workflow ({email_id[:16]})",
        detail=f"Source: {source}",
        metadata={"email_id": email_id, "investigation_id": investigation_id},
    )

    sentinel_res: Optional[Dict[str, Any]] = None
    if settings.sentinel_enabled:
        s_gate = guardian.evaluate(
            db,
            AegisRequest(
                user_id=user_id,
                agent_identity="SENTINEL",
                requested_tool="analyze_email",
                tool_arguments={"email_id": email_id, "source": source},
                user_intent="Analyze incoming authorized email for security threats",
                email_id=email_id,
                investigation_id=investigation_id,
            ),
        )
        if s_gate.decision != "BLOCK":
            sentinel_res = analyze_with_sentinel(
                db=db,
                user_id=user_id,
                email_id=email_id,
                raw_bytes=raw_bytes,
                investigation_id=investigation_id,
                source=source,
                persist=True,
            )
    else:
        sentinel_res = {"verdict": "Safe", "risk_score": 0.0, "threat_category": "UNSCANNED", "prompt_injection_detected": False}

    hermes_res: Optional[Dict[str, Any]] = None
    if settings.hermes_enabled and sentinel_res is not None:
        hermes_res = await get_hermes_agent().read_and_evaluate(
            db=db,
            user_id=user_id,
            email_id=email_id,
            raw_bytes=raw_bytes,
            sentinel_report=sentinel_res,
            thread_id=thread_id,
            investigation_id=investigation_id,
            persist=True,
        )

    # Automatic ARGUS scan for URLs and attachments inside the email
    argus_reports: List[Dict[str, Any]] = []
    if getattr(settings, "argus_enabled", True):
        try:
            msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
            body_parts: List[str] = []
            attachments: List[tuple[str, str, bytes]] = []
            if msg.is_multipart():
                for part in msg.walk():
                    disp = part.get_content_disposition()
                    ctype = part.get_content_type()
                    if disp == "attachment" or part.get_filename():
                        fname = part.get_filename() or "attachment.bin"
                        payload = part.get_payload(decode=True) or b""
                        if payload:
                            attachments.append((fname, ctype, payload))
                    elif ctype in ("text/plain", "text/html"):
                        try:
                            body_parts.append(part.get_content())
                        except Exception:
                            pass
            else:
                try:
                    body_parts.append(msg.get_content())
                except Exception:
                    pass

            urls = list(dict.fromkeys(re.findall(r"https?://[^\s<>\"')]+", "\n".join(str(p) for p in body_parts))))[:3]
            for url in urls:
                argus_reports.append(
                    await run_argus_analysis(
                        input_type="url",
                        user_intent="Automatic email URL inspection",
                        agent_id="ARGUS",
                        target_url=url,
                        source=source,
                        db=db,
                        user_id=user_id,
                        email_id=email_id,
                    )
                )
            for fname, ctype, payload in attachments[:3]:
                argus_reports.append(
                    await run_argus_analysis(
                        input_type="file",
                        user_intent="Automatic email attachment inspection",
                        agent_id="ARGUS",
                        file_name=fname,
                        file_bytes=payload,
                        mime_type=ctype,
                        source=source,
                        db=db,
                        user_id=user_id,
                        email_id=email_id,
                    )
                )
            if argus_reports:
                high_risk = any(r.get("security_decision") in ("BLOCK", "REVIEW") for r in argus_reports)
                emit_timeline_event(
                    db,
                    user_id=user_id,
                    agent="ARGUS",
                    event_type="ARGUS_AUTO_SCAN",
                    severity="WARN" if high_risk else "INFO",
                    title=f"ARGUS scanned {len(urls)} URL(s) and {len(attachments[:3])} attachment(s)",
                    detail=", ".join(f"{r.get('input_type')}:{r.get('security_decision')}" for r in argus_reports),
                    metadata={"email_id": email_id, "count": len(argus_reports)},
                )
        except Exception as exc:  # noqa: BLE001
            logger.warning("ARGUS automatic scan note: %s", exc)

    if investigation_id:
        try:
            db.add(
                AuditLog(
                    investigation_id=investigation_id,
                    actor="aegis-orchestrator",
                    action="MULTI_AGENT_WORKFLOW_COMPLETED",
                    detail=(
                        f"SENTINEL={sentinel_res.get('verdict') if sentinel_res else 'OFF'} | "
                        f"HERMES={hermes_res.get('status') if hermes_res else 'OFF'}"
                    ),
                )
            )
            db.commit()
            emit_timeline_event(
                db,
                user_id=user_id,
                agent="AEGIS",
                event_type="FORENSIC_RECORDED",
                severity="INFO",
                title="Forensic evidence & agent audit recorded",
                detail=f"Email {email_id[:16]} anchored to tamper-evident audit trail.",
                metadata={"email_id": email_id, "investigation_id": investigation_id},
            )
        except Exception as exc:  # noqa: BLE001
            db.rollback()
            logger.warning("Failed to append collaboration AuditLog: %s", exc)

    return {
        "email_id": email_id,
        "investigation_id": investigation_id,
        "sentinel": sentinel_res,
        "hermes": hermes_res,
        "argus": argus_reports,
    }

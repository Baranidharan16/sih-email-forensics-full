"""Async HTTP client for n8n Cloud webhooks (HERMES & ARGUS).

Handles header authentication, timeouts, correlation IDs, and structured
error reporting when n8n is unconfigured or unreachable. Never exposes
webhook secrets to callers.
"""
from __future__ import annotations

import logging
import os
import time
import uuid
from dataclasses import dataclass
from typing import Any, Dict, Optional

import httpx

logger = logging.getLogger("mailshield.aegis.n8n")


@dataclass
class N8nCallResult:
    ok: bool
    status_code: Optional[int]
    data: Optional[Dict[str, Any]]
    error: Optional[str]
    correlation_id: str
    latency_ms: int
    configured: bool = True


def _get_env(name: str, default: str = "") -> str:
    return os.getenv(name, default).strip()


def is_hermes_configured() -> bool:
    base = _get_env("N8N_BASE_URL")
    hook = _get_env("HERMES_WEBHOOK_URL")
    return bool(hook or base)


def is_argus_configured() -> bool:
    base = _get_env("N8N_BASE_URL")
    hook = _get_env("ARGUS_WEBHOOK_URL")
    return bool(hook or base)


def resolve_hermes_url() -> str:
    explicit = _get_env("HERMES_WEBHOOK_URL")
    if explicit:
        return explicit
    base = _get_env("N8N_BASE_URL").rstrip("/")
    return f"{base}/webhook/hermes-mailshield-analyze" if base else ""


def resolve_hermes_decision_url() -> str:
    explicit = _get_env("HERMES_DECISION_URL")
    if explicit:
        return explicit
    base = _get_env("N8N_BASE_URL").rstrip("/")
    return f"{base}/webhook/hermes-decision" if base else ""


def resolve_argus_url() -> str:
    explicit = _get_env("ARGUS_WEBHOOK_URL")
    if explicit:
        return explicit
    base = _get_env("N8N_BASE_URL").rstrip("/")
    return f"{base}/webhook/argus-mailshield-analyze" if base else ""


async def post_webhook(
    url: str,
    payload: Dict[str, Any],
    *,
    secret: str = "",
    auth_header_name: Optional[str] = None,
    timeout_seconds: float = 25.0,
    correlation_id: Optional[str] = None,
) -> N8nCallResult:
    cid = correlation_id or f"ms-{uuid.uuid4().hex[:12]}"
    if not url:
        return N8nCallResult(
            ok=False,
            status_code=None,
            data=None,
            error="n8n webhook URL is not configured",
            correlation_id=cid,
            latency_ms=0,
            configured=False,
        )

    header_name = auth_header_name or _get_env("N8N_AUTH_HEADER_NAME", "X-MailShield-Auth")
    headers: Dict[str, str] = {
        "Content-Type": "application/json",
        "X-Correlation-ID": cid,
    }
    if secret:
        headers[header_name] = secret

    t0 = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=timeout_seconds, follow_redirects=False) as client:
            resp = await client.post(url, json=payload, headers=headers)
        latency_ms = int((time.monotonic() - t0) * 1000)
        if resp.status_code >= 400:
            logger.warning("n8n webhook %s returned HTTP %s (cid=%s)", url, resp.status_code, cid)
            return N8nCallResult(
                ok=False,
                status_code=resp.status_code,
                data=None,
                error=f"n8n webhook returned HTTP {resp.status_code}",
                correlation_id=cid,
                latency_ms=latency_ms,
            )
        try:
            body = resp.json()
        except Exception:
            body = {"raw_text": resp.text[:2000]}
        return N8nCallResult(
            ok=True,
            status_code=resp.status_code,
            data=body if isinstance(body, dict) else {"result": body},
            error=None,
            correlation_id=cid,
            latency_ms=latency_ms,
        )
    except httpx.TimeoutException:
        latency_ms = int((time.monotonic() - t0) * 1000)
        return N8nCallResult(
            ok=False,
            status_code=None,
            data=None,
            error=f"n8n webhook timed out after {timeout_seconds}s",
            correlation_id=cid,
            latency_ms=latency_ms,
        )
    except httpx.RequestError as exc:
        latency_ms = int((time.monotonic() - t0) * 1000)
        return N8nCallResult(
            ok=False,
            status_code=None,
            data=None,
            error=f"n8n webhook unreachable: {type(exc).__name__}",
            correlation_id=cid,
            latency_ms=latency_ms,
        )

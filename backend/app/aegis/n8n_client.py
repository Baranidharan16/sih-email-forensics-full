"""Async HTTP client and reusable adapters for n8n Cloud webhooks.

Supports SENTINEL, ARGUS, HERMES, and configurable AEGIS Guardian webhooks.
Handles header authentication, idempotency keys, safe retries, timeouts,
correlation IDs, and honest status reporting when n8n is unconfigured or
unreachable. Never exposes webhook secrets to callers.
"""
from __future__ import annotations

import asyncio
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


def is_sentinel_configured() -> bool:
    return bool(_get_env("SENTINEL_WEBHOOK_URL") or _get_env("N8N_BASE_URL"))


def is_hermes_configured() -> bool:
    return bool(_get_env("HERMES_WEBHOOK_URL") or _get_env("N8N_BASE_URL"))


def is_argus_configured() -> bool:
    return bool(_get_env("ARGUS_WEBHOOK_URL") or _get_env("N8N_BASE_URL"))


def is_aegis_guardian_configured() -> bool:
    return bool(_get_env("AEGIS_GUARDIAN_URL"))


def resolve_sentinel_url() -> str:
    explicit = _get_env("SENTINEL_WEBHOOK_URL")
    if explicit:
        return explicit
    base = _get_env("N8N_BASE_URL").rstrip("/")
    return f"{base}/webhook/sentinel-mailshield-analyze" if base else ""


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


def resolve_aegis_guardian_url() -> str:
    return _get_env("AEGIS_GUARDIAN_URL")


def get_n8n_integration_status() -> Dict[str, Any]:
    """Return honest configuration status for every n8n workflow adapter (no secrets)."""
    return {
        "n8n_base_configured": bool(_get_env("N8N_BASE_URL")),
        "auth_header": _get_env("N8N_AUTH_HEADER_NAME", "X-MailShield-Auth"),
        "sentinel": {
            "configured": is_sentinel_configured(),
            "webhook_path": "/webhook/sentinel-mailshield-analyze",
            "mode": "N8N_CONFIGURED" if is_sentinel_configured() else "LOCAL_NATIVE",
        },
        "argus": {
            "configured": is_argus_configured(),
            "webhook_path": "/webhook/argus-mailshield-analyze",
            "mode": "N8N_CONFIGURED" if is_argus_configured() else "LOCAL_FALLBACK",
        },
        "hermes": {
            "configured": is_hermes_configured(),
            "webhook_path": "/webhook/hermes-mailshield-analyze",
            "mode": "N8N_CONFIGURED" if is_hermes_configured() else "LOCAL_NATIVE",
        },
        "aegis_guardian": {
            "configured": is_aegis_guardian_configured(),
            "status": "CONFIGURED_UNVERIFIED" if is_aegis_guardian_configured() else "UNDER_DEVELOPMENT",
            "connected": False,  # Verified only via explicit live probe
        },
    }


async def post_webhook(
    url: str,
    payload: Dict[str, Any],
    *,
    secret: str = "",
    auth_header_name: Optional[str] = None,
    timeout_seconds: float = 25.0,
    correlation_id: Optional[str] = None,
    idempotency_key: Optional[str] = None,
    max_retries: int = 1,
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
        "X-Idempotency-Key": idempotency_key or cid,
    }
    if secret:
        headers[header_name] = secret

    t0 = time.monotonic()
    last_error = "n8n webhook request failed"
    last_status: Optional[int] = None

    for attempt in range(max(1, max_retries + 1)):
        try:
            async with httpx.AsyncClient(timeout=timeout_seconds, follow_redirects=False) as client:
                resp = await client.post(url, json=payload, headers=headers)
            last_status = resp.status_code
            latency_ms = int((time.monotonic() - t0) * 1000)
            if resp.status_code in (502, 503, 504) and attempt < max_retries:
                await asyncio.sleep(0.4 * (attempt + 1))
                continue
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
            last_error = f"n8n webhook timed out after {timeout_seconds}s"
            if attempt < max_retries:
                await asyncio.sleep(0.4 * (attempt + 1))
                continue
        except httpx.RequestError as exc:
            last_error = f"n8n webhook unreachable: {type(exc).__name__}"
            if attempt < max_retries:
                await asyncio.sleep(0.4 * (attempt + 1))
                continue

    return N8nCallResult(
        ok=False,
        status_code=last_status,
        data=None,
        error=last_error,
        correlation_id=cid,
        latency_ms=int((time.monotonic() - t0) * 1000),
    )


async def call_sentinel_webhook(payload: Dict[str, Any], *, correlation_id: Optional[str] = None) -> N8nCallResult:
    return await post_webhook(
        resolve_sentinel_url(),
        payload,
        secret=_get_env("SENTINEL_WEBHOOK_SECRET") or _get_env("N8N_WEBHOOK_SECRET"),
        correlation_id=correlation_id,
        idempotency_key=str(payload.get("email_id") or correlation_id or ""),
    )


async def call_argus_webhook(payload: Dict[str, Any], *, correlation_id: Optional[str] = None) -> N8nCallResult:
    return await post_webhook(
        resolve_argus_url(),
        payload,
        secret=_get_env("ARGUS_WEBHOOK_SECRET") or _get_env("N8N_WEBHOOK_SECRET"),
        correlation_id=correlation_id,
        idempotency_key=str(payload.get("request_id") or correlation_id or ""),
    )


async def call_hermes_webhook(payload: Dict[str, Any], *, correlation_id: Optional[str] = None) -> N8nCallResult:
    return await post_webhook(
        resolve_hermes_url(),
        payload,
        secret=_get_env("HERMES_WEBHOOK_SECRET") or _get_env("N8N_WEBHOOK_SECRET"),
        correlation_id=correlation_id,
        idempotency_key=str(payload.get("request_id") or payload.get("message_id") or correlation_id or ""),
    )


async def call_aegis_guardian_webhook(payload: Dict[str, Any], *, correlation_id: Optional[str] = None) -> N8nCallResult:
    return await post_webhook(
        resolve_aegis_guardian_url(),
        payload,
        secret=_get_env("AEGIS_API_KEY"),
        auth_header_name="X-Guardian-Key",
        timeout_seconds=8.0,
        correlation_id=correlation_id,
        max_retries=0,
    )

"""
Shared LLM client for MailShield AEGIS (Qwen/Ollama local + Gemini cloud + deterministic fallback).

Never pretends inference succeeded when a model endpoint is unreachable.
Reports real live connectivity status for dashboard / health observability.
"""
from __future__ import annotations

import json
import logging
import os
import time
from typing import Any, Dict, Optional

import httpx

from app.core.config import get_settings

logger = logging.getLogger("mailshield.aegis.llm")

_OLLAMA_PROBE_CACHE: Dict[str, Any] = {"checked_at": 0.0, "reachable": False, "models": [], "error": None}


def probe_ollama(force: bool = False) -> Dict[str, Any]:
    """Probes OLLAMA_BASE_URL/api/tags with short TTL cache (15s) to report real status."""
    settings = get_settings()
    base = (os.getenv("OLLAMA_BASE_URL") or settings.OLLAMA_BASE_URL or "http://localhost:11434").strip().rstrip("/")
    model = (os.getenv("OLLAMA_MODEL") or settings.OLLAMA_MODEL or "qwen2.5:3b").strip()
    now = time.time()
    if not force and (now - _OLLAMA_PROBE_CACHE["checked_at"] < 15.0):
        return {**_OLLAMA_PROBE_CACHE, "base_url": base, "configured_model": model}

    try:
        timeout_s = 0.6 if ("localhost" in base or "127.0.0.1" in base) else 1.5
        with httpx.Client(timeout=timeout_s) as client:
            resp = client.get(f"{base}/api/tags")
        if resp.status_code == 200:
            models = [m.get("name", "") for m in resp.json().get("models", []) if m.get("name")]
            _OLLAMA_PROBE_CACHE.update(checked_at=now, reachable=True, models=models, error=None)
        else:
            _OLLAMA_PROBE_CACHE.update(checked_at=now, reachable=False, models=[], error=f"HTTP {resp.status_code}")
    except Exception as exc:  # noqa: BLE001
        _OLLAMA_PROBE_CACHE.update(checked_at=now, reachable=False, models=[], error=type(exc).__name__)

    return {**_OLLAMA_PROBE_CACHE, "base_url": base, "configured_model": model}


def get_llm_runtime_status() -> Dict[str, Any]:
    settings = get_settings()
    ollama = probe_ollama()
    gemini_key = (os.getenv("GEMINI_API_KEY") or settings.GEMINI_API_KEY or "").strip()
    gemini_ok = bool(gemini_key and gemini_key != "your_key_here")
    if ollama["reachable"]:
        active = f"ollama:{ollama['configured_model']}"
    elif gemini_ok:
        active = "gemini"
    else:
        active = "deterministic_fallback"
    return {
        "active_engine": active,
        "ollama": {
            "reachable": ollama["reachable"],
            "base_url": ollama["base_url"],
            "model": ollama["configured_model"],
            "available_models": ollama["models"][:10],
            "error": ollama["error"],
        },
        "gemini": {"configured": gemini_ok},
    }


async def generate_json_with_llm(
    system_prompt: str,
    user_prompt: str,
    prefer_ollama: bool = True,
    timeout_s: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Attempts structured JSON generation via Qwen/Ollama first (when reachable and preferred),
    then Gemini (when configured), and returns `{"ok": False, "engine": "deterministic_fallback"}`
    if neither LLM is available.
    """
    settings = get_settings()
    timeout = float(timeout_s or settings.OLLAMA_TIMEOUT_SECONDS or 25)
    base = (os.getenv("OLLAMA_BASE_URL") or settings.OLLAMA_BASE_URL or "http://localhost:11434").strip().rstrip("/")
    model = (os.getenv("OLLAMA_MODEL") or settings.OLLAMA_MODEL or "qwen2.5:3b").strip()

    if prefer_ollama and probe_ollama()["reachable"]:
        try:
            payload = {
                "model": model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "stream": False,
                "format": "json",
            }
            async with httpx.AsyncClient(timeout=timeout) as client:
                resp = await client.post(f"{base}/api/chat", json=payload)
            if resp.status_code == 200:
                raw = resp.json().get("message", {}).get("content", "").strip()
                if raw.startswith("```"):
                    raw = raw.split("\n", 1)[-1].rsplit("```", 1)[0].strip()
                parsed = json.loads(raw)
                return {"ok": True, "engine": f"ollama:{model}", "data": parsed}
        except Exception as exc:  # noqa: BLE001
            logger.warning("Ollama chat inference failed (%s); checking fallback.", type(exc).__name__)

    gemini_key = (os.getenv("GEMINI_API_KEY") or settings.GEMINI_API_KEY or "").strip()
    if gemini_key and gemini_key != "your_key_here":
        try:
            import asyncio
            from google import genai

            client = genai.Client(api_key=gemini_key)
            combined = f"{system_prompt}\n\n{user_prompt}"

            def _call():
                return client.models.generate_content(
                    model="gemini-2.5-flash",
                    contents=combined,
                    config={"response_mime_type": "application/json"},
                )

            resp = await asyncio.to_thread(_call)
            raw = (resp.text or "").strip()
            if raw.startswith("```"):
                raw = raw.split("\n", 1)[-1].rsplit("```", 1)[0].strip()
            parsed = json.loads(raw)
            return {"ok": True, "engine": "gemini-2.5-flash", "data": parsed}
        except Exception as exc:  # noqa: BLE001
            logger.warning("Gemini fallback failed (%s).", type(exc).__name__)

    return {"ok": False, "engine": "deterministic_fallback", "data": {}}

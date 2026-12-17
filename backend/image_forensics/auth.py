from __future__ import annotations

import hmac
import logging
import os
from typing import Optional

from fastapi import Header, HTTPException, Request, status

logger = logging.getLogger("mailshield.image_forensics.auth")


def get_configured_api_key() -> Optional[str]:
    key = os.getenv("IMAGE_FORENSICS_API_KEY") or os.getenv("FORENSICS_API_KEY")
    return key.strip() if key and key.strip() else None


async def verify_forensics_access(
    request: Request,
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
) -> dict:
    """
    Authenticate local API clients (e.g., n8n) or logged-in MailShield users.

    - If IMAGE_FORENSICS_API_KEY is configured:
      Accepts matching `X-API-Key: <key>` or `Authorization: Bearer <key>`,
      OR a valid MailShield user JWT in `Authorization: Bearer <jwt>`.
    - If IMAGE_FORENSICS_API_KEY is not configured:
      Allows local requests without a key (development mode) and logs a note.
    """
    expected_key = get_configured_api_key()

    bearer_token: Optional[str] = None
    if authorization and authorization.lower().startswith("bearer "):
        bearer_token = authorization[7:].strip()

    if expected_key:
        if x_api_key and hmac.compare_digest(x_api_key.strip(), expected_key):
            return {"auth_type": "api_key", "client": "external_local"}
        if bearer_token and hmac.compare_digest(bearer_token, expected_key):
            return {"auth_type": "bearer_api_key", "client": "external_local"}

        # Fallback: allow authenticated MailShield frontend users via JWT
        if bearer_token:
            try:
                from utils.auth_deps import get_current_user  # noqa: WPS433

                user = await get_current_user(request=request, authorization=authorization)
                if user:
                    return {"auth_type": "jwt", "client": "frontend_user"}
            except Exception:
                pass

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized: provide a valid X-API-Key or Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return {"auth_type": "open_local", "client": "local_dev"}

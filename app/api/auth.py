"""API key authentication middleware."""

import os

from fastapi import HTTPException, Request, status


def load_api_keys() -> list[str]:
    keys = os.environ.get("API_KEYS", "")
    if not keys:
        return []
    return [k.strip() for k in keys.split(",") if k.strip()]


API_KEYS = load_api_keys()


async def verify_api_key(request: Request):
    if not API_KEYS:
        return  # No auth configured — allow all

    key = request.headers.get("X-API-Key", "")
    if key in API_KEYS:
        return

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing API key. Provide via X-API-Key header.",
    )

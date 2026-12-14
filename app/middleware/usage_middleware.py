"""Middleware to log every API request to usage_log."""

import time
import uuid

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

from app.config import settings
from app.database import async_session
from app.models.auth import UsageLog


class UsageLogMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if not settings.usage_log_enabled:
            return await call_next(request)

        start = time.time()
        request.state.request_id = str(uuid.uuid4())
        request.state.start_time = start

        response: Response = await call_next(request)

        latency_ms = int((time.time() - start) * 1000)
        tenant_id = getattr(request.state, "tenant_id", "")
        key_id = getattr(request.state, "key_id", "")
        user_id = getattr(request.state, "user_id", "")

        if not tenant_id and hasattr(request.state, "auth_context"):
            ctx = request.state.auth_context
            if ctx:
                tenant_id = ctx.tenant_id
                key_id = ctx.key_id

        if tenant_id:
            import asyncio

            asyncio.ensure_future(
                _log_usage(
                    tenant_id=tenant_id,
                    api_key_id=key_id,
                    user_id=user_id,
                    endpoint=str(request.url.path),
                    method=request.method,
                    status_code=response.status_code,
                    latency_ms=latency_ms,
                    ip_address=request.client.host if request.client else "",
                    user_agent=request.headers.get("user-agent", ""),
                )
            )

        response.headers["X-Request-Id"] = request.state.request_id
        return response


async def _log_usage(
    tenant_id: str,
    api_key_id: str,
    user_id: str,
    endpoint: str,
    method: str,
    status_code: int,
    latency_ms: int,
    ip_address: str,
    user_agent: str,
):
    try:
        async with async_session() as db:
            log = UsageLog(
                tenant_id=tenant_id,
                api_key_id=api_key_id or None,
                user_id=user_id or None,
                endpoint=endpoint,
                method=method,
                status_code=status_code,
                latency_ms=latency_ms,
                ip_address=ip_address,
                user_agent=user_agent[:500],
            )
            db.add(log)
            await db.commit()
    except Exception:
        pass  # Never let usage logging break the request

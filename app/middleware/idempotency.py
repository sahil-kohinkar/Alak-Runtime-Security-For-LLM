import json
import time
from collections import OrderedDict
from typing import Any

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import JSONResponse


class IdempotencyStore:
    def __init__(self, ttl: int = 86400, max_keys: int = 10000):
        self._keys: OrderedDict[str, float] = OrderedDict()
        self._results: dict[str, Any] = {}
        self.ttl = ttl
        self.max_keys = max_keys

    def check(self, key: str) -> Any | None:
        self._evict_expired()
        if key in self._keys:
            return self._results.get(key)
        return None

    def store(self, key: str, result: Any):
        self._keys[key] = time.time()
        self._results[key] = result
        if len(self._keys) > self.max_keys:
            oldest = next(iter(self._keys))
            del self._keys[oldest]
            self._results.pop(oldest, None)

    def _evict_expired(self):
        now = time.time()
        expired = [k for k, t in self._keys.items() if now - t > self.ttl]
        for k in expired:
            del self._keys[k]
            self._results.pop(k, None)


idempotency_store = IdempotencyStore()


class IdempotencyMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, store: IdempotencyStore | None = None):
        super().__init__(app)
        self.store = store or idempotency_store

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        if request.method not in ("POST", "PUT", "DELETE", "PATCH"):
            return await call_next(request)

        key = request.headers.get("Idempotency-Key")
        if not key:
            return await call_next(request)

        existing = self.store.check(key)
        if existing is not None:
            return JSONResponse(
                status_code=200,
                content=existing,
                headers={"Idempotency-Replayed": "true"},
            )

        response = await call_next(request)
        if response.status_code < 500:
            body = b""
            async for chunk in response.body_iterator:
                body += chunk
            if body:
                try:
                    self.store.store(key, json.loads(body))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    pass
            response = Response(
                content=body,
                status_code=response.status_code,
                headers=dict(response.headers),
                media_type=response.media_type,
            )

        return response

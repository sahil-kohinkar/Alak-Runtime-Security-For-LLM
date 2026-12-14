"""Per-key rate limiter (in-memory sliding window)."""

import time
from collections import defaultdict

from fastapi import HTTPException, Request, status


class RateLimiter:
    def __init__(self, max_requests: int = 100, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: dict[str, list[float]] = defaultdict(list)

    async def __call__(self, request: Request):
        key = request.headers.get("X-API-Key", "default")
        now = time.time()
        window_start = now - self.window_seconds

        bucket = self._buckets[key]
        bucket[:] = [t for t in bucket if t > window_start]

        if len(bucket) >= self.max_requests:
            retry_after = int(bucket[0] + self.window_seconds - now)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Rate limit exceeded. Retry after {retry_after}s.",
                headers={"Retry-After": str(retry_after)},
            )

        bucket.append(now)

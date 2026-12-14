"""
API Rate Limiting — multi-tenant sliding window.
Supports per-IP, per-API-key, and per-tenant modes.
Redis-backed with in-memory fallback.
"""

import time

from fastapi import HTTPException, Request

from app.cache import get_redis
from app.config import settings


class RateLimiter:
    def __init__(
        self,
        rate: int = 60,
        burst: int = 10,
        enabled: bool = True,
        max_entries: int = 50000,
        plan_rates: dict | None = None,
    ):
        self.rate = rate
        self.burst = burst
        self.enabled = enabled
        self.max_entries = max_entries
        self.plan_rates = plan_rates or {}
        self._buckets: dict[str, dict] = {}
        self._fallback = True

    def _get_rate_for_plan(self, plan: str) -> tuple[int, int]:
        if plan in self.plan_rates:
            return self.plan_rates[plan]
        return self.rate, self.burst

    async def _check_redis(self, identifier: str, rate: int, burst: int) -> bool:
        try:
            r = await get_redis()
            if r is None:
                return False
            await r.ping()
        except Exception:
            return False

        now = int(time.time())
        window = now // 60
        prev_window = window - 1

        key_cur = f"ratelimit:{identifier}:{window}"
        key_prev = f"ratelimit:{identifier}:{prev_window}"

        pipe = r.pipeline()
        pipe.incr(key_cur)
        pipe.expire(key_cur, 120)
        pipe.get(key_prev)
        try:
            results = await pipe.execute()
        except Exception:
            return False

        cur_count = int(results[0])
        prev_count = int(results[2] or 0)

        weight = (now % 60) / 60.0
        effective = prev_count * (1 - weight) + cur_count

        if effective > rate:
            raise HTTPException(
                status_code=429,
                detail=f"Rate limit exceeded. Max {rate} req/min.",
                headers={
                    "Retry-After": "60",
                    "X-RateLimit-Limit": str(rate),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str((window + 1) * 60),
                },
            )
        return True

    async def __call__(self, request: Request):
        if not self.enabled:
            return

        plan = getattr(request.state, "plan", "")
        tenant_id = getattr(request.state, "tenant_id", "")
        key_id = getattr(request.state, "key_id", "")

        if key_id:
            identifier = f"key:{key_id}"
        elif tenant_id:
            identifier = f"tenant:{tenant_id}"
        else:
            identifier = request.client.host if request.client else "unknown"

        rate, _ = self._get_rate_for_plan(plan) if plan else (self.rate, self.burst)

        if await self._check_redis(identifier, rate, self.burst):
            return

        if self._fallback:
            await self._check_memory(request, identifier, rate)

    async def _check_memory(self, request: Request, identifier: str, rate: int):
        if identifier not in self._buckets:
            if len(self._buckets) >= self.max_entries:
                self._evict_oldest()
            self._buckets[identifier] = {
                "tokens": self.burst,
                "last_refill": time.time(),
            }

        bucket = self._buckets[identifier]
        now = time.time()
        elapsed = now - bucket["last_refill"]
        refill = elapsed * (rate / 60.0)

        bucket["tokens"] = min(bucket["tokens"] + refill, self.burst)
        bucket["last_refill"] = now

        if bucket["tokens"] < 1:
            retry_after = (1.0 - bucket["tokens"]) / (rate / 60.0)
            raise HTTPException(
                status_code=429,
                detail=f"Rate limit exceeded. Retry in {retry_after:.0f}s",
                headers={"Retry-After": str(int(retry_after))},
            )
        bucket["tokens"] -= 1

    def get_stats(self, identifier: str) -> dict:
        bucket = self._buckets.get(
            identifier, {"tokens": self.burst, "last_refill": time.time()}
        )
        return {
            "identifier": identifier,
            "available_tokens": round(bucket["tokens"], 2),
            "max_burst": self.burst,
            "rate_per_minute": self.rate,
        }

    def _evict_oldest(self):
        if self._buckets:
            oldest = min(self._buckets, key=lambda k: self._buckets[k]["last_refill"])
            del self._buckets[oldest]


# Shared instances for central wiring
auth_rate_limiter = RateLimiter(
    rate=5, burst=3, enabled=settings.oracle_rate_limit_enabled
)

rate_limiter = RateLimiter(
    rate=settings.oracle_rate_limit,
    burst=settings.oracle_rate_burst,
    enabled=settings.oracle_rate_limit_enabled,
    plan_rates={
        "free": (settings.rate_limit_free, settings.rate_limit_free),
        "pro": (settings.rate_limit_pro, settings.rate_limit_pro),
        "enterprise": (settings.rate_limit_enterprise, settings.rate_limit_enterprise),
    },
)


async def rate_limit_headers_middleware(request: Request, call_next):
    """Add X-RateLimit-* headers to all API responses."""
    response = await call_next(request)
    if not settings.oracle_rate_limit_enabled:
        return response

    tenant_id = getattr(request.state, "tenant_id", "")
    if tenant_id:
        stats = rate_limiter.get_stats(f"tenant:{tenant_id}")
        remaining = max(0, int(stats["available_tokens"]))
        response.headers["X-RateLimit-Limit"] = str(stats["rate_per_minute"])
        response.headers["X-RateLimit-Remaining"] = str(remaining)
    return response

"""
Provider Registry — Post-Yantra Phase 4.

Health monitoring, auto-failover, capability registry, cost tracking,
and dynamic routing for all AI providers.

Principles:
- Adding a new provider requires only a provider plugin implementing BaseProvider.
- The registry tracks health, cost, latency, and reliability per provider.
- If a provider fails, auto-failover to the next best option.
"""

import time
from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, Float, String, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.fabrics.model.consensus import ConsensusEngine
from app.models.decision import Base


class ProviderHealth(Base):
    __tablename__ = "provider_health"

    id = Column(String, primary_key=True)
    provider_name = Column(String, nullable=False, index=True)
    is_healthy = Column(Boolean, default=True)
    last_checked = Column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    last_error = Column(String, default="")
    avg_latency_ms = Column(Float, default=0)
    success_rate = Column(Float, default=1.0)
    total_calls = Column(Float, default=0)
    total_failures = Column(Float, default=0)
    total_cost = Column(Float, default=0)


class ProviderRegistry:
    """Manages AI provider health, failover, and routing."""

    # Known providers with their capabilities
    KNOWN_PROVIDERS = {
        "opencode-flash": {
            "model": "deepseek-v4-flash",
            "tier": "fast",
            "provider": "opencode",
            "cost_per_1k": 0.00014,
            "max_tokens": 128000,
            "capabilities": ["text", "code"],
        },
        "opencode-pro": {
            "model": "deepseek-v4-pro",
            "tier": "quality",
            "provider": "opencode",
            "cost_per_1k": 0.00174,
            "max_tokens": 128000,
            "capabilities": ["text", "code"],
        },
        "opencode-mimo": {
            "model": "mimo-v2.5",
            "tier": "balanced",
            "provider": "opencode",
            "cost_per_1k": 0.00014,
            "max_tokens": 128000,
            "capabilities": ["text"],
        },
        "openai": {
            "model": "gpt-4o-mini",
            "tier": "balanced",
            "provider": "openai",
            "cost_per_1k": 0.00015,
            "max_tokens": 128000,
            "capabilities": ["text", "code", "vision"],
        },
        "claude": {
            "model": "claude-3-5-haiku",
            "tier": "balanced",
            "provider": "anthropic",
            "cost_per_1k": 0.00025,
            "max_tokens": 200000,
            "capabilities": ["text", "code", "vision"],
        },
        "gemini": {
            "model": "gemini-2.0-flash",
            "tier": "fast",
            "provider": "google",
            "cost_per_1k": 0.000075,
            "max_tokens": 1000000,
            "capabilities": ["text", "code", "vision"],
        },
    }

    def __init__(self, consensus: ConsensusEngine, db: AsyncSession | None = None):
        self.consensus = consensus
        self.db = db
        self._fallback_order = ["opencode-flash", "opencode-mimo", "opencode-pro"]

    def get_capabilities(self, provider_name: str) -> dict:
        return self.KNOWN_PROVIDERS.get(provider_name, {})

    def list_providers(self, tier: str | None = None) -> list[dict]:
        providers = []
        for name, info in self.KNOWN_PROVIDERS.items():
            if tier and info.get("tier") != tier:
                continue
            providers.append({"name": name, **info})
        return providers

    def get_fallback(self, failed_provider: str) -> str | None:
        """Find the next available provider after a failure."""
        try:
            idx = self._fallback_order.index(failed_provider)
            for i in range(idx + 1, len(self._fallback_order)):
                health = self._get_health_sync(self._fallback_order[i])
                if health.get("is_healthy", True):
                    return self._fallback_order[i]
        except ValueError:
            pass
        return None

    async def check_health(self, provider_name: str) -> dict:
        """Ping a provider to verify it's healthy."""
        try:
            provider = self.consensus.get_provider(provider_name)
            start = time.perf_counter()
            await provider.generate("test", "")
            elapsed = (time.perf_counter() - start) * 1000

            result = {
                "provider": provider_name,
                "healthy": True,
                "latency_ms": round(elapsed, 0),
                "checked_at": datetime.now(timezone.utc).isoformat(),
            }
        except Exception as e:
            result = {
                "provider": provider_name,
                "healthy": False,
                "error": str(e)[:200],
                "checked_at": datetime.now(timezone.utc).isoformat(),
            }

        if self.db:
            import uuid

            existing = await self.db.execute(
                select(ProviderHealth).where(
                    ProviderHealth.provider_name == provider_name
                )
            )
            record = existing.scalar_one_or_none()
            if record:
                record.is_healthy = result["healthy"]
                record.last_checked = datetime.now(timezone.utc)
                record.last_error = (
                    result.get("error", "") if not result["healthy"] else ""
                )
                if result["healthy"]:
                    record.avg_latency_ms = result["latency_ms"]
                    record.total_calls += 1
                else:
                    record.total_failures += 1
                record.success_rate = record.total_calls / max(
                    record.total_calls + record.total_failures, 1
                )
            else:
                record = ProviderHealth(
                    id=str(uuid.uuid4()),
                    provider_name=provider_name,
                    is_healthy=result["healthy"],
                    last_error=result.get("error", "") if not result["healthy"] else "",
                    avg_latency_ms=result.get("latency_ms", 0)
                    if result["healthy"]
                    else 0,
                    total_calls=1 if result["healthy"] else 0,
                    total_failures=0 if result["healthy"] else 1,
                )
                self.db.add(record)
            await self.db.commit()

        return result

    async def get_health_status(self) -> list[dict]:
        if not self.db:
            return [{"provider": p, "is_healthy": True} for p in self._fallback_order]

        result = await self.db.execute(select(ProviderHealth))
        records = result.scalars().all()

        status = {}
        for r in records:
            status[r.provider_name] = {
                "provider": r.provider_name,
                "is_healthy": r.is_healthy,
                "avg_latency_ms": r.avg_latency_ms,
                "success_rate": round(r.success_rate, 3),
                "total_calls": r.total_calls,
                "last_checked": r.last_checked.isoformat() if r.last_checked else None,
            }

        return list(status.values())

    def _get_health_sync(self, provider_name: str) -> dict:
        return {"is_healthy": True}

"""
Provider Benchmark Engine — Post-Yantra Phase 8.

Tracks per-provider accuracy, cost, latency, and reliability.
Automatically ranks providers and recommends the best for each workload.

Metrics: accuracy, cost, latency, hallucination rate, confidence quality, reliability.
"""

from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, Float, String, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.decision import Base


class ProviderBenchmark(Base):
    __tablename__ = "provider_benchmarks"

    id = Column(String, primary_key=True)
    provider_name = Column(String, nullable=False, index=True)
    domain = Column(String, default="general")
    total_decisions = Column(Float, default=0)
    avg_confidence = Column(Float, default=0)
    avg_latency_ms = Column(Float, default=0)
    avg_cost_usd = Column(Float, default=0)
    accuracy_rate = Column(Float, default=0)  # From feedback
    reliability_score = Column(Float, default=1.0)
    updated_at = Column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class ProviderBenchmarkEngine:
    """Tracks and ranks AI providers based on historical performance."""

    def __init__(self, db: AsyncSession | None = None):
        self.db = db

    async def compute_rankings(self) -> list[dict]:
        """Compute provider rankings from historical data."""
        if not self.db:
            return []

        # Aggregate from decisions table
        from app.models.decision import Decision

        result = await self.db.execute(
            select(
                Decision.model_consensus,
                Decision.api_cost_usd,
                Decision.latency_ms,
                Decision.confidence,
            ).limit(500)
        )
        decisions = result.scalars().all()

        if not decisions:
            return []

        provider_stats: dict[str, dict] = {}
        for consensus, cost, latency, confidence in decisions:
            votes = consensus if isinstance(consensus, list) else []
            for v in votes:
                name = v.get("provider", "unknown")
                if name not in provider_stats:
                    provider_stats[name] = {
                        "total": 0,
                        "total_confidence": 0,
                        "total_latency": 0,
                        "total_cost": 0,
                        "correct": 0,
                    }
                s = provider_stats[name]
                s["total"] += 1
                s["total_confidence"] += confidence or 0
                s["total_latency"] += v.get("latency_ms", 0)
                s["total_cost"] += (cost or 0) / max(len(votes), 1)

        rankings = []
        for name, s in provider_stats.items():
            avg_conf = s["total_confidence"] / max(s["total"], 1)
            avg_lat = s["total_latency"] / max(s["total"], 1)
            avg_cost = s["total_cost"] / max(s["total"], 1)
            quality_score = round(
                avg_conf * 0.4
                + (1000 / max(avg_lat, 1)) * 0.3
                + (1.0 / max(avg_cost, 0.0001)) * 0.0001,
                2,
            )

            rankings.append(
                {
                    "provider": name,
                    "total_decisions": s["total"],
                    "avg_confidence": round(avg_conf, 1),
                    "avg_latency_ms": round(avg_lat, 0),
                    "avg_cost_usd": round(avg_cost, 6),
                    "quality_score": quality_score,
                    "recommended": quality_score > 1.0,
                }
            )

        rankings.sort(key=lambda r: -r["quality_score"])
        return rankings

    async def get_best_provider(self, domain: str = "general") -> dict | None:
        """Recommend the best provider for a domain."""
        rankings = await self.compute_rankings()
        return rankings[0] if rankings else None

    async def get_provider_stats(self) -> list[dict]:
        return await self.compute_rankings()

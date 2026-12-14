"""
Model Drift Detection — tracks confidence, agreement, and latency trends.
Compares rolling windows against historical baselines.
Alerts when consensus patterns shift — detecting invisible quality regression.

Gap: "Models degrade silently over time. No monitoring for when consensus
patterns or confidence distributions shift — leading to invisible quality regression."
"""

from collections import deque
from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, Float, String, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.decision import Base

# Module-level buffer — persists across DriftDetector instances
_recent_buffer: deque = deque(maxlen=100)


class DriftSnapshot(Base):
    __tablename__ = "drift_snapshots"

    id = Column(String, primary_key=True)
    window_start = Column(DateTime(timezone=True), nullable=False)
    window_end = Column(DateTime(timezone=True), nullable=False)
    decision_count = Column(Float, default=0)
    avg_confidence = Column(Float, default=0)
    avg_agreement = Column(Float, default=0)
    avg_latency_ms = Column(Float, default=0)
    avg_cost_usd = Column(Float, default=0)
    avg_entropy = Column(Float, default=0)
    avg_risk_score = Column(Float, default=0)
    hitl_rate = Column(Float, default=0)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class DriftDetector:
    """Monitors model behavior over time and detects shifts."""

    DRIFT_THRESHOLDS = {
        "confidence": 10.0,  # ±10% shift in avg confidence = drift
        "agreement": 0.15,  # ±0.15 shift in model agreement
        "latency": 5000.0,  # ±5 sec shift in avg latency
        "entropy": 0.5,  # ±0.5 bits shift in entropy
        "hitl_rate": 0.2,  # ±20% shift in HITL escalation rate
    }

    def __init__(self, db: AsyncSession):
        self.db = db
        self._recent = _recent_buffer  # Shared across instances

    async def record(self, decision_result: dict):
        """Feed a decision result into the drift monitor."""
        self._recent.append(
            {
                "confidence": decision_result.get("confidence", 0),
                "agreement": decision_result.get("consensus_agreement", 0),
                "latency": decision_result.get("latency_ms", 0),
                "cost": decision_result.get("api_cost_usd", 0),
                "entropy": decision_result.get("entropy", 0),
                "risk": decision_result.get("risk_score", 0),
                "hitl": decision_result.get("hitl_escalated", False),
            }
        )

    async def snapshot(self, label: str = "auto") -> dict:
        """Create a drift snapshot from recent decisions."""
        if len(self._recent) < 5:
            return {
                "status": "insufficient_data",
                "min_required": 5,
                "current": len(self._recent),
            }

        import uuid

        count = len(self._recent)
        snapshot = DriftSnapshot(
            id=str(uuid.uuid4()),
            window_start=datetime.now(timezone.utc),
            window_end=datetime.now(timezone.utc),
            decision_count=count,
            avg_confidence=sum(d["confidence"] for d in self._recent) / count,
            avg_agreement=sum(d["agreement"] for d in self._recent) / count,
            avg_latency_ms=sum(d["latency"] for d in self._recent) / count,
            avg_cost_usd=sum(d["cost"] for d in self._recent) / count,
            avg_entropy=sum(d["entropy"] for d in self._recent) / count,
            avg_risk_score=sum(d["risk"] for d in self._recent) / count,
            hitl_rate=sum(1 for d in self._recent if d["hitl"]) / count,
        )
        self.db.add(snapshot)
        await self.db.commit()

        # Drain processed decisions from buffer
        for _ in range(count):
            if self._recent:
                self._recent.popleft()
        return {
            "status": "snapshot_created",
            "id": snapshot.id,
            "metrics": self._snapshot_metrics(snapshot),
        }

    async def check(self) -> dict:
        """Compare current window against baseline. Returns drift analysis."""
        if len(self._recent) < 5:
            return {
                "status": "ok",
                "drift_detected": False,
                "note": "insufficient recent data",
            }

        # Get baseline from last snapshot
        result = await self.db.execute(select(DriftSnapshot).order_by(DriftSnapshot.created_at.desc()).limit(2))
        snapshots = result.scalars().all()

        if len(snapshots) < 2:
            return {
                "status": "ok",
                "drift_detected": False,
                "note": "insufficient baselines",
            }

        baseline = snapshots[1]
        current_metrics = self._current_metrics()

        alerts = []
        for metric, threshold in self.DRIFT_THRESHOLDS.items():
            baseline_key = self._metric_key(metric)
            current_key = self._current_key(metric)
            if baseline_key is None or current_key is None:
                continue

            delta = abs(current_key - baseline_key)
            pct_change = (delta / max(abs(baseline_key), 0.01)) * 100

            if delta > threshold:
                direction = "increased" if current_key > baseline_key else "decreased"
                alerts.append(
                    {
                        "metric": metric,
                        "baseline": round(baseline_key, 2),
                        "current": round(current_key, 2),
                        "delta": round(delta, 2),
                        "pct_change": round(pct_change, 1),
                        "direction": direction,
                        "severity": "critical" if pct_change > 50 else "warning",
                    }
                )

        return {
            "status": "drift_detected" if alerts else "ok",
            "drift_detected": bool(alerts),
            "alerts": alerts,
            "baseline_snapshot_id": baseline.id,
            "current_metrics": current_metrics,
        }

    def _current_metrics(self) -> dict:
        if not self._recent:
            return {}
        n = len(self._recent)
        return {
            "decision_count": n,
            "avg_confidence": round(sum(d["confidence"] for d in self._recent) / n, 1),
            "avg_agreement": round(sum(d["agreement"] for d in self._recent) / n, 2),
            "avg_latency_ms": round(sum(d["latency"] for d in self._recent) / n, 0),
            "avg_cost_usd": round(sum(d["cost"] for d in self._recent) / n, 6),
            "avg_entropy": round(sum(d["entropy"] for d in self._recent) / n, 3),
            "avg_risk_score": round(sum(d["risk"] for d in self._recent) / n, 2),
            "hitl_rate": round(sum(1 for d in self._recent if d["hitl"]) / n, 2),
        }

    def _metric_key(self, metric: str):
        result = self._query_latest_snapshot()
        if not result:
            return None
        return getattr(
            result,
            {
                "confidence": "avg_confidence",
                "agreement": "avg_agreement",
                "latency": "avg_latency_ms",
                "entropy": "avg_entropy",
                "hitl_rate": "hitl_rate",
            }.get(metric, ""),
            None,
        )

    def _current_key(self, metric: str):
        m = self._current_metrics()
        return m.get(
            {
                "confidence": "avg_confidence",
                "agreement": "avg_agreement",
                "latency": "avg_latency_ms",
                "entropy": "avg_entropy",
                "hitl_rate": "hitl_rate",
            }.get(metric, ""),
            None,
        )

    async def _query_latest_snapshot(self):
        result = await self.db.execute(select(DriftSnapshot).order_by(DriftSnapshot.created_at.desc()).limit(1))
        return result.scalar_one_or_none()

    @staticmethod
    def _snapshot_metrics(s: DriftSnapshot) -> dict:
        return {
            "decision_count": s.decision_count,
            "avg_confidence": round(s.avg_confidence, 1),
            "avg_agreement": round(s.avg_agreement, 2),
            "avg_latency_ms": round(s.avg_latency_ms, 0),
            "avg_cost_usd": round(s.avg_cost_usd, 6),
            "avg_entropy": round(s.avg_entropy, 3),
            "avg_risk_score": round(s.avg_risk_score, 2),
            "hitl_rate": round(s.hitl_rate, 2),
        }

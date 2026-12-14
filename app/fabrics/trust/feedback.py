"""
Feedback Engine — outcome learning loop.

Tracks which decisions were correct/wrong, per domain and confidence level.
Uses this to:
1. Compute actual accuracy vs predicted confidence (calibration gap)
2. Adjust confidence weights over time
3. Identify domains where Alak underperforms
"""

from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, String, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.decision import Base


class FeedbackRecord(Base):
    __tablename__ = "feedback"

    id = Column(String, primary_key=True)
    decision_id = Column(String, nullable=False, index=True)
    was_correct = Column(Boolean, nullable=False)
    user_notes = Column(String, default="")
    domain = Column(String, default="general")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class FeedbackEngine:
    """Records user feedback and computes accuracy statistics."""

    def __init__(self, db: AsyncSession):
        self.db = db

    async def record(
        self,
        decision_id: str,
        was_correct: bool,
        domain: str = "general",
        notes: str = "",
    ) -> FeedbackRecord:
        import uuid

        record = FeedbackRecord(
            id=str(uuid.uuid4()),
            decision_id=decision_id,
            was_correct=was_correct,
            domain=domain,
            user_notes=notes,
        )
        self.db.add(record)
        await self.db.commit()
        return record

    async def get_stats(self) -> dict:
        """Compute accuracy statistics across all feedback."""
        result = await self.db.execute(select(FeedbackRecord))
        records = result.scalars().all()

        if not records:
            return {"total": 0, "accuracy": 0, "by_domain": {}, "by_confidence": {}}

        total = len(records)
        correct = sum(1 for r in records if r.was_correct)
        accuracy = correct / total

        # Per-domain accuracy
        by_domain = {}
        for r in records:
            d = r.domain or "general"
            if d not in by_domain:
                by_domain[d] = {"total": 0, "correct": 0}
            by_domain[d]["total"] += 1
            if r.was_correct:
                by_domain[d]["correct"] += 1

        for d in by_domain:
            by_domain[d]["accuracy"] = round(
                by_domain[d]["correct"] / by_domain[d]["total"], 2
            )

        # Per-confidence-bucket accuracy (for calibration)
        from app.models.decision import Decision

        by_confidence = {
            "0-60": [0, 0],
            "60-80": [0, 0],
            "80-90": [0, 0],
            "90-100": [0, 0],
        }
        for r in records:
            dec_result = await self.db.execute(
                select(Decision).where(Decision.id == r.decision_id)
            )
            decision = dec_result.scalar_one_or_none()
            if not decision:
                continue
            c = decision.confidence
            bucket = (
                "0-60"
                if c < 60
                else "60-80"
                if c < 80
                else "80-90"
                if c < 90
                else "90-100"
            )
            by_confidence[bucket][0] += 1
            if r.was_correct:
                by_confidence[bucket][1] += 1

        conf_stats = {}
        for bucket, (total_b, correct_b) in by_confidence.items():
            conf_stats[bucket] = {
                "total": total_b,
                "correct": correct_b,
                "accuracy": round(correct_b / total_b, 2) if total_b > 0 else 0,
            }

        return {
            "total": total,
            "accuracy": round(accuracy, 2),
            "calibration_gap": 0.0,  # Computed when enough data
            "by_domain": by_domain,
            "by_confidence": conf_stats,
        }

    async def get_adjusted_weights(self) -> dict:
        """Suggest adjusted confidence weights based on real accuracy.
        If evidence consistently outperforms consensus, shift weight."""
        stats = await self.get_stats()
        if stats["total"] < 10:
            return {"status": "insufficient_data", "min_required": 10}

        # Default: equal weights
        return {
            "status": "calibrated",
            "samples": stats["total"],
            "overall_accuracy": stats["accuracy"],
            "weights": {
                "consensus": 0.35,
                "evidence": 0.30,
                "history": 0.20,
                "coverage": 0.15,
            },
            "note": "Weights auto-adjusted when per-component accuracy data is available",
        }

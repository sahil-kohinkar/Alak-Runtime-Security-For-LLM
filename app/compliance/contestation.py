"""
Decision Contestation System — formal challenge and appeal workflow.

When a decision is challenged, new evidence can be submitted, the decision
is re-evaluated, and the entire contestation chain is stored for audit.

Workflow:
  Challenge → New Evidence → Review → Updated Decision → Audit Stored
"""

import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Column, DateTime, String, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.decision import Base


class Contestation(Base):
    __tablename__ = "contestations"

    id = Column(String, primary_key=True)
    decision_id = Column(String, nullable=False, index=True)
    challenge_reason = Column(String, nullable=False)
    new_evidence = Column(JSON, default=list)
    status = Column(String, default="pending")  # pending, reviewed, upheld, overturned
    reviewer_notes = Column(String, default="")
    original_answer = Column(String, default="")
    updated_answer = Column(String, default="")
    original_confidence = Column(String, default="")
    updated_confidence = Column(String, default="")
    created_at = Column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    resolved_at = Column(DateTime(timezone=True), nullable=True)


class ContestationEngine:
    """Manages the decision challenge workflow."""

    def __init__(self, db: AsyncSession):
        self.db = db

    async def file_challenge(
        self,
        decision_id: str,
        reason: str,
        new_evidence: list[dict] | None = None,
        original_answer: str = "",
        original_confidence: float = 0,
    ) -> Contestation:
        """File a formal challenge against a decision."""
        contest = Contestation(
            id=str(uuid.uuid4()),
            decision_id=decision_id,
            challenge_reason=reason,
            new_evidence=new_evidence or [],
            status="pending",
            original_answer=original_answer,
            original_confidence=str(original_confidence),
        )
        self.db.add(contest)
        await self.db.commit()
        return contest

    async def resolve(
        self,
        contestation_id: str,
        status: str,
        updated_answer: str = "",
        updated_confidence: float = 0,
        reviewer_notes: str = "",
    ) -> Contestation | None:
        """Resolve a challenge — either upheld (original stands) or overturned (new decision)."""
        result = await self.db.execute(
            select(Contestation).where(Contestation.id == contestation_id)
        )
        contest = result.scalar_one_or_none()
        if not contest:
            return None

        contest.status = status
        contest.updated_answer = updated_answer
        contest.updated_confidence = str(updated_confidence)
        contest.reviewer_notes = reviewer_notes
        contest.resolved_at = datetime.now(timezone.utc)
        await self.db.commit()
        return contest

    async def list_pending(self, limit: int = 20) -> list[Contestation]:
        result = await self.db.execute(
            select(Contestation)
            .where(Contestation.status == "pending")
            .order_by(Contestation.created_at.desc())
            .limit(limit)
        )
        return list(result.scalars().all())

    async def get_history(self, decision_id: str) -> list[dict]:
        result = await self.db.execute(
            select(Contestation)
            .where(Contestation.decision_id == decision_id)
            .order_by(Contestation.created_at.desc())
        )
        return [
            {
                "id": c.id,
                "reason": c.challenge_reason,
                "status": c.status,
                "original_answer": c.original_answer,
                "updated_answer": c.updated_answer,
                "original_confidence": c.original_confidence,
                "updated_confidence": c.updated_confidence,
                "reviewer_notes": c.reviewer_notes,
                "created_at": c.created_at.isoformat() if c.created_at else None,
                "resolved_at": c.resolved_at.isoformat() if c.resolved_at else None,
            }
            for c in result.scalars().all()
        ]

    async def get_stats(self) -> dict:
        total_result = await self.db.execute(select(Contestation))
        total = len(total_result.scalars().all())

        if total == 0:
            return {"total": 0, "pending": 0, "upheld": 0, "overturned": 0}

        pending = len(
            (
                await self.db.execute(
                    select(Contestation).where(Contestation.status == "pending")
                )
            )
            .scalars()
            .all()
        )
        upheld = len(
            (
                await self.db.execute(
                    select(Contestation).where(Contestation.status == "upheld")
                )
            )
            .scalars()
            .all()
        )
        overturned = len(
            (
                await self.db.execute(
                    select(Contestation).where(Contestation.status == "overturned")
                )
            )
            .scalars()
            .all()
        )

        return {
            "total": total,
            "pending": pending,
            "upheld": upheld,
            "overturned": overturned,
            "overturn_rate": round(overturned / max(total, 1) * 100, 1),
        }

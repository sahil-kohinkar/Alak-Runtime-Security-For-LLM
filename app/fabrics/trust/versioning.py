"""
Decision Versioning — tracks when and why decisions change over time.

When the same or similar query is asked at different times, Alak records
version history with context, model votes, and confidence shifts.

Gap: "No system to track when/why a decision changed over time.
Critical for debugging, legal audit, and trust regression."
"""

import hashlib
import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Column, DateTime, Float, Integer, String, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.decision import Base


class DecisionVersion(Base):
    __tablename__ = "decision_versions"

    id = Column(String, primary_key=True)
    query_hash = Column(String, nullable=False, index=True)  # SHA256 of lowercase query
    query_text = Column(String, nullable=False)
    version = Column(Integer, default=1)
    decision_id = Column(String, nullable=False)
    prev_decision_id = Column(String, default="")
    answer = Column(String, nullable=False)
    confidence = Column(Float, default=0)
    risk = Column(String, default="")
    risk_score = Column(Float, default=0)
    consensus_agreement = Column(Float, default=0)
    model_votes = Column(JSON, default=list)
    latency_ms = Column(Integer, default=0)
    api_cost_usd = Column(Float, default=0)
    change_summary = Column(
        String, default=""
    )  # "confidence_increased", "answer_changed", etc.
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class DecisionVersioner:
    """Tracks version history for each decision query."""

    def __init__(self, db: AsyncSession):
        self.db = db

    @staticmethod
    def hash_query(query: str) -> str:
        return hashlib.sha256(query.lower().strip().encode()).hexdigest()[:16]

    async def record_version(self, result: dict) -> DecisionVersion | None:
        """Record this decision as a version. Returns the new version record,
        or None if this query has no prior versions and this is v1."""
        query = result.get("query", "")
        qhash = self.hash_query(query)

        # Find previous versions
        prev_query = await self.db.execute(
            select(DecisionVersion)
            .where(DecisionVersion.query_hash == qhash)
            .order_by(DecisionVersion.version.desc())
            .limit(1)
        )
        prev = prev_query.scalar_one_or_none()

        version_num = (prev.version + 1) if prev else 1
        prev_did = prev.decision_id if prev else ""

        # Compute change summary
        changes = []
        if prev:
            if prev.answer != result.get("answer", ""):
                changes.append("answer_changed")
            if abs(prev.confidence - result.get("confidence", 0)) > 10:
                direction = (
                    "increased"
                    if result.get("confidence", 0) > prev.confidence
                    else "decreased"
                )
                changes.append(f"confidence_{direction}")
            if prev.risk != result.get("risk", ""):
                changes.append(
                    f"risk_changed_from_{prev.risk}_to_{result.get('risk', '')}"
                )

        version = DecisionVersion(
            id=str(uuid.uuid4()),
            query_hash=qhash,
            query_text=query,
            version=version_num,
            decision_id=result.get("decision_id", str(uuid.uuid4())),
            prev_decision_id=prev_did,
            answer=result.get("answer", ""),
            confidence=result.get("confidence", 0),
            risk=result.get("risk", ""),
            risk_score=result.get("risk_score", 0),
            consensus_agreement=result.get("consensus_agreement", 0),
            model_votes=result.get("model_consensus", []),
            latency_ms=result.get("latency_ms", 0),
            api_cost_usd=result.get("api_cost_usd", 0),
            change_summary="; ".join(changes)
            if changes
            else "no_change"
            if prev
            else "first_version",
        )
        self.db.add(version)
        await self.db.commit()
        return version

    async def get_history(self, query: str) -> list[dict]:
        """Get version history for a query."""
        qhash = self.hash_query(query)
        result = await self.db.execute(
            select(DecisionVersion)
            .where(DecisionVersion.query_hash == qhash)
            .order_by(DecisionVersion.version.desc())
        )
        versions = result.scalars().all()
        return [
            {
                "version": v.version,
                "decision_id": v.decision_id,
                "answer": v.answer,
                "confidence": v.confidence,
                "risk": v.risk,
                "change": v.change_summary,
                "latency_ms": v.latency_ms,
                "cost_usd": v.api_cost_usd,
                "created_at": v.created_at.isoformat() if v.created_at else None,
            }
            for v in versions
        ]

    async def get_changed_decisions(self, limit: int = 20) -> list[dict]:
        """Get decisions where the answer changed between versions."""
        result = await self.db.execute(
            select(DecisionVersion)
            .where(DecisionVersion.change_summary.like("%answer_changed%"))
            .order_by(DecisionVersion.created_at.desc())
            .limit(limit)
        )
        versions = result.scalars().all()
        return [
            {
                "query": v.query_text[:100],
                "version": v.version,
                "previous_answer": "",  # Would query prev version
                "new_answer": v.answer,
                "confidence": v.confidence,
                "created_at": v.created_at.isoformat() if v.created_at else None,
            }
            for v in versions
        ]

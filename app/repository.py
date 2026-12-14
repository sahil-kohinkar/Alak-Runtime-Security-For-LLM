"""Decision Repository — persists Oracle decisions to database."""

from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.decision import Decision


class DecisionRepository:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def save(self, result: dict, tenant_id: str = "default") -> Decision:
        ta = result.get("threat_assessment", {})
        decision = Decision(
            id=result.get("decision_id", str(uuid4())),
            tenant_id=tenant_id,
            query=result["query"],
            answer=result["answer"],
            confidence=result["confidence"],
            confidence_lower=result.get("confidence_interval", [0, 0])[0],
            confidence_upper=result.get("confidence_interval", [0, 0])[1],
            risk=result["risk"],
            risk_score=result["risk_score"],
            entropy=result["entropy"],
            entropy_outcomes=result.get("entropy_outcomes", {}),
            model_consensus=result.get("model_consensus", []),
            consensus_agreement=result.get("consensus_agreement", 0),
            threat_score=ta.get("overall_threat_score", 0),
            threat_details=ta,
            evidence=result.get("evidence", []),
            graph_coverage=result.get("graph_coverage", 0),
            latency_ms=result.get("latency_ms", 0),
            api_cost_usd=result.get("api_cost_usd", 0),
            hitl_escalated=result.get("hitl_escalated", False),
            domain=result.get("context", {}).get("domain")
            if "context" in result
            else None,
            tier_used=result.get("tier", None),
            context_id=result.get("context_id", None),
        )
        self.db.add(decision)
        await self.db.commit()
        return decision

    async def get(self, decision_id: str) -> Decision | None:
        result = await self.db.execute(
            select(Decision).where(Decision.id == decision_id)
        )
        return result.scalar_one_or_none()

    async def list_recent(
        self, limit: int = 50, tenant_id: str = "default"
    ) -> list[Decision]:
        result = await self.db.execute(
            select(Decision)
            .where(Decision.tenant_id == tenant_id)
            .order_by(Decision.created_at.desc())
            .limit(limit)
        )
        return list(result.scalars().all())

    async def list_flagged(
        self, limit: int = 20, tenant_id: str = "default"
    ) -> list[Decision]:
        result = await self.db.execute(
            select(Decision)
            .where(Decision.hitl_escalated == True, Decision.tenant_id == tenant_id)
            .order_by(Decision.created_at.desc())
            .limit(limit)
        )
        return list(result.scalars().all())

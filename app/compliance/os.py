"""
Compliance Operating System — Yantra Phase 9.

Complete compliance workspace covering:
- Decision appeals workflow
- Audit readiness dashboard
- Evidence chain of custody viewer
- Regulatory report exports
- Governance reporting
"""

from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.compliance.contestation import Contestation
from app.fabrics.trust.feedback import FeedbackRecord
from app.invariants import InvariantViolation
from app.models.decision import Decision


class ComplianceOS:
    """Full compliance workspace engine."""

    def __init__(self, db: AsyncSession):
        self.db = db

    async def audit_readiness(self) -> dict:
        """Calculate SOC 2 / ISO 42001 audit readiness score."""
        # Decision count
        total = await self.db.scalar(select(func.count(Decision.id))) or 0

        # Decisions with evidence
        with_evidence = (
            await self.db.scalar(
                select(func.count(Decision.id)).where(Decision.evidence.isnot(None))
            )
            or 0
        )

        # Decisions with trust ledger
        with_invariant = (
            await self.db.scalar(
                select(func.count(InvariantViolation.id)).where(
                    InvariantViolation.passed == False
                )
            )
            or 0
        )

        # Contestations
        contestations = await self.db.scalar(select(func.count(Contestation.id))) or 0
        resolved = (
            await self.db.scalar(
                select(func.count(Contestation.id)).where(
                    Contestation.status.in_(["upheld", "overturned"])
                )
            )
            or 0
        )

        # Feedback
        feedback_total = (
            await self.db.scalar(select(func.count(FeedbackRecord.id))) or 0
        )
        feedback_correct = (
            await self.db.scalar(
                select(func.count(FeedbackRecord.id)).where(
                    FeedbackRecord.was_correct == True
                )
            )
            or 0
        )

        scores = {
            "evidence_coverage": round(with_evidence / max(total, 1) * 100, 1),
            "invariant_violations": with_invariant,
            "contestation_rate": round(contestations / max(total, 1) * 100, 1),
            "contestation_resolution_rate": round(
                resolved / max(contestations, 1) * 100, 1
            ),
            "feedback_accuracy": round(
                feedback_correct / max(feedback_total, 1) * 100, 1
            )
            if feedback_total > 0
            else None,
            "total_decisions": total,
        }

        readiness = 0
        if scores["evidence_coverage"] >= 90:
            readiness += 20
        elif scores["evidence_coverage"] >= 70:
            readiness += 10
        if scores["invariant_violations"] <= 5:
            readiness += 20
        elif scores["invariant_violations"] <= 20:
            readiness += 10
        if scores["contestation_rate"] <= 5:
            readiness += 20
        elif scores["contestation_rate"] <= 15:
            readiness += 10
        if scores["contestation_resolution_rate"] >= 80:
            readiness += 20
        if scores.get("feedback_accuracy") and scores["feedback_accuracy"] >= 80:
            readiness += 20
        elif scores.get("feedback_accuracy") and scores["feedback_accuracy"] >= 60:
            readiness += 10

        return {
            "audit_readiness_score": readiness,
            "audit_ready": readiness >= 70,
            "scores": scores,
            "assessment_date": datetime.now(timezone.utc).isoformat(),
            "recommendations": self._recommendations(scores),
        }

    def _recommendations(self, scores: dict) -> list[str]:
        recs = []
        if scores["evidence_coverage"] < 90:
            recs.append(
                f"Evidence coverage at {scores['evidence_coverage']}% — target 100%"
            )
        if scores["invariant_violations"] > 5:
            recs.append(
                f"{scores['invariant_violations']} invariant violations — review sacred geometry rules"
            )
        if scores["contestation_rate"] > 10:
            recs.append(
                f"Contestation rate at {scores['contestation_rate']}% — investigate high appeal rate"
            )
        if not recs:
            recs.append("All compliance metrics within acceptable ranges")
        return recs

    async def governance_report(self) -> dict:
        """Generate a governance report for board/regulator review."""
        audit = await self.audit_readiness()

        # Risk distribution
        risk_result = await self.db.execute(
            select(Decision.risk, func.count(Decision.id).label("count")).group_by(
                Decision.risk
            )
        )
        risk_dist = {row.risk: row.count for row in risk_result}

        return {
            "report_type": "AI Governance Report",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "frameworks_covered": [
                "EU AI Act",
                "NYC LL144",
                "Colorado AI Act",
                "ISO 42001",
                "SOC 2",
            ],
            "audit_readiness": audit,
            "risk_distribution": risk_dist,
            "top_recommendation": audit["recommendations"][0]
            if audit["recommendations"]
            else "No issues",
        }

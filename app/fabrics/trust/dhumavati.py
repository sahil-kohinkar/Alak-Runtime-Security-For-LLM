"""
Dhumavati Engine — Yantra Phase 4.

Predicts why decisions will fail BEFORE execution.
Named after the Mahavidya goddess of failure and decay.

Inputs:  Decision, Evidence, Power Graph, Historical Outcomes
Outputs: Top Failure Modes, Failure Probability, Critical Dependency Chain,
         Earliest Failure Point, Mitigation Recommendations

Game-changer: No AI middleware competitor does this. This is the moat.
"""

from datetime import datetime, timezone

from sqlalchemy import JSON, Column, DateTime, Float, String, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.decision import Base


class FailurePrediction(Base):
    __tablename__ = "failure_predictions"

    id = Column(String, primary_key=True)
    decision_id = Column(String, nullable=False, index=True)
    overall_failure_probability = Column(Float, default=0)
    risk_escalation_score = Column(Float, default=0)
    dependency_fragility_score = Column(Float, default=0)
    evidence_decay_score = Column(Float, default=0)
    confidence_volatility_score = Column(Float, default=0)
    failure_modes = Column(JSON, default=list)
    mitigation_steps = Column(JSON, default=list)
    created_at = Column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class DhumavatiEngine:
    """Predicts decision failure modes before execution."""

    # Failure mode generators
    FAILURE_MODES = {
        "regulatory": {
            "name": "Regulatory Rejection",
            "description": "Decision may violate regulatory requirements",
            "check": lambda d: (
                d.get("risk") in ("high", "critical") and not d.get("compliant", True)
            ),
            "probability_factor": 0.7,
        },
        "dependency_break": {
            "name": "Dependency Chain Break",
            "description": "Critical dependency in graph has weak or decaying relationship",
            "check": lambda d: d.get("graph_coverage", 1.0) < 0.3,
            "probability_factor": 0.5,
        },
        "evidence_decay": {
            "name": "Evidence Staleness",
            "description": "Key evidence items are based on stale or outdated relationships",
            "check": lambda d: any(
                e.get("relevance", 0) < 0.4 for e in d.get("evidence", [])
            ),
            "probability_factor": 0.4,
        },
        "confidence_volatility": {
            "name": "Confidence Instability",
            "description": "Model agreement is low, indicating divided opinion",
            "check": lambda d: d.get("consensus_agreement", 1.0) < 0.6,
            "probability_factor": 0.5,
        },
        "cold_domain": {
            "name": "Domain Knowledge Gap",
            "description": "Limited historical data for this domain — uncharted territory",
            "check": lambda d: d.get("cold_start", False),
            "probability_factor": 0.6,
        },
        "bias_detected": {
            "name": "Potential Cognitive Bias",
            "description": "Decision shows signs of overconfidence given available evidence",
            "check": lambda d: (
                d.get("confidence", 0) > 80 and len(d.get("evidence", [])) < 3
            ),
            "probability_factor": 0.45,
        },
        "cost_burden": {
            "name": "Cost Exceeds Expected Value",
            "description": "Decision cost is high relative to confidence and evidence quality",
            "check": lambda d: (
                d.get("api_cost_usd", 0) > 0.01 and d.get("confidence", 0) < 70
            ),
            "probability_factor": 0.3,
        },
        "reversal_risk": {
            "name": "Historical Reversal Pattern",
            "description": "Similar past decisions were later overturned",
            "check": lambda d: d.get("reversal_risk", False),
            "probability_factor": 0.65,
        },
    }

    # Mitigation strategies per failure mode
    MITIGATIONS = {
        "regulatory": [
            "Run full compliance assessment before proceeding",
            "Consult legal team for regulatory review",
            "Add human-in-the-loop approval gate",
        ],
        "dependency_break": [
            "Verify all critical graph dependencies before execution",
            "Add monitoring for key relationship health",
            "Establish backup dependencies for critical paths",
        ],
        "evidence_decay": [
            "Refresh stale evidence sources",
            "Add verification timestamps to evidence items",
            "Increase evidence collection budget for this domain",
        ],
        "confidence_volatility": [
            "Seek additional model consensus",
            "Escalate to Oracle Senate for debate",
            "Increase confidence threshold for this decision type",
        ],
        "cold_domain": [
            "Run pilot study before full commitment",
            "Seed domain knowledge graph with expert input",
            "Set lower confidence thresholds until data accumulates",
        ],
        "bias_detected": [
            "Request second opinion from alternate model ensemble",
            "Cross-reference with historical outcomes in similar domains",
            "Add explicit overconfidence check to review workflow",
        ],
        "cost_burden": [
            "Consider cheaper model tiering for initial assessment",
            "Cache similar queries to reduce repeat costs",
            "Evaluate if the marginal confidence gain justifies the cost",
        ],
        "reversal_risk": [
            "Review timeline of previous reversals for pattern analysis",
            "Add decision review checkpoint before final execution",
            "Document why this decision differs from reversed precedents",
        ],
    }

    def __init__(self, db: AsyncSession | None = None):
        self.db = db

    def predict(self, decision_result: dict) -> dict:
        """Analyze a decision and predict failure modes before execution."""
        failure_modes = []
        active_failures = []

        for mode_key, mode in self.FAILURE_MODES.items():
            if mode["check"](decision_result):
                prob = mode["probability_factor"]
                mitigation = self.MITIGATIONS.get(mode_key, [])
                active_failures.append(
                    {
                        "failure_mode": mode["name"],
                        "description": mode["description"],
                        "probability": round(prob, 2),
                        "severity": "critical" if prob > 0.5 else "warning",
                        "mitigations": mitigation[:3],
                    }
                )
                failure_modes.append(mode_key)

        # ═══ SUMMARY METRICS ═══

        # Risk escalation: high risk + low agreement = escalation risk
        risk_score = (1.0 - decision_result.get("consensus_agreement", 0.5)) * 0.5
        if decision_result.get("risk") in ("high", "critical"):
            risk_score += 0.3

        # Dependency fragility: low graph coverage + cold start
        dep_score = (1.0 - decision_result.get("graph_coverage", 0.5)) * 0.5
        if decision_result.get("cold_start", False):
            dep_score += 0.3

        # Evidence decay: low-relevance evidence items
        evidence = decision_result.get("evidence", [])
        decay_score = 0.0
        if evidence:
            avg_relevance = sum(e.get("relevance", 0.5) for e in evidence) / len(
                evidence
            )
            decay_score = (1.0 - avg_relevance) * 0.4
        else:
            decay_score = 0.6

        # Confidence volatility: disagreement among models
        volatility = 1.0 - decision_result.get("consensus_agreement", 1.0)

        # Overall failure probability (weighted composite)
        overall = round(
            risk_score * 0.30
            + dep_score * 0.25
            + decay_score * 0.20
            + volatility * 0.25,
            2,
        )

        # Generate narrative recommendations
        recommendations = self._generate_recommendations(active_failures, overall)

        result = {
            "decision_id": decision_result.get("decision_id", ""),
            "overall_failure_probability": overall,
            "risk_level": "critical"
            if overall > 0.6
            else "high"
            if overall > 0.4
            else "medium"
            if overall > 0.2
            else "low",
            "component_scores": {
                "risk_escalation": round(risk_score, 2),
                "dependency_fragility": round(dep_score, 2),
                "evidence_decay": round(decay_score, 2),
                "confidence_volatility": round(volatility, 2),
            },
            "failure_modes": active_failures,
            "top_failure_mode": active_failures[0]["failure_mode"]
            if active_failures
            else "none",
            "recommendation": recommendations[0]
            if recommendations
            else "Decision looks robust based on available analysis.",
            "all_recommendations": recommendations,
        }

        return result

    async def _persist_prediction(self, result: dict, prediction: dict):
        """Persist failure prediction in its own DB session."""
        import uuid

        from app.database import async_session

        async with async_session() as db:
            p = FailurePrediction(
                id=str(uuid.uuid4()),
                decision_id=result.get("decision_id", "unknown"),
                overall_failure_probability=prediction["overall_failure_probability"],
                risk_escalation_score=prediction["component_scores"]["risk_escalation"],
                dependency_fragility_score=prediction["component_scores"][
                    "dependency_fragility"
                ],
                evidence_decay_score=prediction["component_scores"]["evidence_decay"],
                confidence_volatility_score=prediction["component_scores"][
                    "confidence_volatility"
                ],
                failure_modes=[f["failure_mode"] for f in prediction["failure_modes"]],
                mitigation_steps=prediction.get("all_recommendations", []),
            )
            db.add(p)
            await db.commit()

    def _generate_recommendations(
        self, failures: list[dict], overall: float
    ) -> list[str]:
        """Generate prioritized, actionable recommendations."""
        recs = []

        if overall > 0.6:
            recs.append(
                "⚠️ HIGH FAILURE RISK: Consider delaying this decision and gathering more evidence."
            )

        failures_sorted = sorted(failures, key=lambda f: -f["probability"])
        for f in failures_sorted[:3]:
            if f["mitigations"]:
                recs.append(f"[{f['failure_mode']}] {f['mitigations'][0]}")

        if overall <= 0.2:
            recs.append(
                "✓ Low failure risk. Decision can proceed with standard monitoring."
            )

        return recs

    async def get_stats(self) -> dict:
        """Get aggregated failure prediction statistics."""
        from app.database import async_session

        async with async_session() as db:
            result = await db.execute(
                select(FailurePrediction)
                .order_by(FailurePrediction.created_at.desc())
                .limit(50)
            )
            preds = result.scalars().all()

        if not preds:
            return {"total": 0, "by_risk": {}, "avg_failure_prob": 0}

        by_risk = {}
        for p in preds:
            level = (
                "critical"
                if p.overall_failure_probability > 0.6
                else "high"
                if p.overall_failure_probability > 0.4
                else "medium"
                if p.overall_failure_probability > 0.2
                else "low"
            )
            by_risk[level] = by_risk.get(level, 0) + 1

        return {
            "total": len(preds),
            "avg_failure_probability": round(
                sum(p.overall_failure_probability for p in preds) / len(preds), 2
            ),
            "by_risk": by_risk,
            "most_common_failure_mode": self._most_common_mode(preds),
        }

    @staticmethod
    def _most_common_mode(preds) -> dict | None:
        from collections import Counter

        all_modes = []
        for p in preds:
            all_modes.extend(p.failure_modes or [])
        if not all_modes:
            return None
        top = Counter(all_modes).most_common(1)[0]
        return {"mode": top[0], "count": top[1]}

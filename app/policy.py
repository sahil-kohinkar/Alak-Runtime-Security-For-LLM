"""
Policy Engine — Post-Yantra Phase 2.

Converts Oracle into a programmable governance engine.
Replaces hardcoded thresholds with configurable WHEN/THEN rules.

Policy Types: trust, risk, routing, cost, compliance, approval, security, escalation

Example: WHEN Risk > 75 AND Country == "EU" THEN Require Human Approval
"""

import re
from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, String, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.decision import Base


class Policy(Base):
    __tablename__ = "policies"

    id = Column(String, primary_key=True)
    name = Column(String, nullable=False)
    policy_type = Column(
        String, nullable=False
    )  # trust, risk, routing, compliance, approval
    condition = Column(String, nullable=False)  # "risk > 75 AND confidence < 80"
    action = Column(
        String, nullable=False
    )  # "require_human_approval", "block", "escalate"
    priority = Column(String, default="medium")  # critical, high, medium, low
    enabled = Column(String, default="true")
    created_at = Column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class PolicyEvaluationResult(Base):
    __tablename__ = "policy_evaluations"

    id = Column(String, primary_key=True)
    decision_id = Column(String, nullable=False, index=True)
    policy_id = Column(String, nullable=False)
    policy_name = Column(String, nullable=False)
    matched = Column(Boolean, default=False)
    action_taken = Column(String, default="")
    condition_detail = Column(String, default="")
    created_at = Column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class PolicyEngine:
    """WHEN/THEN rule engine with policy evaluation and tracing."""

    OPERATORS = {
        ">": lambda a, b: float(a) > float(b),
        "<": lambda a, b: float(a) < float(b),
        ">=": lambda a, b: float(a) >= float(b),
        "<=": lambda a, b: float(a) <= float(b),
        "==": lambda a, b: str(a).lower() == str(b).lower(),
        "!=": lambda a, b: str(a).lower() != str(b).lower(),
        "contains": lambda a, b: str(b).lower() in str(a).lower(),
    }

    CONTEXT_MAP = {
        "risk": lambda d: d.get("risk_score", 0),
        "risk_label": lambda d: d.get("risk", ""),
        "confidence": lambda d: d.get("confidence", 0),
        "evidence_count": lambda d: len(d.get("evidence", [])),
        "cost": lambda d: d.get("api_cost_usd", 0),
        "latency_ms": lambda d: d.get("latency_ms", 0),
        "agreement": lambda d: d.get("consensus_agreement", 0),
        "domain": lambda d: d.get("context", {}).get("domain", "general"),
        "hitl_escalated": lambda d: d.get("hitl_escalated", False),
        "cold_start": lambda d: d.get("cold_start", False),
        "threat_score": lambda d: d.get("threat_assessment", {}).get(
            "overall_threat_score", 0
        ),
        "tenant_id": lambda d: d.get("tenant_id", "default"),
        "country": lambda d: d.get("context", {}).get("country", ""),
    }

    ACTIONS = {
        "require_human_approval": {"type": "escalation", "hitl": True},
        "block": {"type": "block", "hitl": True},
        "escalate": {"type": "escalation", "hitl": True},
        "flag_for_review": {"type": "flag", "hitl": False},
        "reduce_confidence": {"type": "modify", "hitl": False},
        "require_compliance_check": {"type": "compliance", "hitl": True},
        "route_to_senate": {"type": "routing", "hitl": False},
        "allow": {"type": "allow", "hitl": False},
    }

    def __init__(self, db: AsyncSession | None = None):
        self.db = db

    def evaluate(
        self, decision_result: dict, policies: list[Policy] | None = None
    ) -> dict:
        """Evaluate a decision against all active policies."""
        if policies is None:
            policies = []

        results = []
        actions = []

        for policy in policies:
            if policy.enabled != "true":
                continue

            matched = self._evaluate_condition(policy.condition, decision_result)
            action = self.ACTIONS.get(policy.action, {"type": "unknown", "hitl": False})

            results.append(
                {
                    "policy_id": policy.id,
                    "policy_name": policy.name,
                    "policy_type": policy.policy_type,
                    "matched": matched,
                    "action": policy.action,
                    "condition": policy.condition,
                }
            )

            if matched:
                actions.append(
                    {
                        "policy": policy.name,
                        "action": policy.action,
                        "priority": policy.priority,
                        "hitl_required": action["hitl"],
                    }
                )

        # Sort actions by priority
        priority_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        actions.sort(key=lambda a: priority_order.get(a.get("priority", "medium"), 2))

        hitl_required = any(a["hitl_required"] for a in actions)

        return {
            "policies_evaluated": len(policies),
            "policies_matched": len(actions),
            "matched_rules": results,
            "actions_triggered": actions,
            "hitl_required": hitl_required,
            "block_required": any(a["action"] == "block" for a in actions),
            "evaluated_at": datetime.now(timezone.utc).isoformat(),
        }

    def _evaluate_condition(self, condition: str, data: dict) -> bool:
        """Parse and evaluate a WHEN condition string against decision data."""
        if not condition or condition.strip() == "*":
            return True

        # Split on AND/OR
        parts = re.split(r"\s+(?:AND|&&)\s+", condition, flags=re.IGNORECASE)

        for part in parts:
            part = part.strip()
            # Parse: "risk > 75"
            for op in [">=", "<=", "!=", ">", "<", "==", "contains"]:
                if op in part:
                    left, right = part.split(op, 1)
                    left = left.strip().lower()
                    right = right.strip().strip("'").strip('"').strip()

                    value = self.CONTEXT_MAP.get(left, lambda d: d.get(left, 0))(data)
                    if not self.OPERATORS.get(op, lambda a, b: False)(value, right):
                        return False  # AND condition failed
                    break

        return True

    async def get_policies(self, policy_type: str | None = None) -> list[Policy]:
        from app.database import async_session

        async with async_session() as db:
            query = select(Policy).where(Policy.enabled == "true")
            if policy_type:
                query = query.where(Policy.policy_type == policy_type)
            result = await db.execute(query.order_by(Policy.priority.asc()))
            return list(result.scalars().all())

    async def add_policy(
        self,
        name: str,
        policy_type: str,
        condition: str,
        action: str,
        priority: str = "medium",
    ) -> Policy:
        import uuid

        p = Policy(
            id=str(uuid.uuid4()),
            name=name,
            policy_type=policy_type,
            condition=condition,
            action=action,
            priority=priority,
        )
        if self.db:
            self.db.add(p)
            await self.db.commit()
        return p

    async def log_evaluation(self, decision_id: str, eval_result: dict):
        import uuid

        from app.database import async_session

        async with async_session() as db:
            for r in eval_result.get("matched_rules", []):
                e = PolicyEvaluationResult(
                    id=str(uuid.uuid4()),
                    decision_id=decision_id,
                    policy_id=r["policy_id"],
                    policy_name=r["policy_name"],
                    matched=r["matched"],
                    action_taken=r["action"],
                    condition_detail=r["condition"],
                )
                db.add(e)
            await db.commit()


# ── Default Policies (loaded at startup) ──
DEFAULT_POLICIES = [
    {
        "name": "EU AI Act High Risk",
        "type": "compliance",
        "condition": "risk_label == high AND domain == medical",
        "action": "require_human_approval",
        "priority": "critical",
    },
    {
        "name": "Low Confidence Guard",
        "type": "trust",
        "condition": "confidence < 60",
        "action": "require_human_approval",
        "priority": "high",
    },
    {
        "name": "High Threat Block",
        "type": "security",
        "condition": "threat_score > 0.7",
        "action": "block",
        "priority": "critical",
    },
    {
        "name": "Cold Domain Escalation",
        "type": "escalation",
        "condition": "cold_start == True AND risk_label == high",
        "action": "escalate",
        "priority": "high",
    },
    {
        "name": "High Cost Guard",
        "type": "cost",
        "condition": "cost > 0.01 AND confidence < 70",
        "action": "flag_for_review",
        "priority": "medium",
    },
    {
        "name": "Low Agreement Senate",
        "type": "routing",
        "condition": "agreement < 0.5 AND risk_label == high",
        "action": "route_to_senate",
        "priority": "medium",
    },
]

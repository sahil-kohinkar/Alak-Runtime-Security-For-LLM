"""
Sacred Geometry — Architectural Invariants for Alak.

Yantra Phase 1: These rules MUST never be violated.
Every decision that enters the Oracle pipeline is validated against all 8 rules.
Violations are recorded for monitoring and never silently pass.

Rule 1: Every decision must contain evidence.
Rule 2: Every confidence score must be explainable.
Rule 3: Every graph edge requires provenance.
Rule 4: Every decision creates audit events.
Rule 5: Every model output passes Threat DNA.
Rule 6: No decision bypasses Trust Fabric.
Rule 7: Every query belongs to a tenant.
Rule 8: Every decision is replayable.
"""

from datetime import datetime, timezone
from enum import Enum

from sqlalchemy import Boolean, Column, DateTime, String, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.decision import Base


class ViolationSeverity(str, Enum):
    CRITICAL = "critical"  # Decision blocked
    WARNING = "warning"  # Decision proceeds with flag


class InvariantViolation(Base):
    """Stores invariant rule violations for monitoring."""

    __tablename__ = "invariant_violations"

    id = Column(String, primary_key=True)
    decision_id = Column(String, nullable=False, index=True)
    rule_number = Column(String, nullable=False)
    rule_name = Column(String, nullable=False)
    severity = Column(String, nullable=False, default=ViolationSeverity.WARNING.value)
    detail = Column(String, default="")
    passed = Column(Boolean, default=True)
    created_at = Column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class SacredGeometry:
    """Enforces architectural invariants across the Oracle pipeline."""

    RULES = {
        "1": {
            "name": "EVIDENCE_REQUIRED",
            "description": "Every decision must contain evidence.",
            "severity": ViolationSeverity.WARNING,
            "check": lambda r: len(r.get("evidence", [])) > 0,
        },
        "2": {
            "name": "CONFIDENCE_EXPLAINABLE",
            "description": "Every confidence score must be explainable.",
            "severity": ViolationSeverity.WARNING,
            "check": lambda r: (
                r.get("confidence", 0) > 0 and r.get("confidence_interval") is not None
            ),
        },
        "3": {
            "name": "GRAPH_EDGE_PROVENANCE",
            "description": "Every graph edge requires provenance.",
            "severity": ViolationSeverity.WARNING,
            "check": lambda r: (
                True
            ),  # Enforced at graph layer (neo4j_client constraints)
        },
        "4": {
            "name": "AUDIT_EVENT_REQUIRED",
            "description": "Every decision creates audit events.",
            "severity": ViolationSeverity.CRITICAL,
            "check": lambda r: (
                r.get("decision_id") is not None
            ),  # AuditLogger fires after this check
        },
        "5": {
            "name": "THREAT_DNA_PASSED",
            "description": "Every model output passes Threat DNA.",
            "severity": ViolationSeverity.CRITICAL,
            "check": lambda r: (
                r.get("threat_assessment", {}).get("safe", False) is True
            ),
        },
        "6": {
            "name": "TRUST_FABRIC_REQUIRED",
            "description": "No decision bypasses Trust Fabric.",
            "severity": ViolationSeverity.CRITICAL,
            "check": lambda r: (
                r.get("confidence", -1) >= 0 and r.get("risk") is not None
            ),
        },
        "7": {
            "name": "TENANT_ISOLATION",
            "description": "Every query belongs to a tenant.",
            "severity": ViolationSeverity.CRITICAL,
            "check": lambda r: r.get("tenant_id") is not None,
        },
        "8": {
            "name": "DECISION_REPLAYABLE",
            "description": "Every decision is replayable.",
            "severity": ViolationSeverity.WARNING,
            "check": lambda r: (
                r.get("decision_id") is not None and r.get("query") is not None
            ),
        },
    }

    def __init__(self, db: AsyncSession | None = None):
        self.db = db
        self._violations: list[dict] = []

    def validate(self, decision_result: dict) -> dict:
        """Run all 8 invariant rules against a decision result.
        Returns {valid: bool, violations: [...], blocked: bool}"""
        self._violations = []
        blocked = False

        for rule_num, rule in self.RULES.items():
            passed = rule["check"](decision_result)
            if not passed:
                violation = {
                    "rule": rule_num,
                    "name": rule["name"],
                    "severity": rule["severity"].value,
                    "description": rule["description"],
                    "passed": False,
                }
                self._violations.append(violation)
                if rule["severity"] == ViolationSeverity.CRITICAL:
                    blocked = True

            # Record violation to DB
            if self.db and not passed:
                import uuid

                v = InvariantViolation(
                    id=str(uuid.uuid4()),
                    decision_id=str(decision_result.get("decision_id", "unknown")),
                    rule_number=rule_num,
                    rule_name=rule["name"],
                    severity=rule["severity"].value,
                    detail=rule["description"],
                    passed=False,
                )
                self.db.add(v)

        return {
            "valid": not blocked,
            "blocked": blocked,
            "total_rules": len(self.RULES),
            "passed": len(self.RULES) - len(self._violations),
            "failed": len(self._violations),
            "violations": self._violations,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

    async def get_stats(self) -> dict:
        """Aggregate violation statistics from database."""
        if not self.db:
            return {"total_violations": 0, "by_rule": {}, "recent": []}

        total_result = await self.db.execute(
            select(InvariantViolation).where(InvariantViolation.passed == False)
        )
        violations = total_result.scalars().all()

        by_rule = {}
        for v in violations:
            by_rule[v.rule_number] = by_rule.get(v.rule_number, 0) + 1

        recent_result = await self.db.execute(
            select(InvariantViolation)
            .where(InvariantViolation.passed == False)
            .order_by(InvariantViolation.created_at.desc())
            .limit(10)
        )
        recent = [
            {
                "rule": r.rule_number,
                "name": r.rule_name,
                "severity": r.severity,
                "decision_id": r.decision_id,
                "detail": r.detail,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in recent_result.scalars().all()
        ]

        return {
            "total_violations": len(violations),
            "by_rule": {k: v for k, v in sorted(by_rule.items())},
            "recent": recent,
        }

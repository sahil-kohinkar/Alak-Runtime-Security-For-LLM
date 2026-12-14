"""
EU AI Act Compliance Module — risk classification, conformity assessment,
human oversight documentation, and audit report generation.

Based on EU AI Act (Regulation 2024/1689), effective August 2026.
Focuses on Article 6 (risk classification), Article 14 (human oversight),
Article 17 (quality management), and Article 18 (documentation).
"""

from datetime import datetime, timezone
from enum import Enum


class RiskLevel(str, Enum):
    UNACCEPTABLE = "unacceptable"
    HIGH = "high"
    LIMITED = "limited"
    MINIMAL = "minimal"


class OversightLevel(str, Enum):
    HUMAN_IN_COMMAND = "human_in_command"  # Human decides, AI suggests
    HUMAN_ON_THE_LOOP = "human_on_the_loop"  # AI decides, human can override
    HUMAN_IN_THE_LOOP = "human_in_the_loop"  # AI decides, human must confirm
    AUTOMATED = "automated"  # AI decides (only for minimal risk)


class EUAIACTCompliance:
    """Assesses decisions against EU AI Act requirements."""

    HIGH_RISK_DOMAINS = {
        "medical",
        "healthcare",
        "biometric",
        "law_enforcement",
        "migration",
        "justice",
        "employment",
        "education",
        "critical_infrastructure",
        "credit_scoring",
        "insurance_underwriting",
        "finance",
        "legal",
    }

    UNACCEPTABLE_USES = {
        "social_scoring",
        "real_time_biometric_surveillance",
        "emotion_recognition_workplace",
        "predictive_policing",
    }

    @classmethod
    def classify_risk(cls, domain: str, context: dict | None = None) -> dict:
        """Classify a decision according to EU AI Act risk tiers."""
        ctx = context or {}
        domain_lower = domain.lower()

        # Check unacceptable uses
        purpose = ctx.get("purpose", "").lower()
        for banned in cls.UNACCEPTABLE_USES:
            if (
                banned.replace("_", " ") in purpose
                or banned.replace("_", " ") in domain_lower
            ):
                return {
                    "risk_level": RiskLevel.UNACCEPTABLE.value,
                    "justification": f"Prohibited under EU AI Act Article 5: {banned.replace('_', ' ')}",
                    "allowed": False,
                    "requires_oversight": OversightLevel.HUMAN_IN_COMMAND.value,
                    "mandatory_actions": [
                        "BLOCK_DECISION",
                        "NOTIFY_DPO",
                        "FILE_INCIDENT_REPORT",
                    ],
                }

        # Check high-risk domains
        for hrd in cls.HIGH_RISK_DOMAINS:
            if hrd.replace("_", " ") in domain_lower or hrd in ctx.get("tags", []):
                return {
                    "risk_level": RiskLevel.HIGH.value,
                    "justification": f"High-risk domain: {hrd.replace('_', ' ')} (EU AI Act Annex III)",
                    "allowed": True,
                    "requires_oversight": OversightLevel.HUMAN_IN_THE_LOOP.value,
                    "mandatory_actions": [
                        "CONFORMITY_ASSESSMENT_REQUIRED",
                        "HUMAN_OVERSIGHT_REQUIRED",
                        "TECHNICAL_DOCUMENTATION_REQUIRED",
                        "RISK_MANAGEMENT_SYSTEM_REQUIRED",
                    ],
                }

        # Default: limited risk
        return {
            "risk_level": RiskLevel.LIMITED.value,
            "justification": "No high-risk domain or unacceptable use detected",
            "allowed": True,
            "requires_oversight": OversightLevel.HUMAN_ON_THE_LOOP.value,
            "mandatory_actions": ["TRANSPARENCY_OBLIGATION", "USER_NOTIFICATION"],
        }

    @classmethod
    def conformity_assessment(cls, decision_result: dict) -> dict:
        """Generate a conformity assessment for a specific decision."""
        domain = decision_result.get("domain", "general")
        risk = cls.classify_risk(domain)

        checks = []

        # Check 1: Human oversight
        hitl = decision_result.get("hitl_escalated", False)
        oversight_met = (
            risk["requires_oversight"] == OversightLevel.HUMAN_IN_THE_LOOP.value
            and hitl
        ) or risk["requires_oversight"] != OversightLevel.HUMAN_IN_THE_LOOP.value
        checks.append(
            {
                "check": "Human Oversight (Article 14)",
                "passed": oversight_met,
                "detail": f"Required: {risk['requires_oversight']}, Actual: {'HITL triggered' if hitl else 'No HITL required'}",
            }
        )

        # Check 2: Transparency
        confidence = decision_result.get("confidence", 0)
        has_evidence = len(decision_result.get("evidence", [])) > 0
        checks.append(
            {
                "check": "Transparency (Article 52)",
                "passed": has_evidence and confidence > 0,
                "detail": f"Evidence items: {len(decision_result.get('evidence', []))}, Confidence: {confidence}%",
            }
        )

        # Check 3: Quality management
        cold_start = decision_result.get("cold_start", False)
        checks.append(
            {
                "check": "Quality Management (Article 17)",
                "passed": not cold_start,
                "detail": f"Domain coverage: {'Cold start warning' if cold_start else 'Adequate'}",
            }
        )

        # Check 4: Documentation
        trust_ledger = decision_result.get("trust_ledger")
        checks.append(
            {
                "check": "Technical Documentation (Article 18)",
                "passed": trust_ledger is not None
                and len(trust_ledger.get("chain", [])) >= 5,
                "detail": f"Trust ledger: {len(trust_ledger.get('chain', [])) if trust_ledger else 0} blocks",
            }
        )

        all_passed = all(c["passed"] for c in checks)

        return {
            "decision_id": decision_result.get("decision_id", ""),
            "assessment_date": datetime.now(timezone.utc).isoformat(),
            "risk_classification": risk,
            "checks": checks,
            "conform": all_passed,
            "conformity_status": "CONFORMING" if all_passed else "NON_CONFORMING",
            "regulatory_actions_required": []
            if all_passed
            else [c["check"] for c in checks if not c["passed"]],
        }

    @classmethod
    def audit_report(cls, decisions: list[dict]) -> dict:
        """Generate a regulatory audit report from a batch of decisions."""
        if not decisions:
            return {
                "total": 0,
                "compliant": 0,
                "non_compliant": 0,
                "risk_distribution": {},
            }

        total = len(decisions)
        conforming = 0
        risk_dist = {}
        domain_dist = {}

        for d in decisions:
            domain = d.get("domain", "general")
            assessment = cls.conformity_assessment(d)
            if assessment["conform"]:
                conforming += 1

            risk_level = assessment["risk_classification"]["risk_level"]
            risk_dist[risk_level] = risk_dist.get(risk_level, 0) + 1

            domain_dist[domain] = domain_dist.get(domain, 0) + 1

        return {
            "total_decisions": total,
            "compliant": conforming,
            "non_compliant": total - conforming,
            "compliance_rate": round(conforming / max(total, 1) * 100, 1),
            "risk_distribution": risk_dist,
            "domain_distribution": domain_dist,
            "report_generated": datetime.now(timezone.utc).isoformat(),
            "framework": "EU AI Act 2024/1689",
        }

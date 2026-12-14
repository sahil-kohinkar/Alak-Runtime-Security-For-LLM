"""
Core Event Definitions — Yantra Phase 2.

Every step in the Oracle pipeline emits a named event.
These events form the decision audit trail and enable replay.
"""

# ── Pipeline Events (emitted by Oracle during decide()) ──

EVENT_DECISION_REQUESTED = "decision.requested"
EVENT_THREAT_CHECKED = "decision.threat_checked"
EVENT_KNOWLEDGE_GATHERED = "decision.knowledge_gathered"
EVENT_MODELS_VOTED = "decision.models_voted"
EVENT_EVIDENCE_COLLECTED = "decision.evidence_collected"
EVENT_CONFIDENCE_CALCULATED = "decision.confidence_calculated"
EVENT_RISK_CALCULATED = "decision.risk_calculated"
EVENT_COMPLIANCE_VERIFIED = "decision.compliance_verified"
EVENT_DECISION_COMPLETED = "decision.completed"
EVENT_DECISION_APPEALED = "decision.appealed"

# ── Lifecycle Events (emitted by main.py) ──

EVENT_AUDIT_LOGGED = "decision.audit_logged"
EVENT_WEBHOOK_DISPATCHED = "decision.webhook_dispatched"
EVENT_INVARIANT_CHECKED = "decision.invariant_checked"

# ── All event types list ──

ALL_EVENTS = [
    EVENT_DECISION_REQUESTED,
    EVENT_THREAT_CHECKED,
    EVENT_KNOWLEDGE_GATHERED,
    EVENT_MODELS_VOTED,
    EVENT_EVIDENCE_COLLECTED,
    EVENT_CONFIDENCE_CALCULATED,
    EVENT_RISK_CALCULATED,
    EVENT_COMPLIANCE_VERIFIED,
    EVENT_DECISION_COMPLETED,
    EVENT_AUDIT_LOGGED,
    EVENT_WEBHOOK_DISPATCHED,
    EVENT_INVARIANT_CHECKED,
    EVENT_DECISION_APPEALED,
]

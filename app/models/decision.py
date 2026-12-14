import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, Column, DateTime, Float, Index, Integer, String
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass


def utcnow():
    return datetime.now(timezone.utc)


class Decision(Base):
    __tablename__ = "decisions"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(100), nullable=False, default="default", index=True)
    query = Column(String, nullable=False)
    answer = Column(String, nullable=False)
    confidence = Column(Float, nullable=False)
    confidence_lower = Column(Float, nullable=False)
    confidence_upper = Column(Float, nullable=False)
    risk = Column(String, nullable=False)
    risk_score = Column(Float, nullable=False)
    entropy = Column(Float, nullable=False)
    entropy_outcomes = Column(JSON, default=dict)
    model_consensus = Column(JSON, default=list)
    consensus_agreement = Column(Float, default=0.0)
    threat_score = Column(Float, default=0.0)
    threat_details = Column(JSON, default=dict)
    evidence = Column(JSON, default=list)
    graph_coverage = Column(Float, default=0.0)
    latency_ms = Column(Integer, default=0)
    api_cost_usd = Column(Float, default=0.0)
    hitl_escalated = Column(Boolean, default=False)
    # Phase 1 migration — new columns for Power Graph + Story Genome
    embedding = Column(JSON, nullable=True, default=None)
    context_id = Column(String(255), nullable=True, default=None, index=True)
    domain = Column(String(100), nullable=True, default=None, index=True)
    tier_used = Column(String(50), nullable=True, default=None)
    created_at = Column(DateTime(timezone=True), default=utcnow, index=True)

    __table_args__ = (
        Index("idx_decision_hitl", "hitl_escalated"),
        Index("idx_decision_risk", "risk"),
        Index("idx_decision_confidence", "confidence"),
        Index("idx_decision_threat", "threat_score"),
    )

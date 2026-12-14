import uuid
from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, Float, ForeignKey, String

from app.models.decision import Base


class Evidence(Base):
    __tablename__ = "evidence_items"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    decision_id = Column(String, ForeignKey("decisions.id"), nullable=False)
    source = Column(String, nullable=False)
    source_type = Column(String, nullable=False)
    relevance = Column(Float, nullable=False)
    snippet = Column(String)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

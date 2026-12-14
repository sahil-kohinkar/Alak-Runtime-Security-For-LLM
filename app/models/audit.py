import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Column, DateTime, String

from app.models.decision import Base


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    decision_id = Column(String, nullable=False)
    event_type = Column(String, nullable=False)
    details = Column(JSON, default=dict)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

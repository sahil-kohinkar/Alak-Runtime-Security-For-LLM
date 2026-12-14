"""
Event Store — persists Oracle events to PostgreSQL for audit + replay.

Yantra Phase 2: Every event is stored with decision_id, event_type, and payload.
The replay engine can reconstruct a full decision timeline from stored events.
"""

from datetime import datetime, timezone

from sqlalchemy import JSON, Column, DateTime, String, select

from app.events.bus import bus
from app.models.decision import Base


class OracleEvent(Base):
    __tablename__ = "oracle_events"

    id = Column(String, primary_key=True)
    decision_id = Column(String, nullable=False, index=True)
    event_type = Column(String, nullable=False, index=True)
    data = Column(JSON, default=dict)
    created_at = Column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class EventStore:
    """Persists Oracle events and provides replay capabilities."""

    def __init__(self):
        self._started = False

    async def start(self):
        """Subscribe the store to the event bus — persists all events."""
        if self._started:
            return
        self._started = True
        from app.events.definitions import ALL_EVENTS

        for event_type in ALL_EVENTS:
            bus.subscribe(event_type, self._persist_handler)

    async def _persist_handler(self, event: dict):
        """Handler: persists any published event to the database."""
        import uuid

        from app.database import async_session

        async with async_session() as db:
            record = OracleEvent(
                id=str(uuid.uuid4()),
                decision_id=event["data"].get("decision_id") or "unknown",
                event_type=event["event_type"],
                data=event["data"],
            )
            db.add(record)
            await db.commit()

    async def get_timeline(self, decision_id: str) -> list[dict]:
        from app.database import async_session

        async with async_session() as db:
            result = await db.execute(
                select(OracleEvent)
                .where(OracleEvent.decision_id == decision_id)
                .order_by(OracleEvent.created_at.asc())
            )
            return [
                {
                    "event_type": e.event_type,
                    "data": e.data,
                    "timestamp": e.created_at.isoformat() if e.created_at else None,
                }
                for e in result.scalars().all()
            ]

    async def replay_decision(self, decision_id: str) -> dict:
        """Reconstruct a decision from its event history."""
        timeline = await self.get_timeline(decision_id)
        if not timeline:
            return {"status": "not_found", "decision_id": decision_id}

        steps = []
        for event in timeline:
            steps.append(
                {
                    "step": event["event_type"].replace("decision.", ""),
                    "timestamp": event["timestamp"],
                    "summary": self._summarize_event(event),
                }
            )

        return {
            "decision_id": decision_id,
            "total_steps": len(steps),
            "timeline": steps,
            "replayable": len(steps) >= 5,
        }

    @staticmethod
    def _summarize_event(event: dict) -> str:
        """Human-readable summary of an event."""
        etype = event["event_type"]
        data = event.get("data", {})

        if etype == "decision.requested":
            return f"Query received: {data.get('query', '')[:80]}"
        elif etype == "decision.threat_checked":
            return f"Threat score: {data.get('threat_score', 0):.2f} | Safe: {data.get('safe', False)}"
        elif etype == "decision.models_voted":
            votes = data.get("votes", [])
            return f"Models voted: {len(votes)} models | Agreement: {data.get('agreement', 0):.0%}"
        elif etype == "decision.confidence_calculated":
            return f"Confidence: {data.get('confidence', 0)}% | Interval: {data.get('interval', [0, 0])}"
        elif etype == "decision.completed":
            return (
                f"Answer: {data.get('answer', '')[:80]} | Risk: {data.get('risk', '')}"
            )
        elif etype == "decision.compliance_verified":
            return f"Compliance: {data.get('conform', False)} | Level: {data.get('risk_level', '')}"
        return f"Event: {etype}"

"""
Webhook Engine — decision-triggered HTTP callbacks.

Every decision completion can fire configurable webhooks with:
- HMAC-SHA256 signature for authenticity verification
- Automatic retry with exponential backoff (3 attempts)
- Delivery tracking with timestamps and status codes
"""

import asyncio
import hashlib
import hmac
import json
from datetime import datetime, timezone

import httpx
from sqlalchemy import JSON, Column, DateTime, Integer, String, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.decision import Base


class WebhookSubscription(Base):
    __tablename__ = "webhook_subscriptions"

    id = Column(String, primary_key=True)
    url = Column(String, nullable=False)
    secret = Column(String, nullable=False)
    events = Column(
        JSON, default=list
    )  # ["decision.completed", "decision.flagged", "decision.contested"]
    active = Column(String, default="true")
    created_at = Column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class WebhookDelivery(Base):
    __tablename__ = "webhook_deliveries"

    id = Column(String, primary_key=True)
    subscription_id = Column(String, nullable=False)
    decision_id = Column(String, nullable=False)
    event_type = Column(String, nullable=False)
    status_code = Column(Integer, default=0)
    response_body = Column(String, default="")
    attempt = Column(Integer, default=1)
    created_at = Column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class WebhookEngine:
    """Manages webhook subscriptions and dispatches events."""

    MAX_RETRIES = 3
    RETRY_BASE_DELAY = 2  # seconds

    def __init__(self, db: AsyncSession):
        self.db = db

    async def subscribe(
        self, url: str, secret: str, events: list[str] | None = None
    ) -> WebhookSubscription:
        import uuid

        sub = WebhookSubscription(
            id=str(uuid.uuid4()),
            url=url,
            secret=secret,
            events=events or ["decision.completed"],
        )
        self.db.add(sub)
        await self.db.commit()
        return sub

    async def dispatch(
        self, decision_id: str, event_type: str, payload: dict
    ) -> list[dict]:
        """Fire webhooks for a decision event. Returns delivery results."""
        result = await self.db.execute(
            select(WebhookSubscription).where(WebhookSubscription.active == "true")
        )
        subs = result.scalars().all()

        deliveries = []
        for sub in subs:
            if event_type not in (sub.events or []):
                continue
            result = await self._deliver(sub, decision_id, event_type, payload)
            deliveries.append(result)

        return deliveries

    async def _deliver(
        self, sub: WebhookSubscription, decision_id: str, event_type: str, payload: dict
    ) -> dict:
        import uuid

        body = json.dumps(
            {
                "decision_id": decision_id,
                "event": event_type,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "data": payload,
            }
        )

        signature = hmac.new(
            sub.secret.encode(), body.encode(), hashlib.sha256
        ).hexdigest()

        last_status = 0
        for attempt in range(1, self.MAX_RETRIES + 1):
            try:
                async with httpx.AsyncClient(timeout=10) as client:
                    resp = await client.post(
                        sub.url,
                        content=body,
                        headers={
                            "Content-Type": "application/json",
                            "X-Alak-Signature": signature,
                            "X-Alak-Event": event_type,
                            "X-Alak-Delivery": str(uuid.uuid4()),
                        },
                    )
                    last_status = resp.status_code
                    if 200 <= last_status < 300:
                        break
            except Exception:
                last_status = 0

            if attempt < self.MAX_RETRIES:
                await asyncio.sleep(self.RETRY_BASE_DELAY * (2 ** (attempt - 1)))

        delivery = WebhookDelivery(
            id=str(uuid.uuid4()),
            subscription_id=sub.id,
            decision_id=decision_id,
            event_type=event_type,
            status_code=last_status,
            attempt=attempt,
        )
        self.db.add(delivery)
        await self.db.commit()

        return {
            "subscription_id": sub.id,
            "status_code": last_status,
            "attempts": attempt,
            "success": 200 <= last_status < 300,
        }

    async def list_subscriptions(self) -> list[dict]:
        result = await self.db.execute(select(WebhookSubscription))
        return [
            {"id": s.id, "url": s.url, "events": s.events, "active": s.active}
            for s in result.scalars().all()
        ]

    @staticmethod
    def verify_signature(body: bytes, signature: str, secret: str) -> bool:
        expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature)

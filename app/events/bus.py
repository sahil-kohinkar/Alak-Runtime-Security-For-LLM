"""
Bindu Event Bus — Yantra Phase 2.

In-memory pub/sub event bus for MVP. Swap to NATS JetStream for production.
All oracle events flow through here, enabling async audit, replay, and monitoring.
"""

import asyncio
from collections import defaultdict
from datetime import datetime, timezone
from typing import Awaitable, Callable


class EventBus:
    """Lightweight pub/sub event bus. In-memory for MVP, NATS-ready interface for production."""

    def __init__(self):
        self._subscribers: dict[str, list[Callable[[dict], Awaitable[None]]]] = (
            defaultdict(list)
        )

    def subscribe(self, event_type: str, handler: Callable[[dict], Awaitable[None]]):
        """Register a handler for an event type."""
        self._subscribers[event_type].append(handler)

    async def publish(self, event_type: str, data: dict):
        """Publish an event to all subscribers. Fire-and-forget."""
        event = {
            "event_id": str(self._make_uuid()),
            "event_type": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": data,
        }
        tasks = []
        for handler in self._subscribers.get(event_type, []):
            tasks.append(asyncio.create_task(handler(event)))
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        return event

    async def publish_all(self, events: list[tuple[str, dict]]) -> list[dict]:
        """Publish multiple events sequentially. Returns all event records."""
        results = []
        for event_type, data in events:
            result = await self.publish(event_type, data)
            results.append(result)
        return results

    @staticmethod
    def _make_uuid():
        import uuid

        return uuid.uuid4()


# Singleton instance
bus = EventBus()

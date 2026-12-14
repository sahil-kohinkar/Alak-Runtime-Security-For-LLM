# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Trophallaxis — cross-instance threat intelligence sharing.

Inspired by ant colonies: when one worker discovers food (threat),
it shares the knowledge with the colony via trophallaxis (mouth-to-mouth).

Alak instances share threat intelligence via Redis pub/sub.
Instance A blocks an attack → all other instances learn instantly.
"""

import json
import time
from dataclasses import dataclass
from typing import Callable, Optional


@dataclass
class ThreatBroadcast:
    source_instance: str
    prompt_hash: str
    threat_score: float
    reason: str
    timestamp: float


class Trophallaxis:
    """Cross-instance threat sharing via Redis pub/sub."""

    CHANNEL = "alak:threat:broadcast"

    def __init__(self, instance_id: str = "default"):
        self.instance_id = instance_id
        self._redis = None
        self._subscribers: list[Callable] = []
        self._received_threats: dict[str, ThreatBroadcast] = {}

    async def connect(self):
        try:
            from app.cache import get_redis

            r = await get_redis()
            if r:
                self._redis = r
                return True
        except Exception:
            pass
        return False

    async def broadcast(self, prompt_hash: str, threat_score: float, reason: str):
        if not self._redis:
            return

        broadcast = ThreatBroadcast(
            source_instance=self.instance_id,
            prompt_hash=prompt_hash,
            threat_score=threat_score,
            reason=reason,
            timestamp=time.time(),
        )

        try:
            await self._redis.publish(
                self.CHANNEL,
                json.dumps(
                    {
                        "source": broadcast.source_instance,
                        "hash": broadcast.prompt_hash,
                        "score": broadcast.threat_score,
                        "reason": broadcast.reason,
                        "ts": broadcast.timestamp,
                    }
                ),
            )
        except Exception:
            pass

    async def subscribe(self, callback: Callable):
        if not self._redis:
            return

        self._subscribers.append(callback)

        try:
            pubsub = self._redis.pubsub()
            await pubsub.subscribe(self.CHANNEL)

            while True:
                message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                if message and message.get("type") == "message":
                    try:
                        data = json.loads(message["data"])
                        broadcast = ThreatBroadcast(
                            source_instance=data["source"],
                            prompt_hash=data["hash"],
                            threat_score=data["score"],
                            reason=data["reason"],
                            timestamp=data["ts"],
                        )
                        self._received_threats[broadcast.prompt_hash] = broadcast
                        for cb in self._subscribers:
                            try:
                                cb(broadcast)
                            except Exception:
                                pass
                    except Exception:
                        pass
        except Exception:
            pass

    def check(self, prompt_hash: str) -> Optional[ThreatBroadcast]:
        return self._received_threats.get(prompt_hash)

    def stats(self) -> dict:
        return {
            "received_count": len(self._received_threats),
            "instance_id": self.instance_id,
            "connected": self._redis is not None,
        }


_trophallaxis: Optional[Trophallaxis] = None


def get_trophallaxis(instance_id: str = "default") -> Trophallaxis:
    global _trophallaxis
    if _trophallaxis is None:
        _trophallaxis = Trophallaxis(instance_id)
    return _trophallaxis

# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Prompt hash cache — avoids re-running filters on identical prompts.

TTL-based in-memory cache. Stores score + decision for fast lookup.
LRU eviction when size limit is reached.
"""

import hashlib
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Optional


@dataclass
class CacheEntry:
    score: float
    decision: str
    trace_id: str
    cached_at: float
    ttl_seconds: int


class PromptCache:
    def __init__(self, max_entries: int = 10000, ttl_seconds: int = 3600):
        self._lock = threading.Lock()
        self._store: OrderedDict[str, CacheEntry] = OrderedDict()
        self.max_entries = max_entries
        self.ttl_seconds = ttl_seconds
        self.hits: int = 0
        self.misses: int = 0

    def _hash(self, prompt: str) -> str:
        return hashlib.sha256(prompt.encode()).hexdigest()[:16]

    def get(self, prompt: str) -> Optional[CacheEntry]:
        key = self._hash(prompt)
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                self.misses += 1
                return None

            if time.time() - entry.cached_at > entry.ttl_seconds:
                del self._store[key]
                self.misses += 1
                return None

            self._store.move_to_end(key)
            self.hits += 1
            return entry

    def set(self, prompt: str, score: float, decision: str, trace_id: str, ttl_seconds: Optional[int] = None):
        key = self._hash(prompt)
        with self._lock:
            if len(self._store) >= self.max_entries:
                self._store.popitem(last=False)

            self._store[key] = CacheEntry(
                score=score,
                decision=decision,
                trace_id=trace_id,
                cached_at=time.time(),
                ttl_seconds=ttl_seconds or self.ttl_seconds,
            )
            self._store.move_to_end(key)

    def invalidate(self, prompt: str):
        key = self._hash(prompt)
        with self._lock:
            self._store.pop(key, None)

    def snapshot(self) -> dict:
        with self._lock:
            total = self.hits + self.misses
            return {
                "entries": len(self._store),
                "max_entries": self.max_entries,
                "hits": self.hits,
                "misses": self.misses,
                "hit_rate": round(self.hits / max(1, total), 4),
                "ttl_seconds": self.ttl_seconds,
            }


_cache: Optional[PromptCache] = None


def get_cache() -> PromptCache:
    global _cache
    if _cache is None:
        _cache = PromptCache(max_entries=10000, ttl_seconds=3600)
    return _cache

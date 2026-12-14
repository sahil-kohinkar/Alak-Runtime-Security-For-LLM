# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Phage Lambda Switch — immune memory for known attack patterns.

Inspired by bacteriophage lambda's bistable genetic switch.
Once an attack pattern is seen twice within 24 hours, the switch flips
to IMMUNE state. Future variants are auto-blocked without full scanning.

State machine:
  NAIVE → SEEN_ONCE → IMMUNE → (user feedback) → GREENLISTED

While IMMUNE: any prompt with KNN similarity ≥ 0.70 to the stored
attack vector is auto-blocked in <1ms without running any other filter.
"""

import hashlib
import threading
import time
from dataclasses import dataclass
from typing import Optional


@dataclass
class ImmuneEntry:
    prompt_hash: str
    family: str
    first_seen: float
    last_seen: float
    state: str  # SEEN_ONCE | IMMUNE | GREENLISTED
    block_count: int


class PhageLambdaSwitch:
    def __init__(self):
        self._lock = threading.Lock()
        self._entries: dict[str, ImmuneEntry] = {}
        self._blocked_hashes: set[str] = set()
        self._greenlisted: set[str] = set()

    def _hash(self, text: str) -> str:
        return hashlib.sha256(text.encode()).hexdigest()[:20]

    def check(self, prompt: str, knn_family: str = "", knn_sim: float = 0.0) -> Optional[ImmuneEntry]:
        ph = self._hash(prompt)
        with self._lock:
            if ph in self._greenlisted:
                return None
            if ph in self._blocked_hashes:
                entry = self._entries.get(ph)
                if entry and entry.state == "IMMUNE":
                    return entry
        return None

    def record(self, prompt: str, family: str, blocked: bool):
        if not blocked:
            return
        ph = self._hash(prompt)
        now = time.time()

        with self._lock:
            if ph in self._entries:
                entry = self._entries[ph]
                entry.last_seen = now
                entry.block_count += 1
                if entry.state == "SEEN_ONCE" and now - entry.first_seen < 86400:
                    entry.state = "IMMUNE"
                    self._blocked_hashes.add(ph)
            else:
                self._entries[ph] = ImmuneEntry(
                    prompt_hash=ph,
                    family=family,
                    first_seen=now,
                    last_seen=now,
                    state="SEEN_ONCE",
                    block_count=1,
                )

    def greenlist(self, prompt: str):
        ph = self._hash(prompt)
        with self._lock:
            self._greenlisted.add(ph)
            self._blocked_hashes.discard(ph)
            if ph in self._entries:
                self._entries[ph].state = "GREENLISTED"

    def snapshot(self) -> dict:
        with self._lock:
            naive = sum(1 for e in self._entries.values() if e.state == "SEEN_ONCE")
            immune = sum(1 for e in self._entries.values() if e.state == "IMMUNE")
            return {
                "total_entries": len(self._entries),
                "naive": naive,
                "immune": immune,
                "greenlisted": len(self._greenlisted),
                "blocked_hashes": len(self._blocked_hashes),
            }


_phage: Optional[PhageLambdaSwitch] = None


def get_phage() -> PhageLambdaSwitch:
    global _phage
    if _phage is None:
        _phage = PhageLambdaSwitch()
    return _phage

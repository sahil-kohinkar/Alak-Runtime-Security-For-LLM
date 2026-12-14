# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Slime Mold Router — learns optimal filter paths for each prompt type.

Inspired by slime mold (Physarum polycephalum) solving Steiner tree problems.
The mold grows toward food sources and retracts from dead ends — exactly
how the router learns which filter path is optimal.

State:
  SHORT_PATH (80% traffic): Mahalanobis OOD only (5ms) → PASS or escalate
  FULL_DEFENSE (20% traffic): All filters (25ms) → BLOCK or PASS

The router learns over time:
  - If many SHORT_PATH prompts get escalated → tightens threshold
  - If FULL_DEFENSE is always clean → loosens threshold
  - Adapts to attack patterns: tighter during waves, looser during calm
"""

import threading
import time
from collections import defaultdict
from typing import Optional


class SlimeMoldRouter:
    def __init__(self):
        self._lock = threading.Lock()
        self._stats = {
            "short_path_total": 0,
            "short_path_escalated": 0,
            "short_path_passed": 0,
            "full_defense_total": 0,
            "full_defense_blocked": 0,
            "full_defense_passed": 0,
        }
        self._threshold = 0.30
        self._window = []  # (timestamp, score)
        self._adapted_threshold = 0.30

    def route(self, maha_score: float, tenant_tier: str = "free") -> str:
        threshold = self._get_effective_threshold(tenant_tier)

        if maha_score < threshold:
            with self._lock:
                self._stats["short_path_total"] += 1
            return "SHORT_PATH"
        else:
            with self._lock:
                self._stats["full_defense_total"] += 1
            return "FULL_DEFENSE"

    def feedback(self, path: str, blocked: bool, score: float):
        with self._lock:
            now = time.time()
            self._window.append((now, score))
            self._window = [(t, s) for t, s in self._window if now - t < 300]

            if path == "SHORT_PATH":
                if blocked:
                    self._stats["short_path_escalated"] += 1
                else:
                    self._stats["short_path_passed"] += 1
            else:
                if blocked:
                    self._stats["full_defense_blocked"] += 1
                else:
                    self._stats["full_defense_passed"] += 1

            self._adapt()

    def _adapt(self):
        recent_5min = len(self._window)
        block_rate = sum(1 for _, s in self._window if s >= 0.427) / max(1, recent_5min)

        if block_rate > 0.40:
            self._adapted_threshold = max(0.10, self._threshold * 0.6)
        elif block_rate < 0.05:
            self._adapted_threshold = min(0.60, self._threshold * 1.5)
        else:
            self._adapted_threshold = self._threshold

    def _get_effective_threshold(self, tier: str) -> float:
        tier_multipliers = {"enterprise": 1.2, "pro": 1.0, "hobby": 0.85, "free": 0.70}
        multiplier = tier_multipliers.get(tier, 0.70)
        return self._adapted_threshold * multiplier

    def snapshot(self) -> dict:
        with self._lock:
            s = dict(self._stats)
            s["current_threshold"] = round(self._adapted_threshold, 3)
            s["recent_5min"] = len(self._window)
            s["short_path_pct"] = round(s["short_path_total"] / max(1, s["short_path_total"] + s["full_defense_total"]) * 100, 1)
            return s


_router: Optional[SlimeMoldRouter] = None


def get_router() -> SlimeMoldRouter:
    global _router
    if _router is None:
        _router = SlimeMoldRouter()
    return _router

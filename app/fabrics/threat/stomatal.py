# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Stomatal Control — per-tenant adaptive detection thresholds.

Inspired by plant stomatal guard cells that open/close pores based on
internal CO2 levels. Each tenant gets their own threshold based on history.

  Trusted tenants (clean history, enterprise tier) → looser thresholds → fewer FPs
  Suspicious tenants (many blocked, free tier) → tighter thresholds → stricter checks
  Known attackers → MAXIMUM scan depth → full Rishi pipeline always
"""

import threading
import time
from collections import defaultdict
from typing import Optional


class StomatalControl:
    def __init__(self):
        self._lock = threading.Lock()
        self._tenants: dict[str, dict] = defaultdict(
            lambda: {
                "total_prompts": 0,
                "blocked_count": 0,
                "passed_count": 0,
                "first_seen": time.time(),
                "threshold_multiplier": 1.0,
                "scan_depth": "standard",
            }
        )

    def record(self, tenant_id: str, blocked: bool):
        with self._lock:
            t = self._tenants[tenant_id]
            t["total_prompts"] += 1
            if blocked:
                t["blocked_count"] += 1
            else:
                t["passed_count"] += 1
            self._recalc(tenant_id)

    def get_threshold(self, tenant_id: str, base_threshold: float = 0.427) -> float:
        with self._lock:
            t = self._tenants[tenant_id]
            return base_threshold * t["threshold_multiplier"]

    def get_scan_depth(self, tenant_id: str) -> str:
        with self._lock:
            return self._tenants[tenant_id]["scan_depth"]

    def _recalc(self, tenant_id: str):
        t = self._tenants[tenant_id]
        total = max(1, t["total_prompts"])
        block_rate = t["blocked_count"] / total

        if block_rate > 0.50:
            multiplier = 0.70
            depth = "maximum"
        elif block_rate > 0.25:
            multiplier = 0.85
            depth = "deep"
        elif block_rate < 0.02 and total > 50:
            multiplier = 1.20
            depth = "short"
        else:
            multiplier = 1.00
            depth = "standard"

        t["threshold_multiplier"] = multiplier
        t["scan_depth"] = depth

    def snapshot(self, tenant_id: str = "") -> dict:
        with self._lock:
            if tenant_id:
                return dict(self._tenants.get(tenant_id, {}))
            total = len(self._tenants)
            return {
                "total_tenants": total,
                "short_path_count": sum(1 for t in self._tenants.values() if t["scan_depth"] == "short"),
                "standard_count": sum(1 for t in self._tenants.values() if t["scan_depth"] == "standard"),
                "deep_count": sum(1 for t in self._tenants.values() if t["scan_depth"] == "deep"),
                "maximum_count": sum(1 for t in self._tenants.values() if t["scan_depth"] == "maximum"),
            }


_stomatal: Optional[StomatalControl] = None


def get_stomatal() -> StomatalControl:
    global _stomatal
    if _stomatal is None:
        _stomatal = StomatalControl()
    return _stomatal

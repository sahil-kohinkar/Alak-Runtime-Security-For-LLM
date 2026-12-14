# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Cost tracker — per-tenant daily budget enforcement.

Prevents surprise LLM bills. Each tenant has a daily budget based on their plan.
When budget is exhausted, deep analysis is skipped (fast path only).
"""

import threading
import time
from dataclasses import dataclass, field
from datetime import date
from typing import Optional


PLAN_BUDGETS = {
    "free": 0.10,
    "hobby": 0.50,
    "pro": 1.00,
    "enterprise": 10.00,
}

ALERT_THRESHOLD = 0.80


@dataclass
class TenantBudget:
    tenant_id: str
    plan: str
    daily_limit: float = 0.10
    spent_today: float = 0.0
    today: str = ""
    total_spent: float = 0.0
    blocked_count: int = 0
    passed_count: int = 0

    def record_spend(self, amount_usd: float):
        self._reset_if_new_day()
        self.spent_today += amount_usd
        self.total_spent += amount_usd

    def can_spend(self, estimated: float) -> bool:
        self._reset_if_new_day()
        return self.spent_today + estimated <= self.daily_limit

    def at_alert_threshold(self) -> bool:
        self._reset_if_new_day()
        return self.spent_today >= self.daily_limit * ALERT_THRESHOLD

    def remaining(self) -> float:
        self._reset_if_new_day()
        return max(0.0, self.daily_limit - self.spent_today)

    def _reset_if_new_day(self):
        today_str = str(date.today())
        if self.today != today_str:
            self.spent_today = 0.0
            self.today = today_str

    def snapshot(self) -> dict:
        self._reset_if_new_day()
        return {
            "tenant_id": self.tenant_id,
            "plan": self.plan,
            "daily_limit": self.daily_limit,
            "spent_today": round(self.spent_today, 6),
            "remaining": round(self.remaining(), 6),
            "total_spent": round(self.total_spent, 6),
            "blocked": self.blocked_count,
            "passed": self.passed_count,
            "alert": self.at_alert_threshold(),
        }


class CostTracker:
    def __init__(self):
        self._lock = threading.RLock()
        self.tenants: dict[str, TenantBudget] = {}

    def get(self, tenant_id: str, plan: str = "free") -> TenantBudget:
        if tenant_id not in self.tenants:
            daily = PLAN_BUDGETS.get(plan, 0.10)
            self.tenants[tenant_id] = TenantBudget(
                tenant_id=tenant_id, plan=plan, daily_limit=daily
            )
        return self.tenants[tenant_id]

    def record(self, tenant_id: str, amount_usd: float, blocked: bool = False):
        with self._lock:
            t = self.get(tenant_id)
            t.record_spend(amount_usd)
            if blocked:
                t.blocked_count += 1
            else:
                t.passed_count += 1

    def can_afford(self, tenant_id: str, estimated_cost: float) -> bool:
        return self.get(tenant_id).can_spend(estimated_cost)

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "total_tenants": len(self.tenants),
                "tenants": {tid: t.snapshot() for tid, t in self.tenants.items()},
            }


_cost_tracker: Optional[CostTracker] = None


def get_cost_tracker() -> CostTracker:
    global _cost_tracker
    if _cost_tracker is None:
        _cost_tracker = CostTracker()
    return _cost_tracker

# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Circuit breaker — protects the pipeline when downstream components fail.

State machine: CLOSED → OPEN → HALF_OPEN → CLOSED

CLOSED:      Normal operation. All filters active.
OPEN:        Too many failures. Fast path only. No deep analysis.
HALF_OPEN:   Testing recovery. Allow one request through. If it works, close.
"""

import time
import threading
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class BreakerState(Enum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


@dataclass
class ComponentHealth:
    name: str
    failures: list[float] = field(default_factory=list)
    successes: list[float] = field(default_factory=list)
    state: BreakerState = BreakerState.CLOSED
    opened_at: float = 0.0
    total_failures: int = 0
    total_successes: int = 0
    failure_threshold: int = 3
    cooldown_seconds: int = 30
    recovery_test_timestamp: float = 0.0

    def record_success(self):
        t = time.time()
        self.successes.append(t)
        self.total_successes += 1
        if self.state == BreakerState.HALF_OPEN:
            self.state = BreakerState.CLOSED
            self.failures.clear()

    def record_failure(self, error: str = ""):
        t = time.time()
        self.failures.append(t)
        self.total_failures += 1
        self._cleanup()
        if len(self.failures) >= self.failure_threshold and self.state == BreakerState.CLOSED:
            self.state = BreakerState.OPEN
            self.opened_at = t

    def is_open(self) -> bool:
        if self.state == BreakerState.CLOSED:
            return False
        if self.state == BreakerState.OPEN:
            if time.time() - self.opened_at > self.cooldown_seconds:
                self.state = BreakerState.HALF_OPEN
                self.recovery_test_timestamp = time.time()
                self.failures.clear()
                return False
            return True
        return False

    def _cleanup(self):
        horizon = time.time() - 60
        self.failures = [t for t in self.failures if t > horizon]
        self.successes = [t for t in self.successes if t > horizon]

    def snapshot(self) -> dict:
        self._cleanup()
        return {
            "name": self.name,
            "state": self.state.value,
            "failures_last_60s": len(self.failures),
            "failures_total": self.total_failures,
            "successes_total": self.total_successes,
            "success_rate": round(
                self.total_successes / max(1, self.total_successes + self.total_failures), 4
            ),
            "opened_at": self.opened_at,
        }


class CircuitBreakerManager:
    def __init__(self):
        self._lock = threading.Lock()
        self.components: dict[str, ComponentHealth] = {}

    def get(self, name: str) -> ComponentHealth:
        with self._lock:
            if name not in self.components:
                self.components[name] = ComponentHealth(name=name)
            return self.components[name]

    def is_degraded(self) -> bool:
        with self._lock:
            core_filters = ["regex"]
            for name in core_filters:
                c = self.components.get(name)
                if c and c.is_open():
                    return True
            return False

    def snapshot(self) -> dict:
        with self._lock:
            degraded = self.is_degraded()
            return {
                "degraded": degraded,
                "components": {n: c.snapshot() for n, c in self.components.items()},
            }


_breaker_manager: Optional[CircuitBreakerManager] = None


def get_breaker() -> CircuitBreakerManager:
    global _breaker_manager
    if _breaker_manager is None:
        _breaker_manager = CircuitBreakerManager()
    return _breaker_manager

# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Abstract filter interface for the Alak detection pipeline.

Every filter in the pipeline must implement this base class.
"""

import hashlib
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class FilterResult:
    name: str
    score: float
    confidence: float
    decisive: bool = False
    evidence: list[dict] = field(default_factory=list)
    latency_ms: int = 0
    error: Optional[str] = None
    skipped: bool = False
    skipped_reason: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "score": round(self.score, 3),
            "confidence": round(self.confidence, 3),
            "decisive": self.decisive,
            "evidence": self.evidence[:10],
            "latency_ms": self.latency_ms,
            "error": self.error,
            "skipped": self.skipped,
            "skipped_reason": self.skipped_reason,
        }


class BaseFilter(ABC):
    def __init__(self, name: str):
        self.name = name
        self.total_calls: int = 0
        self.total_errors: int = 0
        self.error_window_60s: list[float] = []

    @abstractmethod
    def filter(self, prompt: str, context: dict | None = None) -> FilterResult:
        ...

    def health(self) -> dict:
        now = time.time()
        self.error_window_60s = [t for t in self.error_window_60s if now - t < 60]
        return {
            "name": self.name,
            "healthy": len(self.error_window_60s) < 3,
            "errors_last_60s": len(self.error_window_60s),
            "total_calls": self.total_calls,
            "error_rate": round(self.total_errors / max(1, self.total_calls), 4),
        }

    def _hash(self, text: str) -> str:
        return hashlib.sha256(text.encode()).hexdigest()[:16]

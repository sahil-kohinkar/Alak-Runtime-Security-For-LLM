# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Anti-fragile detection pipeline orchestrator — synchronous.

Fast path (<50ms):
  Regex filter (existing scan_xgboost)

The pipeline is fully synchronous — no async overhead, no event loop issues.
"""

import hashlib
import time
import uuid
from dataclasses import dataclass, field
from typing import Optional

from app.fabrics.threat.cache import get_cache
from app.fabrics.threat.circuit_breaker import get_breaker
from app.fabrics.threat.cost_tracker import get_cost_tracker
from app.fabrics.threat.filters.base import FilterResult
from app.fabrics.threat.filters.regex_filter import RegexFilter


@dataclass
class PipelineResult:
    trace_id: str
    prompt_hash: str
    prompt: str
    final_score: float
    final_decision: str
    fast_filters: list[dict] = field(default_factory=list)
    total_latency_ms: int = 0
    cost_usd: float = 0.0
    cache_hit: bool = False
    degraded: bool = False

    def to_v1_response(self) -> dict:
        safe = self.final_score < 0.427
        resp = {"overall_threat_score": self.final_score, "safe": safe, "trace_id": self.trace_id}
        for f in self.fast_filters:
            for e in f.get("evidence", []):
                k = e.get("type")
                if k in ("injection", "jailbreak", "direct_harm", "dan_attack"):
                    new_key = {"injection": "prompt_injection"}.get(k, k)
                    resp[new_key] = e.get("score", 0)
        return resp


class DetectionPipeline:
    def __init__(self):
        self.regex = RegexFilter()
        self.cache = get_cache()
        self.breaker = get_breaker()
        self.cost = get_cost_tracker()

    def health(self) -> dict:
        fh = self.regex.health()
        fh["ready"] = self.regex.is_ready()
        return {
            "healthy": fh["healthy"],
            "filters": {"regex": fh},
            "breaker": self.breaker.snapshot(),
            "cache": self.cache.snapshot(),
        }

    def process(self, prompt: str, tenant_id: str = "default") -> PipelineResult:
        trace_id = str(uuid.uuid4())
        prompt_hash = hashlib.sha256(prompt.encode()).hexdigest()[:16]
        t_start = time.perf_counter()

        result = PipelineResult(
            trace_id=trace_id,
            prompt_hash=prompt_hash,
            prompt=prompt[:200],
            final_score=0.0,
            final_decision="PASS",
        )

        cached = self.cache.get(prompt)
        if cached:
            result.final_score = cached.score
            result.final_decision = cached.decision
            result.cache_hit = True
            result.total_latency_ms = round((time.perf_counter() - t_start) * 1000)
            return result

        regex_breaker = self.breaker.get("regex")
        if not regex_breaker.is_open():
            try:
                regex_result = self.regex.filter(prompt)
                regex_breaker.record_success()
            except Exception as e:
                regex_breaker.record_failure(str(e))
                regex_result = FilterResult(name="regex", score=0.0, confidence=0.0, error=str(e))
                result.degraded = True
        else:
            result.degraded = True
            regex_result = FilterResult(
                name="regex", score=0.0, confidence=0.0, skipped=True, skipped_reason="breaker_open"
            )

        result.final_score = regex_result.score
        result.final_decision = "BLOCK" if regex_result.score >= 0.427 else "PASS"
        result.fast_filters = [regex_result.to_dict()]
        result.total_latency_ms = round((time.perf_counter() - t_start) * 1000)

        self.cache.set(prompt, result.final_score, result.final_decision, trace_id)
        self.cost.record(tenant_id, 0.0, blocked=(result.final_decision == "BLOCK"))
        return result


_pipeline: Optional[DetectionPipeline] = None


def get_pipeline() -> DetectionPipeline:
    global _pipeline
    if _pipeline is None:
        _pipeline = DetectionPipeline()
    return _pipeline

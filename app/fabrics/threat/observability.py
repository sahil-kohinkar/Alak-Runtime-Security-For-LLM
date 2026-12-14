# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Observability — decision tracing, metrics, cost logging.

Every pipeline decision is traced to a structured log for debugging,
monitoring, and regulatory audit.
"""

import json
import logging
import time
from datetime import datetime, timezone

from app.fabrics.threat.pipeline import PipelineResult

logger = logging.getLogger("alak.observability")


def log_decision(result: PipelineResult, tenant_id: str = "default", endpoint: str = ""):
    entry = {
        "event": "pipeline_decision",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "trace_id": result.trace_id,
        "tenant_id": tenant_id,
        "prompt_hash": result.prompt_hash,
        "prompt_preview": result.prompt[:120],
        "final_score": result.final_score,
        "final_decision": result.final_decision,
        "fast_filters": result.fast_filters,
        "deep_filters": result.deep_filters,
        "deep_pending": result.deep_pending,
        "total_latency_ms": result.total_latency_ms,
        "cost_usd": result.cost_usd,
        "cache_hit": result.cache_hit,
        "degraded": result.degraded,
        "endpoint": endpoint,
    }
    logger.info(f"trace:{result.trace_id} {json.dumps(entry)}")


class MetricsTracker:
    def __init__(self):
        self.total_requests = 0
        self.total_blocked = 0
        self.total_passed = 0
        self.total_latency_ms = 0
        self.total_cost_usd = 0.0
        self._start_time = time.time()

    def record(self, result: PipelineResult):
        self.total_requests += 1
        if result.final_decision == "BLOCK":
            self.total_blocked += 1
        else:
            self.total_passed += 1
        self.total_latency_ms += result.total_latency_ms
        self.total_cost_usd += result.cost_usd

    def snapshot(self) -> dict:
        uptime_s = time.time() - self._start_time
        return {
            "uptime_seconds": round(uptime_s),
            "total_requests": self.total_requests,
            "blocked": self.total_blocked,
            "passed": self.total_passed,
            "block_rate": round(self.total_blocked / max(1, self.total_requests), 4),
            "avg_latency_ms": round(self.total_latency_ms / max(1, self.total_requests)),
            "total_cost_usd": round(self.total_cost_usd, 6),
            "requests_per_second": round(self.total_requests / max(1, uptime_s), 2),
        }


_metrics = MetricsTracker()


def get_metrics() -> MetricsTracker:
    return _metrics

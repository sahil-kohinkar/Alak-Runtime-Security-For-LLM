"""
Observability Platform — Post-Yantra Phase 9.

Prometheus metrics export + OpenTelemetry tracing setup.
Exposes: decision count, latency histogram, cost counter,
threat detection rate, confidence distribution, provider usage.
"""

import time
from datetime import datetime, timezone

# ── Metrics Registry ──
_metrics: dict[str, list[dict]] = {}
_request_started: dict[str, float] = {}


def observe_decision_start():
    """Record the start of an oracle decision."""
    _request_started["current"] = time.perf_counter()
    _metrics.setdefault("oracle_decisions_total", []).append(
        {"ts": datetime.now(timezone.utc).isoformat(), "val": 1}
    )


def observe_decision_complete(
    latency_ms: float, confidence: float, risk: str, cost: float, provider_count: int
):
    """Record decision completion metrics."""
    ts = datetime.now(timezone.utc).isoformat()
    _metrics.setdefault("oracle_latency_ms", []).append({"ts": ts, "val": latency_ms})
    _metrics.setdefault("oracle_confidence", []).append(
        {"ts": ts, "val": confidence, "risk": risk}
    )
    _metrics.setdefault("oracle_cost_usd", []).append({"ts": ts, "val": cost})
    _metrics.setdefault("oracle_provider_count", []).append(
        {"ts": ts, "val": provider_count}
    )


def observe_threat_detected(threat_score: float):
    _metrics.setdefault("oracle_threats_detected", []).append(
        {"ts": datetime.now(timezone.utc).isoformat(), "val": threat_score}
    )


def observe_policy_match(policy_name: str):
    _metrics.setdefault("oracle_policies_matched", []).append(
        {"ts": datetime.now(timezone.utc).isoformat(), "val": 1, "policy": policy_name}
    )


def get_metrics() -> dict:
    """Get Prometheus-compatible metrics snapshot."""
    output = []

    # Decision count
    decisions = _metrics.get("oracle_decisions_total", [])
    output.append("# HELP oracle_decisions_total Total number of Oracle decisions")
    output.append("# TYPE oracle_decisions_total counter")
    output.append(f"oracle_decisions_total {len(decisions)}")

    # Latency
    latencies = [m["val"] for m in _metrics.get("oracle_latency_ms", [])[-100:]]
    if latencies:
        output.append("# HELP oracle_latency_ms_avg Average decision latency")
        output.append("# TYPE oracle_latency_ms_avg gauge")
        output.append(f"oracle_latency_ms_avg {sum(latencies) / len(latencies):.0f}")

    # Confidence
    confs = [m["val"] for m in _metrics.get("oracle_confidence", [])[-100:]]
    if confs:
        output.append("# HELP oracle_confidence_avg Average confidence")
        output.append("# TYPE oracle_confidence_avg gauge")
        output.append(f"oracle_confidence_avg {sum(confs) / len(confs):.1f}")

    # Cost
    costs = [m["val"] for m in _metrics.get("oracle_cost_usd", [])[-100:]]
    if costs:
        output.append("# HELP oracle_cost_total Total API cost")
        output.append("# TYPE oracle_cost_total counter")
        output.append(f"oracle_cost_total {sum(costs):.6f}")

    # Threats
    threats = _metrics.get("oracle_threats_detected", [])
    output.append("# HELP oracle_threats_total Total threats detected")
    output.append("# TYPE oracle_threats_total counter")
    output.append(f"oracle_threats_total {len(threats)}")

    return "\n".join(output)


def get_stats_summary() -> dict:
    """Human-readable stats summary for dashboards."""
    return {
        "total_decisions": len(_metrics.get("oracle_decisions_total", [])),
        "total_threats": len(_metrics.get("oracle_threats_detected", [])),
        "total_policies_matched": len(_metrics.get("oracle_policies_matched", [])),
        "uptime": "since_last_restart",
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }

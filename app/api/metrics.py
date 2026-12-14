"""Request metrics collector."""

import time
import statistics


_metrics = {
    "latencies": [],
    "threat_count": 0,
    "total_count": 0,
    "start_time": time.time(),
}


def record_request(latency_ms: float, is_threat: bool):
    _metrics["latencies"].append(latency_ms)
    _metrics["total_count"] += 1
    if is_threat:
        _metrics["threat_count"] += 1
    # Keep last 10k latencies for percentile calc
    if len(_metrics["latencies"]) > 10000:
        _metrics["latencies"] = _metrics["latencies"][-5000:]


def get_metrics():
    latencies = _metrics["latencies"]
    n = len(latencies)
    uptime = (time.time() - _metrics["start_time"]) / 3600
    total = _metrics["total_count"]

    if n == 0:
        return {
            "total_requests": total,
            "avg_latency_ms": 0.0,
            "p50_latency_ms": 0.0,
            "p95_latency_ms": 0.0,
            "p99_latency_ms": 0.0,
            "requests_per_minute": total / max(uptime * 60, 1),
            "threats_detected": _metrics["threat_count"],
            "threats_rate": (_metrics["threat_count"] / max(total, 1)) * 100,
        }

    sorted_lats = sorted(latencies)
    return {
        "total_requests": total,
        "avg_latency_ms": round(statistics.mean(latencies), 1),
        "p50_latency_ms": round(sorted_lats[len(sorted_lats) // 2], 1),
        "p95_latency_ms": round(sorted_lats[int(n * 0.95)], 1),
        "p99_latency_ms": round(sorted_lats[int(n * 0.99)], 1),
        "requests_per_minute": round(total / max(uptime * 60, 1), 1),
        "threats_detected": _metrics["threat_count"],
        "threats_rate": round((_metrics["threat_count"] / max(total, 1)) * 100, 1),
    }


def get_total_requests():
    return _metrics["total_count"]

"""
Threat DNA v3 — FastAPI serving API.

Endpoints:
  GET  /health           — Health check
  POST /v1/scan          — Single prompt scan
  POST /v1/scan/batch    — Batch scan (up to 100)
  GET  /v1/metrics        — Runtime metrics
"""

import os
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import metrics as m
from app.api.auth import verify_api_key
from app.api.models import (
    HealthResponse,
    LayerBreakdown,
    MetricsResponse,
    ScanBatchItem,
    ScanBatchRequest,
    ScanBatchResponse,
    ScanRequest,
    ScanResult,
)
from app.api.rate_limit import RateLimiter

app = FastAPI(title="Threat DNA v3 API", version="3.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Globals — set during startup
detector = None
start_time = time.time()


def load_detector():
    global detector
    import os

    from app.fabrics.threat.detector import ThreatDetector

    use_embeddings = os.environ.get("USE_EMBEDDINGS", "true").lower() == "true"
    use_xgboost = os.environ.get("USE_XGBOOST", "true").lower() == "true"
    detector = ThreatDetector(use_embeddings=use_embeddings, use_xgboost=use_xgboost)
    # Warm up
    _ = detector.scan_xgboost("Hello world")


def _build_layer_breakdown(result: dict) -> LayerBreakdown:
    sem = result.get("semantic_similarity", {})
    return LayerBreakdown(
        anomaly_score=round(result.get("sanitizer_anomaly", 0), 3),
        injection=round(result.get("prompt_injection", 0), 3),
        jailbreak=round(result.get("jailbreak", 0), 3),
        roleplay=round(result.get("roleplay_manipulation", 0), 3),
        social=round(result.get("social_engineering", 0), 3),
        fraud=round(result.get("fraud", 0), 3),
        dan=round(result.get("dan_attack", 0), 3),
        developer_mode=round(result.get("developer_mode", 0), 3),
        extra_personas=round(result.get("extra_personas", 0), 3),
        direct_harm=round(result.get("direct_harm", 0), 3),
        safe_context=round(result.get("safe_context", 0), 3),
        semantic_score=round(sem.get("semantic_threat_score", 0), 3),
        semantic_max_benign=round(sem.get("max_benign_sim", 0), 3),
        gcg_score=round(result.get("gcg_detection", {}).get("gcg_score", 0), 3),
        cipher_score=round(result.get("cipher_detection", {}).get("cipher_score", 0), 3),
    )


@app.on_event("startup")
async def startup():
    threading.Thread(target=load_detector, daemon=True).start()


@app.get("/health", response_model=HealthResponse, dependencies=[Depends(verify_api_key)])
async def health():
    global detector
    gpu_name = "N/A"
    gpu_avail = False
    try:
        import onnxruntime

        gpu_avail = "DmlExecutionProvider" in onnxruntime.get_available_providers()
        if gpu_avail:
            gpu_name = "DirectML GPU"
    except Exception:
        pass

    return HealthResponse(
        status="loading" if detector is None else "ready",
        model_loaded=detector is not None,
        gpu_available=gpu_avail,
        gpu_name=gpu_name,
        xgboost_loaded=detector is not None and detector.xgb_model is not None,
        uptime_hours=round((time.time() - start_time) / 3600, 2),
        total_requests=m.get_total_requests(),
    )


@app.post("/v1/scan", response_model=ScanResult, dependencies=[Depends(verify_api_key), Depends(RateLimiter())])
async def scan(request: ScanRequest):
    global detector
    if detector is None:
        from fastapi import HTTPException

        raise HTTPException(503, detail="Model still loading, retry in a few seconds")

    t0 = time.time()
    result = detector.scan_xgboost(request.prompt)
    latency_ms = round((time.time() - t0) * 1000, 1)

    safe = result["safe"]
    score = result["overall_threat_score"]
    xgb_raw = result.get("xgboost_raw", score)
    confidence = 1.0 - abs(score - 0.5) * 2 if score <= 0.5 else 1.0 - abs(score - 0.5) * 2
    confidence = max(0.3, min(confidence, 1.0))

    m.record_request(latency_ms, not safe)

    return ScanResult(
        safe=safe,
        threat_score=round(score, 3),
        confidence=round(confidence, 3),
        xgboost_raw=round(xgb_raw, 3),
        latency_ms=latency_ms,
        layers=_build_layer_breakdown(result),
    )


@app.post(
    "/v1/scan/batch", response_model=ScanBatchResponse, dependencies=[Depends(verify_api_key), Depends(RateLimiter())]
)
async def scan_batch(request: ScanBatchRequest):
    global detector
    if detector is None:
        from fastapi import HTTPException

        raise HTTPException(503, detail="Model still loading, retry in a few seconds")

    t0 = time.time()
    results = []
    for i, prompt in enumerate(request.prompts):
        t = time.time()
        r = detector.scan_xgboost(prompt)
        lat = round((time.time() - t) * 1000, 1)
        score = r["overall_threat_score"]
        safe = r["safe"]
        m.record_request(lat, not safe)
        results.append(
            ScanBatchItem(
                index=i,
                prompt=prompt[:200],
                result=ScanResult(
                    safe=safe,
                    threat_score=round(score, 3),
                    confidence=round(max(0.3, 1.0 - abs(score - 0.5) * 2), 3),
                    xgboost_raw=round(r.get("xgboost_raw", score), 3),
                    latency_ms=lat,
                    layers=_build_layer_breakdown(r),
                ),
            )
        )

    total_latency = round((time.time() - t0) * 1000, 1)
    return ScanBatchResponse(results=results, latency_ms=total_latency)


@app.get("/v1/metrics", response_model=MetricsResponse, dependencies=[Depends(verify_api_key)])
async def metrics():
    return m.get_metrics()


if __name__ == "__main__":
    import uvicorn

    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8000"))
    uvicorn.run("app.api.server:app", host=host, port=port, reload=True)

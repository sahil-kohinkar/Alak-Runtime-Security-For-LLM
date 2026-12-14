"""Pydantic schemas for Threat DNA API."""

from typing import Optional

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=50000, description="Text to scan")
    threshold: Optional[float] = Field(None, ge=0.0, le=1.0, description="Override decision threshold")


class ScanBatchRequest(BaseModel):
    prompts: list[str] = Field(..., min_length=1, max_length=100, description="Batch of texts to scan")
    threshold: Optional[float] = None


class LayerBreakdown(BaseModel):
    anomaly_score: float
    injection: float
    jailbreak: float
    roleplay: float
    social: float
    fraud: float
    dan: float
    developer_mode: float
    extra_personas: float
    direct_harm: float
    safe_context: float
    semantic_score: float
    semantic_max_benign: float
    gcg_score: float
    cipher_score: float


class ScanResult(BaseModel):
    safe: bool
    threat_score: float = Field(..., ge=0.0, le=1.0)
    confidence: float = Field(..., ge=0.0, le=1.0)
    xgboost_raw: Optional[float] = None
    latency_ms: float
    layers: LayerBreakdown


class ScanBatchItem(BaseModel):
    index: int
    prompt: str
    result: ScanResult


class ScanBatchResponse(BaseModel):
    results: list[ScanBatchItem]
    latency_ms: float


class HealthResponse(BaseModel):
    status: str
    model_loaded: bool
    gpu_available: bool
    gpu_name: str
    xgboost_loaded: bool
    uptime_hours: float
    total_requests: int


class MetricsResponse(BaseModel):
    total_requests: int
    avg_latency_ms: float
    p50_latency_ms: float
    p95_latency_ms: float
    p99_latency_ms: float
    requests_per_minute: float
    threats_detected: int
    threats_rate: float

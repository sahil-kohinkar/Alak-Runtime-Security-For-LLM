from datetime import datetime, timezone
from uuid import UUID, uuid4

from pydantic import BaseModel, Field


class OracleRequest(BaseModel):
    prompt: str
    context: dict = Field(default_factory=dict)
    model_preferences: list[str] = Field(
        default_factory=lambda: ["opencode-flash", "opencode-mimo", "opencode-pro"]
    )
    min_confidence: int = 60
    evidence_limit: int = 10


class ModelVote(BaseModel):
    provider: str
    answer: str
    confidence: float
    latency_ms: int


class ThreatAssessment(BaseModel):
    model_config = {"extra": "ignore"}
    prompt_injection: float
    jailbreak: float
    social_engineering: float
    fraud: float
    overall_threat_score: float
    safe: bool


class EvidenceItem(BaseModel):
    source: str
    source_type: str
    relevance: float
    snippet: str = ""


class OracleResponse(BaseModel):
    decision_id: UUID = Field(default_factory=uuid4)
    query: str
    answer: str
    confidence: float
    confidence_interval: tuple[float, float]
    risk: str  # low, medium, high, critical
    risk_score: float
    entropy: float
    entropy_outcomes: dict[str, float] = Field(default_factory=dict)
    model_consensus: list[ModelVote] = Field(default_factory=list)
    consensus_agreement: float = 0.0
    threat_assessment: ThreatAssessment
    evidence: list[EvidenceItem] = Field(default_factory=list)
    graph_coverage: float = 0.0
    latency_ms: int = 0
    api_cost_usd: float = 0.0
    hitl_escalated: bool = False
    cold_start: bool = False
    cold_start_severity: str = "none"
    cold_start_warnings: list[str] = Field(default_factory=list)
    invariant_check: dict | None = None
    failure_prediction: dict | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class HealthResponse(BaseModel):
    status: str
    version: str = "0.2.0"
    fabrics: dict[str, str]
    checks: dict[str, str] = {}

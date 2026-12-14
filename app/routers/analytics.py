from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.analytics import get_analytics
from app.database import get_db
from app.di import get_graphify
from app.domains import DomainPackEngine
from app.fabrics.knowledge.graphify import Graphify
from app.fabrics.model.drift import DriftDetector
from app.fabrics.trust.coldstart import ColdStartHandler
from app.fabrics.trust.dhumavati import DhumavatiEngine
from app.fabrics.trust.versioning import DecisionVersioner
from app.middleware.auth import verify_token
from app.middleware.rate_limit import rate_limiter
from app.schemas.response import Envelope

router = APIRouter(tags=["analytics"])


@router.get("/v1/analytics", response_model=Envelope, summary="Get analytics data")
async def analytics_data(
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    return Envelope(data=await get_analytics(db))


@router.get("/v1/drift/check", response_model=Envelope, summary="Check model drift")
async def check_drift(
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    drift = DriftDetector(db)
    return Envelope(data=await drift.check())


@router.post("/v1/drift/snapshot", response_model=Envelope, summary="Create drift snapshot")
async def create_drift_snapshot(
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    drift = DriftDetector(db)
    return Envelope(data=await drift.snapshot())


@router.get("/v1/versions", response_model=Envelope, summary="Get decision version history")
async def get_versions(
    query: str,
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    versioner = DecisionVersioner(db)
    return Envelope(data=await versioner.get_history(query))


@router.get("/v1/versions/changed", response_model=Envelope, summary="Get changed decisions")
async def get_changed_versions(
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    versioner = DecisionVersioner(db)
    return Envelope(data=await versioner.get_changed_decisions())


@router.get("/v1/rate-limit/stats", response_model=Envelope, summary="Get rate limit stats")
async def rate_limit_stats(
    request: Request,
    _: dict = Depends(verify_token),
):
    tenant = request.client.host if request.client else "unknown"
    return Envelope(data=rate_limiter.get_stats(tenant))


@router.post("/v1/domains/load", response_model=Envelope, summary="Load domain pack")
async def load_domain(
    domain: str,
    graphify: Graphify = Depends(get_graphify),
    _: dict = Depends(verify_token),
):
    engine = DomainPackEngine(graphify)
    return Envelope(data=await engine.load(domain))


@router.get("/v1/domains/list", response_model=Envelope, summary="List available domains")
async def list_domains(
    _: dict = Depends(verify_token),
):
    DomainPackEngine(Graphify())
    return Envelope(
        data={
            "domains": [
                {
                    "name": "finance",
                    "risk_sensitivity": 0.75,
                    "regulations": ["RBI", "SEBI", "SEC", "GDPR"],
                },
                {
                    "name": "legal",
                    "risk_sensitivity": 0.85,
                    "regulations": ["GDPR", "CCPA", "DPDP Act"],
                },
                {
                    "name": "medical",
                    "risk_sensitivity": 0.95,
                    "regulations": ["HIPAA", "FDA"],
                },
            ]
        }
    )


@router.get("/v1/dhumavati/stats", response_model=Envelope, summary="Get Dhumavati stats")
async def dhumavati_stats(
    _: dict = Depends(verify_token),
):
    engine = DhumavatiEngine()
    return Envelope(data=await engine.get_stats())


@router.post("/v1/coldstart/assess", response_model=Envelope, summary="Assess cold start")
async def assess_cold_start(
    domain: str = "general",
    graph_coverage: float = 0.0,
    evidence_count: int = 0,
    feedback_count: int = 0,
    _: dict = Depends(verify_token),
):
    handler = ColdStartHandler()
    return Envelope(data=handler.assess(domain, graph_coverage, evidence_count, feedback_count))

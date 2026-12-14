from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.benchmark import ProviderBenchmarkEngine
from app.database import get_db
from app.di import get_consensus
from app.middleware.auth import verify_token
from app.registry import ProviderRegistry
from app.schemas.response import Envelope

router = APIRouter(tags=["providers"])


@router.get("/v1/providers", response_model=Envelope, summary="List providers")
async def list_providers(
    tier: str = "",
    _: dict = Depends(verify_token),
):
    registry = ProviderRegistry(get_consensus())
    return Envelope(data=registry.list_providers(tier or None))


@router.get("/v1/providers/health", response_model=Envelope, summary="Get provider health")
async def provider_health(
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    registry = ProviderRegistry(get_consensus(), db)
    return Envelope(data=await registry.get_health_status())


@router.post("/v1/providers/check", response_model=Envelope, summary="Check provider health")
async def check_provider(
    provider: str,
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    registry = ProviderRegistry(get_consensus(), db)
    return Envelope(data=await registry.check_health(provider))


@router.get("/v1/benchmarks/rankings", response_model=Envelope, summary="Get provider rankings")
async def provider_rankings(
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    engine = ProviderBenchmarkEngine(db)
    return Envelope(data=await engine.compute_rankings())


@router.get("/v1/benchmarks/best", response_model=Envelope, summary="Get best provider")
async def best_provider(
    domain: str = "general",
    db: AsyncSession = Depends(get_db),
    _: dict = Depends(verify_token),
):
    engine = ProviderBenchmarkEngine(db)
    return Envelope(data=await engine.get_best_provider(domain))

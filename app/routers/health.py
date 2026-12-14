from fastapi import APIRouter, Depends
from sqlalchemy import select

from app.middleware.auth import verify_token
from app.schemas.oracle import HealthResponse
from app.schemas.response import Envelope

router = APIRouter(tags=["health"])


@router.get("/v1/health", response_model=HealthResponse, summary="Platform health check")
@router.get("/health", response_model=HealthResponse, summary="Platform health check (legacy)")
async def health():
    checks = {}

    from app.database import async_session

    try:
        async with async_session() as db:
            await db.execute(select(1))
        checks["database"] = "ok"
    except Exception:
        checks["database"] = "error"

    from app.cache import get_redis

    try:
        r = await get_redis()
        if r:
            await r.ping()
            checks["redis"] = "ok"
        else:
            checks["redis"] = "unavailable"
    except Exception:
        checks["redis"] = "error"

    from app.fabrics.knowledge.neo4j_client import Neo4jClient

    try:
        if Neo4jClient._driver:
            await Neo4jClient._driver.verify_connectivity()
            checks["neo4j"] = "ok"
        else:
            checks["neo4j"] = "unavailable"
    except Exception:
        checks["neo4j"] = "error"

    overall = "ok" if any(v == "ok" for v in checks.values()) else "degraded"
    if any(v == "error" for v in checks.values()):
        overall = "degraded"

    return HealthResponse(
        status=overall,
        fabrics={
            "trust": "online",
            "knowledge": "online",
            "model": "online",
            "threat": "online",
            "oracle": "online",
        },
        checks=checks,
    )


@router.get("/v1/version", response_model=Envelope, summary="Get platform version")
async def platform_version():
    return Envelope(
        data={
            "version": "0.3.0",
            "api_version": "v1",
            "deprecation_policy": "6 months notice for breaking changes",
            "lts": "v1 guaranteed stable through 2027",
            "compatible_sdks": [
                "python>=0.2.0",
                "typescript>=0.2.0",
                "go>=0.1.0",
                "rust>=0.1.0",
                "java>=0.1.0",
            ],
        }
    )


@router.get("/metrics", summary="Prometheus metrics endpoint")
async def prometheus_metrics():
    from fastapi.responses import PlainTextResponse

    from app.observability import get_metrics

    return PlainTextResponse(get_metrics())


@router.get("/v1/observability", response_model=Envelope, summary="Get observability stats")
async def observability_stats(_: dict = Depends(verify_token)):
    from app.observability import get_stats_summary

    return Envelope(data=get_stats_summary())

# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from app.config import settings
from app.database import init_db
from app.middleware.idempotency import IdempotencyMiddleware
from app.middleware.rate_limit import rate_limit_headers_middleware
from app.middleware.request_id import RequestIDMiddleware
from app.middleware.trace_middleware import TraceMiddleware
from app.middleware.usage_middleware import UsageLogMiddleware
from app.routers import (
    analytics,
    auth_management,
    auth_public,
    billing,
    compliance,
    decisions,
    demo,
    events,
    feedback,
    graph,
    health,
    marketplace,
    memory,
    oracle,
    pages,
    plugins,
    policies,
    providers,
    senate,
    threat,
    usage,
    workflow,
    ws,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    import asyncio as _asyncio

    from app.fabrics.threat.detector import ensure_warm

    loop = _asyncio.get_event_loop()
    await loop.run_in_executor(None, ensure_warm)

    try:
        from app.fabrics.threat.dna.engine import get_dna_engine

        dna = get_dna_engine()
        if dna.loaded:
            warmup_ms = dna.warmup()
            import logging

            logging.getLogger(__name__).info(f"DNA engine warmup: {warmup_ms:.1f}ms")
    except Exception:
        pass
    from app.events.store import EventStore
    from app.fabrics.knowledge.neo4j_client import Neo4jClient
    from app.marketplace import Marketplace
    from app.plugin import plugin_registry
    from app.policy import DEFAULT_POLICIES, PolicyEngine

    await Neo4jClient.init_schema()
    # Start event store subscriber
    store = EventStore()
    await store.start()
    # Initialize Redis client
    from app.cache import AsyncRedisClient

    try:
        await AsyncRedisClient.get_instance()
    except Exception:
        pass  # Redis unavailable; rate limiter falls back to in-memory
    # Seed default policies + marketplace packages
    from app.database import async_session

    async with async_session() as db:
        pe = PolicyEngine(db)
        existing = await pe.get_policies()
        if not existing:
            for dp in DEFAULT_POLICIES:
                await pe.add_policy(
                    dp["name"],
                    dp["type"],
                    dp["condition"],
                    dp["action"],
                    dp["priority"],
                )
        mp = Marketplace(db)
        await mp.seed_defaults()
    # Start plugin registry
    plugin_registry.db = None  # No DB in lifespan; plugins use their own
    await plugin_registry.start_all()
    yield
    import asyncio

    try:
        await asyncio.wait_for(plugin_registry.shutdown_all(), timeout=10)
    except Exception:
        pass
    try:
        await asyncio.wait_for(Neo4jClient.close(), timeout=5)
    except Exception:
        pass
    from app.cache import AsyncRedisClient

    try:
        redis = await AsyncRedisClient.get_instance()
        if redis:
            await asyncio.wait_for(redis.close(), timeout=3)
    except Exception:
        pass


app = FastAPI(
    title="Alak",
    description="Trust & Decision Intelligence Platform",
    version="0.2.0",
    lifespan=lifespan,
)

app.add_middleware(RequestIDMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(TraceMiddleware)
app.add_middleware(UsageLogMiddleware)
app.add_middleware(IdempotencyMiddleware)
app.middleware("http")(rate_limit_headers_middleware)


# ── Global Exception Handlers ──


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": exc.status_code, "message": exc.detail}},
        headers=getattr(exc, "headers", None),
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    return JSONResponse(
        status_code=500,
        content={"error": {"code": 500, "message": "Internal server error"}},
    )


app.mount("/static", StaticFiles(directory="app/static"), name="static")

app.include_router(auth_public.router)
app.include_router(auth_management.router)
app.include_router(usage.router)
app.include_router(billing.router)
app.include_router(health.router)
app.include_router(oracle.router)
app.include_router(threat.router)
app.include_router(demo.router)
app.include_router(feedback.router)
app.include_router(graph.router)
app.include_router(memory.router)
app.include_router(senate.router)
app.include_router(compliance.router)
app.include_router(events.router)
app.include_router(workflow.router)
app.include_router(policies.router)
app.include_router(providers.router)
app.include_router(plugins.router)
app.include_router(marketplace.router)
app.include_router(analytics.router)
app.include_router(pages.router)
app.include_router(decisions.router)
app.include_router(ws.router)

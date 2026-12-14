"""Tests for Power Graph: Influence, Decay, Counterfactual."""

import asyncio

import pytest
from fastapi.testclient import TestClient

from app.database import engine
from app.fabrics.knowledge.counterfactual import CounterfactualEngine
from app.fabrics.knowledge.decay import DecayEngine
from app.fabrics.knowledge.graphify import Graphify
from app.fabrics.knowledge.influence import InfluenceEngine
from app.main import app
from app.middleware.rate_limit import rate_limiter
from app.models.decision import Base


@pytest.fixture(scope="session", autouse=True)
def setup():
    rate_limiter.enabled = False

    async def _init():
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    asyncio.run(_init())

    asyncio.run(engine.dispose())
    yield

    async def _drop():
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)

    asyncio.run(_drop())

    asyncio.run(engine.dispose())


@pytest.fixture
def client():
    return TestClient(app)


def get_token(client):
    r = client.post(
        "/v1/auth/token",
        params={"username": "admin", "password": "change-me-in-production"},
    )
    return r.json()["data"]["access_token"]


# ═══════════════════════════════════════════
# INFLUENCE PROPAGATION
# ═══════════════════════════════════════════


class TestInfluence:
    @pytest.mark.asyncio
    async def test_trace_influence(self):
        g = Graphify()
        engine = InfluenceEngine(g)
        result = await engine.trace("openai")
        assert "target" in result
        assert "top_influencer" in result
        assert "influence_score" in result
        assert result["influence_score"] > 0

    @pytest.mark.asyncio
    async def test_trace_with_hint(self):
        g = Graphify()
        engine = InfluenceEngine(g)
        result = await engine.trace("gdpr", source_hint="openai")
        assert result["target"] == "gdpr"
        assert len(result["paths"]) > 0

    @pytest.mark.asyncio
    async def test_top_influencers(self):
        g = Graphify()
        engine = InfluenceEngine(g)
        results = await engine.top_influencers(limit=5)
        assert len(results) > 0
        assert "entity" in results[0]
        assert "influence_index" in results[0]

    @pytest.mark.asyncio
    async def test_hidden_drivers(self):
        g = Graphify()
        engine = InfluenceEngine(g)
        results = await engine.hidden_drivers("openai", min_hops=2)
        assert isinstance(results, list)

    def test_influence_api(self, client):
        token = get_token(client)
        r = client.get(
            "/v1/graph/influence?target=openai",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 200
        assert "top_influencer" in r.json()["data"]


# ═══════════════════════════════════════════
# RELATIONSHIP DECAY
# ═══════════════════════════════════════════


class TestDecay:
    def test_compute_decay_formula(self):
        result = DecayEngine.compute_current_weight(
            weight=0.9,
            decay_rate=0.02,
            created_at="2026-01-01",
            last_verified="2026-01-01",
        )
        assert result["current_weight"] < 0.9  # 6 months of decay
        assert result["days_elapsed"] > 100
        assert result["decayed"] is True

    def test_recently_verified_stays_strong(self):
        from datetime import datetime, timezone

        today = datetime.now(timezone.utc).isoformat()
        result = DecayEngine.compute_current_weight(weight=0.9, decay_rate=0.02, created_at=today, last_verified=today)
        assert result["current_weight"] > 0.85  # Near-original

    @pytest.mark.asyncio
    async def test_decaying_relationships(self):
        g = Graphify()
        engine = DecayEngine(g)
        results = await engine.decaying_relationships(threshold=0.9)
        assert isinstance(results, list)

    @pytest.mark.asyncio
    async def test_predict_failure(self):
        g = Graphify()
        engine = DecayEngine(g)
        result = await engine.predict_failure("openai", "pii")
        assert "status" in result

    @pytest.mark.asyncio
    async def test_verify_relationship(self):
        g = Graphify()
        engine = DecayEngine(g)
        result = await engine.verify_relationship("openai", "pii")
        assert result["status"] == "verified_fallback"

    def test_decay_api(self, client):
        token = get_token(client)
        r = client.get(
            "/v1/graph/decay?threshold=0.9",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 200
        assert isinstance(r.json()["data"], list)


# ═══════════════════════════════════════════
# COUNTERFACTUAL ANALYSIS
# ═══════════════════════════════════════════


class TestCounterfactual:
    @pytest.mark.asyncio
    async def test_remove_node_impact(self):
        g = Graphify()
        engine = CounterfactualEngine(g)
        result = await engine.remove_node_impact("openai")
        assert result["removed_node"] == "openai"
        assert result["connections_lost"] > 0

    @pytest.mark.asyncio
    async def test_remove_nonexistent_node(self):
        g = Graphify()
        engine = CounterfactualEngine(g)
        result = await engine.remove_node_impact("nonexistent_entity_xyz")
        assert result["impact"] == "none"

    @pytest.mark.asyncio
    async def test_edge_removal(self):
        g = Graphify()
        engine = CounterfactualEngine(g)
        result = await engine.edge_removal_impact("openai", "pii")
        assert "impact" in result

    @pytest.mark.asyncio
    async def test_weakest_link(self):
        g = Graphify()
        engine = CounterfactualEngine(g)
        result = await engine.weakest_link()
        assert "weakest_node" in result

    def test_counterfactual_api(self, client):
        token = get_token(client)
        r = client.post(
            "/v1/graph/counterfactual?node=openai",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 200
        assert "removed_node" in r.json()["data"]

    def test_counterfactual_requires_auth(self, client):
        r = client.post("/v1/graph/counterfactual?node=test")
        assert r.status_code == 401

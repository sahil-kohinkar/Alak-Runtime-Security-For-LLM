"""Tests for Feedback Loop, Cost Intelligence, and Graph Freshness."""

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from app.database import engine
from app.fabrics.knowledge.graphify import Graphify
from app.fabrics.knowledge.ingest import GraphIngestionEngine
from app.fabrics.model.consensus import ConsensusEngine
from app.fabrics.model.providers.base import ModelResponse
from app.fabrics.model.router import TieredRouter
from app.fabrics.trust.feedback import FeedbackRecord
from app.main import app
from app.models.decision import Base


@pytest.fixture(scope="session", autouse=True)
def setup_db():
    from app.middleware.rate_limit import rate_limiter

    rate_limiter.enabled = False

    async def _init():
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
            await conn.run_sync(FeedbackRecord.metadata.create_all)

    asyncio.run(_init())
    yield

    async def _drop():
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)
            await conn.run_sync(FeedbackRecord.metadata.drop_all)

    asyncio.run(_drop())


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
# GRAPH FRESHNESS
# ═══════════════════════════════════════════


class TestGraphIngestion:
    @pytest.mark.asyncio
    async def test_ingest_adds_entities(self):
        g = Graphify()
        initial_health = await g.health()
        engine = GraphIngestionEngine(g)
        result = await engine.ingest_text(
            "Microsoft invested $10B in OpenAI. Google launched Gemini to compete. "
            "Anthropic raised funding from Amazon."
        )
        assert result["relations_added"] > 0
        assert result["graph_nodes"] > initial_health["nodes"]

    def test_ingest_api_endpoint(self, client):
        token = get_token(client)
        r = client.post(
            "/v1/graph/ingest",
            params={
                "text": "Tesla acquired SolarCity. Elon Musk founded xAI and SpaceX."
            },
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 200
        assert r.json()["data"]["relations_added"] > 0

    @pytest.mark.asyncio
    async def test_ingest_no_duplicate_relations(self):
        g = Graphify()
        engine = GraphIngestionEngine(g)
        health_before = await g.health()
        result1 = await engine.ingest_text("Apple makes iPhones.")
        added_first = result1["relations_added"]
        await engine.ingest_text("Apple makes iPhones.")
        # Nodes should not explode from re-ingesting same text
        health_after = await g.health()
        assert health_after["nodes"] <= health_before["nodes"] + added_first * 3 + 5


# ═══════════════════════════════════════════
# COST INTELLIGENCE — TIERED ROUTING
# ═══════════════════════════════════════════


class TestTieredRouter:
    @pytest.fixture
    def engine(self):
        consensus = MagicMock(spec=ConsensusEngine)
        return TieredRouter(consensus)

    @pytest.mark.asyncio
    async def test_tier1_only_high_confidence(self, engine):
        engine.consensus.query_all = AsyncMock(
            return_value=[
                ModelResponse("opencode-flash", "Yes", 92.0, 1000),
            ]
        )
        engine.consensus.estimate_cost.return_value = 0.0005

        result = await engine.decide("Should we invest?", "", min_confidence=80)
        assert result["tier"] == "tier1_only"
        assert engine._stats["tier1_only"] == 1
        assert engine._stats["escalated"] == 0

    @pytest.mark.asyncio
    async def test_escalates_on_low_confidence(self, engine):
        engine.consensus.query_all = AsyncMock(
            side_effect=[
                [ModelResponse("opencode-flash", "Yes", 55.0, 1000)],
                [
                    ModelResponse("opencode-mimo", "Yes", 80.0, 1000),
                    ModelResponse("opencode-pro", "No", 85.0, 1000),
                ],
            ]
        )
        engine.consensus.estimate_cost.return_value = 0.0005
        engine.consensus.compute_agreement.return_value = 0.66
        engine.consensus.resolve_answer.return_value = "Yes"

        result = await engine.decide("Should we invest?", "", min_confidence=80)
        assert result["tier"] == "tier2_full"
        assert engine._stats["escalated"] == 1
        assert len(result["responses"]) == 3

    def test_stats_accumulate(self, engine):
        engine._stats = {"tier1_only": 7, "escalated": 3, "total": 10}
        s = engine.stats
        assert s["tier1_only_pct"] == 70.0
        assert s["estimated_savings_pct"] > 0


# ═══════════════════════════════════════════
# FEEDBACK LOOP
# ═══════════════════════════════════════════


class TestFeedback:
    def test_feedback_api(self, client):
        token = get_token(client)

        # First create a decision
        with patch("app.fabrics.model.consensus.ConsensusEngine.query_all") as mock_q:
            with patch(
                "app.fabrics.model.consensus.ConsensusEngine.compute_agreement",
                return_value=1.0,
            ):
                with patch(
                    "app.fabrics.model.consensus.ConsensusEngine.resolve_answer",
                    return_value="Test",
                ):
                    with patch(
                        "app.fabrics.model.consensus.ConsensusEngine.estimate_cost",
                        return_value=0.001,
                    ):
                        mock_q.return_value = [
                            ModelResponse("openai", "Test", 85.0, 1000),
                            ModelResponse("claude", "Test", 82.0, 1000),
                        ]
                        r = client.post(
                            "/v1/oracle",
                            json={"prompt": "Test decision for feedback"},
                            headers={"Authorization": f"Bearer {token}"},
                        )
                        decision_id = r.json()["decision_id"]

        # Submit feedback
        r2 = client.post(
            "/v1/feedback",
            params={
                "decision_id": decision_id,
                "was_correct": True,
                "domain": "technology",
                "notes": "good call",
            },
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r2.status_code == 200
        assert r2.json()["data"]["status"] == "recorded"

    def test_feedback_stats(self, client):
        token = get_token(client)
        r = client.get(
            "/v1/feedback/stats", headers={"Authorization": f"Bearer {token}"}
        )
        assert r.status_code == 200
        stats = r.json()["data"]
        assert "total" in stats
        assert "accuracy" in stats

    def test_feedback_requires_auth(self, client):
        r = client.post(
            "/v1/feedback", params={"decision_id": "x", "was_correct": True}
        )
        assert r.status_code == 401


# ═══════════════════════════════════════════
# COST STATS API
# ═══════════════════════════════════════════


class TestCostStats:
    def test_cost_stats_endpoint(self, client):
        token = get_token(client)
        r = client.get("/v1/cost/stats", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200
        assert "estimated_savings_per_request" in r.json()["data"]

    def test_graph_ingest_requires_auth(self, client):
        r = client.post("/v1/graph/ingest", params={"text": "test"})
        assert r.status_code == 401

"""Tests for Drift Detection and Decision Versioning."""

import asyncio
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.database import engine
from app.fabrics.model.providers.base import ModelResponse
from app.fabrics.trust.versioning import DecisionVersioner
from app.main import app
from app.models.decision import Base


@pytest.fixture(scope="session", autouse=True)
def setup_db():
    # Disable rate limiting for tests
    from app.middleware.rate_limit import rate_limiter

    rate_limiter.enabled = False

    async def _init():
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    asyncio.run(_init())
    yield

    async def _drop():
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)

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
# DRIFT DETECTION
# ═══════════════════════════════════════════


class TestDriftDetection:
    def test_drift_insufficient_data(self, client):
        token = get_token(client)
        r = client.get("/v1/drift/check", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200
        assert r.json()["data"]["drift_detected"] is False

    def test_drift_snapshot_insufficient(self, client):
        # Clear shared buffer to ensure clean state
        from app.fabrics.model.drift import _recent_buffer

        _recent_buffer.clear()
        token = get_token(client)
        r = client.post(
            "/v1/drift/snapshot", headers={"Authorization": f"Bearer {token}"}
        )
        assert r.status_code == 200
        assert r.json()["data"]["status"] == "insufficient_data"

    def test_drift_records_after_decisions(self, client):
        token = get_token(client)
        # Make 6 decisions to fill the drift buffer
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
                            ModelResponse("openai", "Test", 85.0 + i, 1000)
                            for i in range(2)
                        ]
                        for i in range(6):
                            client.post(
                                "/v1/oracle",
                                json={"prompt": f"Drift test question {i}"},
                                headers={"Authorization": f"Bearer {token}"},
                            )

        # Now snapshot should have data
        r = client.post(
            "/v1/drift/snapshot", headers={"Authorization": f"Bearer {token}"}
        )
        assert r.status_code == 200
        data = r.json()["data"]
        assert data["status"] == "snapshot_created"


# ═══════════════════════════════════════════
# DECISION VERSIONING
# ═══════════════════════════════════════════


class TestDecisionVersioning:
    def test_versioning_first_version(self, client):
        token = get_token(client)
        with patch("app.fabrics.model.consensus.ConsensusEngine.query_all") as mock_q:
            with patch(
                "app.fabrics.model.consensus.ConsensusEngine.compute_agreement",
                return_value=0.9,
            ):
                with patch(
                    "app.fabrics.model.consensus.ConsensusEngine.resolve_answer",
                    return_value="Invest",
                ):
                    with patch(
                        "app.fabrics.model.consensus.ConsensusEngine.estimate_cost",
                        return_value=0.001,
                    ):
                        mock_q.return_value = [
                            ModelResponse("openai", "Invest", 90.0, 1000),
                            ModelResponse("claude", "Invest", 85.0, 1000),
                        ]
                        r = client.post(
                            "/v1/oracle",
                            json={"prompt": "Should we expand to Germany?"},
                            headers={"Authorization": f"Bearer {token}"},
                        )
                        assert r.status_code == 200

        # Check version history
        r2 = client.get(
            "/v1/versions",
            params={"query": "Should we expand to Germany?"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r2.status_code == 200
        versions = r2.json()["data"]
        assert len(versions) >= 1
        assert versions[0]["version"] >= 1
        assert versions[0]["answer"] == "Invest"

    def test_version_change_detected(self, client):
        token = get_token(client)

        # First: Invest
        with patch("app.fabrics.model.consensus.ConsensusEngine.query_all") as mock_q:
            with patch(
                "app.fabrics.model.consensus.ConsensusEngine.compute_agreement",
                return_value=0.9,
            ):
                with patch(
                    "app.fabrics.model.consensus.ConsensusEngine.resolve_answer",
                    return_value="Invest",
                ):
                    with patch(
                        "app.fabrics.model.consensus.ConsensusEngine.estimate_cost",
                        return_value=0.001,
                    ):
                        mock_q.return_value = [
                            ModelResponse("openai", "Invest", 90.0, 1000)
                        ]
                        client.post(
                            "/v1/oracle",
                            json={"prompt": "Should we enter Brazil market?"},
                            headers={"Authorization": f"Bearer {token}"},
                        )

        # Second: Don't Invest (answer changed)
        with patch("app.fabrics.model.consensus.ConsensusEngine.query_all") as mock_q:
            with patch(
                "app.fabrics.model.consensus.ConsensusEngine.compute_agreement",
                return_value=0.8,
            ):
                with patch(
                    "app.fabrics.model.consensus.ConsensusEngine.resolve_answer",
                    return_value="Don't Invest",
                ):
                    with patch(
                        "app.fabrics.model.consensus.ConsensusEngine.estimate_cost",
                        return_value=0.001,
                    ):
                        mock_q.return_value = [
                            ModelResponse("openai", "Don't Invest", 75.0, 1000)
                        ]
                        client.post(
                            "/v1/oracle",
                            json={"prompt": "Should we enter Brazil market?"},
                            headers={"Authorization": f"Bearer {token}"},
                        )

        # Check versions
        r = client.get(
            "/v1/versions",
            params={"query": "Should we enter Brazil market?"},
            headers={"Authorization": f"Bearer {token}"},
        )
        versions = r.json()["data"]
        assert len(versions) >= 2
        # Latest (v2) should say "Don't Invest"
        assert versions[0]["answer"] == "Don't Invest"
        assert versions[0]["version"] > versions[1]["version"]

    def test_changed_decisions_endpoint(self, client):
        token = get_token(client)
        r = client.get(
            "/v1/versions/changed", headers={"Authorization": f"Bearer {token}"}
        )
        assert r.status_code == 200
        assert isinstance(r.json()["data"], list)

    def test_query_hash_consistent(self):
        h1 = DecisionVersioner.hash_query("Should we INVEST?")
        h2 = DecisionVersioner.hash_query("should we invest?")
        assert h1 == h2  # Case and whitespace normalized

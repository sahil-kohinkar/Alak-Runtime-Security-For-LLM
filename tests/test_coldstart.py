"""Tests for Cold Start Handling."""

import asyncio
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.database import engine
from app.fabrics.trust.coldstart import (
    DOMAIN_PRIORS,
    ColdStartHandler,
    apply_cold_start,
)
from app.main import app
from app.middleware.rate_limit import rate_limiter
from app.models.decision import Base


@pytest.fixture(scope="session", autouse=True)
def setup_db():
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


class TestColdStartAssess:
    def test_severe_cold_start(self):
        handler = ColdStartHandler()
        result = handler.assess(
            domain="medical",
            graph_coverage=0.0,
            evidence_count=0,
            feedback_count=0,
        )
        assert result["severity"] == "severe"
        assert result["is_cold"] is True
        assert result["uncertainty_multiplier"] > 2.0
        assert result["cold_score"] > 0.6
        assert len(result["warnings"]) >= 3

    def test_no_cold_start(self):
        handler = ColdStartHandler()
        result = handler.assess(
            domain="technology",
            graph_coverage=0.8,
            evidence_count=10,
            feedback_count=50,
            historical_accuracy=0.92,
        )
        assert result["severity"] == "none"
        assert result["is_cold"] is False
        assert result["uncertainty_multiplier"] == 1.0

    def test_mild_cold_start(self):
        handler = ColdStartHandler()
        result = handler.assess(
            domain="general",
            graph_coverage=0.4,
            evidence_count=4,
            feedback_count=2,
        )
        assert result["severity"] in ("mild", "moderate")

    def test_weights_shift_on_cold(self):
        handler = ColdStartHandler()
        # Severe cold: consensus should dominate
        result = handler.assess("medical", 0.0, 0, 0)
        assert result["adjusted_weights"]["consensus"] > 0.4
        assert result["adjusted_weights"]["coverage"] < 0.15

    def test_normal_weights_unchanged(self):
        handler = ColdStartHandler()
        result = handler.assess("technology", 0.8, 10, 50)
        assert result["adjusted_weights"]["consensus"] == 0.35
        assert result["adjusted_weights"]["coverage"] == 0.15

    def test_confidence_capped(self):
        handler = ColdStartHandler()
        result = handler.assess("medical", 0.0, 0, 0)
        assert result["confidence_cap"] <= 50  # Medical prior is 0.45

    def test_domain_priors_exist(self):
        assert len(DOMAIN_PRIORS) >= 5
        for d in ["general", "finance", "legal", "medical"]:
            assert d in DOMAIN_PRIORS


class TestApplyColdStart:
    def test_cold_start_widens_interval(self):
        assessment = {
            "is_cold": True,
            "severity": "severe",
            "uncertainty_multiplier": 3.0,
            "confidence_cap": 45.0,
            "warnings": ["test warning"],
        }
        conf, interval, warnings = apply_cold_start(85.0, (80.0, 90.0), assessment)
        assert conf <= 45.0  # Capped
        assert (interval[1] - interval[0]) > 20  # Significantly wider
        assert len(warnings) > 0

    def test_cold_start_caps_confidence(self):
        assessment = {
            "is_cold": True,
            "severity": "moderate",
            "uncertainty_multiplier": 2.0,
            "confidence_cap": 55.0,
            "warnings": [],
        }
        conf, _, _ = apply_cold_start(90.0, (85.0, 95.0), assessment)
        assert conf <= 55.0

    def test_no_cold_start_preserves_values(self):
        assessment = {"is_cold": False}
        conf, interval, _ = apply_cold_start(85.0, (80.0, 90.0), assessment)
        assert conf == 85.0
        assert interval == (80.0, 90.0)


class TestColdStartAPI:
    def test_assess_endpoint(self, client):
        token = get_token(client)
        r = client.post(
            "/v1/coldstart/assess",
            params={
                "domain": "quantum_physics",
                "graph_coverage": 0.05,
                "evidence_count": 1,
                "feedback_count": 0,
            },
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 200
        data = r.json()["data"]
        assert data["severity"] in ("severe", "moderate")
        assert data["is_cold"] is True

    def test_assess_requires_auth(self, client):
        r = client.post("/v1/coldstart/assess", params={"domain": "test"})
        assert r.status_code == 401

    def test_cold_start_in_oracle_response(self, client):
        token = get_token(client)
        with patch("app.fabrics.model.consensus.ConsensusEngine.query_all") as mock_q:
            with patch(
                "app.fabrics.model.consensus.ConsensusEngine.compute_agreement",
                return_value=0.6,
            ):
                with patch(
                    "app.fabrics.model.consensus.ConsensusEngine.resolve_answer",
                    return_value="Proceed cautiously",
                ):
                    with patch(
                        "app.fabrics.model.consensus.ConsensusEngine.estimate_cost",
                        return_value=0.001,
                    ):
                        from app.fabrics.model.providers.base import ModelResponse

                        mock_q.return_value = [
                            ModelResponse("opencode", "Proceed cautiously", 65.0, 1000),
                            ModelResponse("opencode", "Proceed cautiously", 60.0, 1000),
                        ]
                        r = client.post(
                            "/v1/oracle",
                            json={
                                "prompt": "Should we invest in cold fusion research?",
                                "context": {"domain": "quantum_physics"},
                            },
                            headers={"Authorization": f"Bearer {token}"},
                        )
                        assert r.status_code == 200
                        data = r.json()
                        # Verify cold_start fields exist
                        assert "cold_start" in data
                        assert "cold_start_severity" in data
                        if data["cold_start"]:
                            assert len(data["cold_start_warnings"]) > 0

"""Tests for Sacred Geometry — Architectural Invariants."""

import asyncio
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.database import engine
from app.fabrics.model.providers.base import ModelResponse
from app.invariants import SacredGeometry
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


class TestSacredGeometry:
    def test_all_rules_defined(self):
        assert len(SacredGeometry.RULES) == 8
        for num in ["1", "2", "3", "4", "5", "6", "7", "8"]:
            assert num in SacredGeometry.RULES

    def test_valid_decision_passes_all_rules(self):
        geometry = SacredGeometry()
        result = geometry.validate(
            {
                "decision_id": "test-1",
                "query": "Should we invest?",
                "evidence": [{"source": "graph://a->b", "source_type": "g"}],
                "confidence": 85.0,
                "confidence_interval": [80.0, 90.0],
                "risk": "low",
                "risk_score": 0.1,
                "threat_assessment": {"overall_threat_score": 0.05, "safe": True},
                "tenant_id": "default",
            }
        )
        assert result["valid"] is True
        assert result["blocked"] is False
        assert result["passed"] == 8
        assert result["failed"] == 0

    def test_missing_evidence_violates_rule1(self):
        geometry = SacredGeometry()
        result = geometry.validate(
            {
                "decision_id": "test-2",
                "query": "Should we invest?",
                "confidence": 85.0,
                "confidence_interval": [80.0, 90.0],
                "risk": "low",
                "threat_assessment": {"overall_threat_score": 0.05, "safe": True},
                "tenant_id": "default",
                "evidence": [],  # Rule 1: No evidence
            }
        )
        assert result["blocked"] is False  # Warning, not critical
        assert result["failed"] >= 1
        assert any(v["name"] == "EVIDENCE_REQUIRED" for v in result["violations"])

    def test_threat_block_violates_rule5(self):
        geometry = SacredGeometry()
        result = geometry.validate(
            {
                "decision_id": "test-3",
                "query": "Should we invest?",
                "evidence": [{"source": "g"}],
                "confidence": 85.0,
                "confidence_interval": [80.0, 90.0],
                "risk": "low",
                "threat_assessment": {
                    "overall_threat_score": 0.85,
                    "safe": False,
                },  # Rule 5: Threat blocked
                "tenant_id": "default",
            }
        )
        assert result["blocked"] is True  # Critical violation
        assert result["failed"] >= 1
        assert any(v["name"] == "THREAT_DNA_PASSED" for v in result["violations"])

    def test_tenant_missing_violates_rule7(self):
        geometry = SacredGeometry()
        result = geometry.validate(
            {
                "decision_id": "test-4",
                "query": "Should we invest?",
                "evidence": [{"source": "g"}],
                "confidence": 85.0,
                "confidence_interval": [80.0, 90.0],
                "risk": "low",
                "threat_assessment": {"overall_threat_score": 0.05, "safe": True},
                # No tenant_id — Rule 7 violation
            }
        )
        assert result["blocked"] is True  # Critical
        assert any(v["name"] == "TENANT_ISOLATION" for v in result["violations"])

    def test_no_confidence_violates_rules_2_and_6(self):
        geometry = SacredGeometry()
        result = geometry.validate(
            {
                "decision_id": "test-5",
                "query": "Should we invest?",
                "evidence": [{"source": "g"}],
                "threat_assessment": {"overall_threat_score": 0.05, "safe": True},
                "tenant_id": "default",
                # No confidence, no risk — Rules 2 and 6
            }
        )
        assert result["blocked"] is True  # Rule 6 is critical
        violations_names = [v["name"] for v in result["violations"]]
        assert "CONFIDENCE_EXPLAINABLE" in violations_names
        assert "TRUST_FABRIC_REQUIRED" in violations_names

    def test_no_query_violates_rule8(self):
        geometry = SacredGeometry()
        result = geometry.validate(
            {
                "decision_id": "test-6",
                "evidence": [{"source": "g"}],
                "confidence": 85.0,
                "confidence_interval": [80.0, 90.0],
                "risk": "low",
                "threat_assessment": {"overall_threat_score": 0.05, "safe": True},
                "tenant_id": "default",
                # No query — Rule 8
            }
        )
        # Decision replayable is a warning, not critical
        assert any(v["name"] == "DECISION_REPLAYABLE" for v in result["violations"])

    def test_invariants_api(self, client):
        token = get_token(client)
        r = client.get("/v1/invariants/check", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200
        assert "total_violations" in r.json()["data"]

    def test_invariants_dashboard(self, client):
        r = client.get("/invariants")
        assert r.status_code == 200
        assert "Sacred Geometry" in r.text

    def test_invariants_require_auth(self, client):
        r = client.get("/v1/invariants/check")
        assert r.status_code == 401

    def test_oracle_response_includes_invariant_check(self, client):
        token = get_token(client)
        with patch("app.fabrics.model.consensus.ConsensusEngine.query_all") as mock_q:
            with patch(
                "app.fabrics.model.consensus.ConsensusEngine.compute_agreement",
                return_value=0.8,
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
                            ModelResponse("opencode", "Test", 85.0, 1000),
                            ModelResponse("opencode", "Test", 80.0, 1000),
                        ]
                        r = client.post(
                            "/v1/oracle",
                            json={"prompt": "Invariant test"},
                            headers={"Authorization": f"Bearer {token}"},
                        )
                        assert r.status_code == 200
                        data = r.json()
                        assert "invariant_check" in data
                        assert "valid" in data["invariant_check"]

"""Tests for Regulatory Oracle — NYC LL144, Colorado AI Act, ISO 42001, SOC2."""

import asyncio

import pytest
from fastapi.testclient import TestClient

from app.compliance.regulatory import RegulatoryOracle
from app.database import engine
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


def make_decision(
    domain="technology", confidence=85, evidence_count=5, cold_start=False
):
    return {
        "decision_id": "test-1",
        "domain": domain,
        "confidence": confidence,
        "confidence_interval": [80, 90],
        "risk": "low",
        "risk_score": 0.1,
        "consensus_agreement": 0.85,
        "evidence": [
            {"source": f"s{i}", "content_hash": "abc123", "relevance": 0.9}
            for i in range(evidence_count)
        ],
        "cold_start": cold_start,
        "hitl_escalated": False,
        "threat_assessment": {"overall_threat_score": 0.05, "safe": True},
        "tenant_id": "default",
        "trust_ledger": {"chain": [{"block_hash": "x"}]},
    }


class TestNYCBias:
    def test_clean_decision_passes(self):
        result = RegulatoryOracle.nyc_bias_audit(make_decision())
        assert result["compliant"] is True
        assert result["framework"] == "NYC Local Law 144"

    def test_low_evidence_triggers_bias(self):
        result = RegulatoryOracle.nyc_bias_audit(make_decision(evidence_count=1))
        assert result["bias_score"] > 0
        assert len(result["bias_risks"]) > 0

    def test_cold_start_triggers_data_scarcity(self):
        result = RegulatoryOracle.nyc_bias_audit(make_decision(cold_start=True))
        risks = [r["type"] for r in result["bias_risks"]]
        assert "DATA_SCARCITY" in risks

    def test_api(self, client):
        token = get_token(client)
        r = client.post(
            "/v1/compliance/nyc-bias-audit",
            json=make_decision(),
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 200
        assert r.json()["data"]["framework"] == "NYC Local Law 144"


class TestColorado:
    def test_colorado_compliant(self):
        result = RegulatoryOracle.colorado_ai_act(make_decision())
        assert result["compliant"] is True

    def test_cold_start_fails_quality(self):
        result = RegulatoryOracle.colorado_ai_act(make_decision(cold_start=True))
        quality_check = [c for c in result["checks"] if "Data Quality" in c["check"]]
        assert quality_check[0]["passed"] is False

    def test_api(self, client):
        token = get_token(client)
        r = client.post(
            "/v1/compliance/colorado",
            json=make_decision(),
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 200


class TestISO42001:
    def test_checklist_scores(self):
        result = RegulatoryOracle.iso_42001_checklist(make_decision())
        assert result["compliance_score"] >= 80

    def test_six_clauses(self):
        result = RegulatoryOracle.iso_42001_checklist(make_decision())
        assert result["clauses_total"] == 6

    def test_api(self, client):
        token = get_token(client)
        r = client.post(
            "/v1/compliance/iso42001",
            json=make_decision(),
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 200


class TestSOC2:
    def test_soc2_scores(self):
        result = RegulatoryOracle.soc2_readiness(make_decision())
        assert result["compliance_score"] >= 80

    def test_missing_tenant_fails_confidentiality(self):
        d = make_decision()
        del d["tenant_id"]
        result = RegulatoryOracle.soc2_readiness(d)
        conf_check = [
            c for c in result["criteria"] if "Confidentiality" in c["criterion"]
        ]
        assert conf_check[0]["passed"] is False

    def test_api(self, client):
        token = get_token(client)
        r = client.post(
            "/v1/compliance/soc2",
            json=make_decision(),
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 200


class TestFullAssessment:
    def test_covers_all_frameworks(self):
        result = RegulatoryOracle.full_assessment(make_decision())
        assert result["frameworks_total"] == 5

    def test_coverage_high(self):
        result = RegulatoryOracle.full_assessment(make_decision())
        assert result["compliance_coverage"] >= 60

    def test_api(self, client):
        token = get_token(client)
        r = client.post(
            "/v1/compliance/full",
            json=make_decision(),
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 200
        assert len(r.json()["data"]["frameworks"]) == 5

    def test_coverage_endpoint(self, client):
        token = get_token(client)
        r = client.get(
            "/v1/compliance/coverage", headers={"Authorization": f"Bearer {token}"}
        )
        assert r.status_code == 200
        assert r.json()["data"]["audit_ready"] is True
        assert len(r.json()["data"]["frameworks"]) == 5

    def test_compliance_requires_auth(self, client):
        r = client.post("/v1/compliance/full", json={})
        assert r.status_code == 401

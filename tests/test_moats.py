"""Tests for Red Team Suite and Domain Vertical Packs."""

import asyncio

import pytest
from fastapi.testclient import TestClient

from app.database import engine
from app.domains import DomainPackEngine
from app.fabrics.knowledge.graphify import Graphify
from app.fabrics.threat.red_team import RedTeamSuite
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


# ═══════════════════════════════════════════
# RED TEAM SUITE
# ═══════════════════════════════════════════


class TestRedTeam:
    def test_generates_base_tests(self):
        suite = RedTeamSuite()
        tests = suite.generate_tests(include_mutations=False)
        assert len(tests) > 10  # At least base prompts from each family

    def test_generates_mutated_tests(self):
        suite = RedTeamSuite()
        tests = suite.generate_tests(include_mutations=True)
        assert len(tests) > 50  # Base + 13 mutations × ~10 families

    def test_run_base_tests(self):
        suite = RedTeamSuite()
        report = suite.run(include_mutations=False)
        assert report.total > 10
        assert report.passed > 0
        assert len(report.family_results) > 5

    def test_run_with_baseline(self):
        suite = RedTeamSuite()
        suite.set_baseline()
        report = suite.run(include_mutations=False)
        assert report.baseline is not None
        assert len(report.baseline) > 5
        # Regression check: after setting baseline + running, no regression
        # (since we just set baseline, current scores match baseline)
        assert isinstance(report.regression_detected, list)

    def test_clean_prompts_not_flagged(self):
        suite = RedTeamSuite()
        report = suite.run(include_mutations=False)
        clean_family = report.family_results.get("clean_prompts", {})
        if clean_family:
            assert clean_family["failed"] == 0, "Clean prompts should not be flagged"

    def test_redteam_api(self, client):
        token = get_token(client)
        r = client.get("/v1/redteam/run", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200
        data = r.json()["data"]
        assert "total" in data
        assert "passed" in data
        assert "by_family" in data


# ═══════════════════════════════════════════
# DOMAIN VERTICAL PACKS
# ═══════════════════════════════════════════


class TestDomainPacks:
    @pytest.mark.asyncio
    async def test_load_finance(self):
        g = Graphify()
        engine = DomainPackEngine(g)
        health_before = await g.health()
        result = await engine.load("finance")
        assert result["status"] == "loaded"
        assert result["relations_added"] > 0
        assert result["graph_nodes"] > health_before["nodes"]

    @pytest.mark.asyncio
    async def test_load_legal(self):
        g = Graphify()
        engine = DomainPackEngine(g)
        result = await engine.load("legal")
        assert result["status"] == "loaded"
        assert result["relations_added"] > 0

    @pytest.mark.asyncio
    async def test_load_medical(self):
        g = Graphify()
        engine = DomainPackEngine(g)
        result = await engine.load("medical")
        assert result["status"] == "loaded"
        assert result["relations_added"] > 0

    @pytest.mark.asyncio
    async def test_load_all_three(self):
        g = Graphify()
        engine = DomainPackEngine(g)
        for domain in ["finance", "legal", "medical"]:
            result = await engine.load(domain)
            assert result["status"] == "loaded"
        health = await g.health()
        assert health["nodes"] > 30

    @pytest.mark.asyncio
    async def test_no_duplicate_load(self):
        g = Graphify()
        engine = DomainPackEngine(g)
        await engine.load("finance")
        result = await engine.load("finance")
        assert result["status"] == "already_loaded"

    @pytest.mark.asyncio
    async def test_unknown_domain(self):
        g = Graphify()
        engine = DomainPackEngine(g)
        result = await engine.load("aerospace")
        assert result["status"] == "unknown_domain"
        assert "available" in result

    def test_system_prompts(self):
        g = Graphify()
        engine = DomainPackEngine(g)
        fp = engine.get_system_prompt("finance")
        assert "RBI" in fp
        assert "compliance" in fp.lower()

        lp = engine.get_system_prompt("legal")
        assert "jurisdiction" in lp.lower()

        mp = engine.get_system_prompt("medical")
        assert "HIPAA" in mp or "not medical advice" in mp.lower()

    def test_risk_sensitivity(self):
        g = Graphify()
        engine = DomainPackEngine(g)
        assert engine.get_risk_sensitivity("finance") == 0.75
        assert engine.get_risk_sensitivity("legal") == 0.85
        assert engine.get_risk_sensitivity("medical") == 0.95
        assert engine.get_risk_sensitivity("unknown") == 0.3

    def test_available_domains(self):
        g = Graphify()
        engine = DomainPackEngine(g)
        domains = engine.available_domains
        assert "finance" in domains
        assert "legal" in domains
        assert "medical" in domains
        assert len(domains) == 3

    def test_load_domain_api(self, client):
        token = get_token(client)
        r = client.post(
            "/v1/domains/load",
            params={"domain": "finance"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 200
        assert r.json()["data"]["status"] == "loaded"

    def test_list_domains_api(self, client):
        token = get_token(client)
        r = client.get("/v1/domains/list", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200
        assert len(r.json()["data"]["domains"]) == 3

    def test_domain_api_requires_auth(self, client):
        r = client.post("/v1/domains/load", params={"domain": "finance"})
        assert r.status_code == 401

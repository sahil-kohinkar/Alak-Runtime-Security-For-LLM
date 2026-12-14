"""Tests for Oracle router — decision and graph search endpoints."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import Request

from app.schemas.oracle import OracleRequest
from app.schemas.response import Envelope


class TestOracleDecide:
    """oracle_decide — complex, mocks everything except the route logic."""

    @pytest.mark.asyncio(loop_scope="class")
    async def test_success(self):
        from app.routers.oracle import oracle_decide

        body = OracleRequest(prompt="test query")
        request = MagicMock(spec=Request)
        fusion = MagicMock()
        fusion.decide = AsyncMock(
            return_value={
                "decision_id": "dec-001",
                "answer": "42",
                "confidence": 0.85,
                "confidence_interval": (0.75, 0.95),
                "risk": "low",
                "risk_score": 0.1,
                "entropy": 0.5,
                "latency_ms": 150,
                "api_cost_usd": 0.01,
                "model_consensus": [],
            }
        )
        db = AsyncMock()
        graphify = MagicMock()
        token = {"sub": "test", "tenant_id": "tenant-1"}

        fb = AsyncMock()
        fb.get_stats = AsyncMock(return_value={"total": 5, "accuracy": 0.9})
        repo = AsyncMock()
        pe = MagicMock()
        pe.get_policies = AsyncMock(return_value=[])
        pe.evaluate.return_value = {"block_required": False, "hitl_required": False}
        pe.log_evaluation = AsyncMock()
        wh = MagicMock()
        wh.dispatch = AsyncMock()
        geo = MagicMock()
        geo.validate.return_value = {"valid": True}
        pg = MagicMock()
        pg.create_decision_node = AsyncMock()
        dh = MagicMock()
        dh.predict.return_value = {"failure_probability": 0.01}
        dh._persist_prediction = AsyncMock()
        ver = MagicMock()
        ver.record_version = AsyncMock()
        drift = MagicMock()
        drift.record = AsyncMock()

        with (
            patch("app.routers.oracle.FeedbackEngine", return_value=fb),
            patch("app.routers.oracle.observe_decision_start"),
            patch("app.routers.oracle.DecisionRepository", return_value=repo),
            patch("app.routers.oracle.mandala.set", new_callable=AsyncMock),
            patch("app.routers.oracle.EmbeddingEngine.generate", return_value=[0.1, 0.2, 0.3]),
            patch("app.routers.oracle.PolicyEngine", return_value=pe),
            patch("app.routers.oracle.observe_decision_complete"),
            patch("app.routers.oracle.AuditLogger.log_decision"),
            patch("app.routers.oracle.TrustLedger.create_chain", return_value={"hash": "abc"}),
            patch("app.routers.oracle.WebhookEngine", return_value=wh),
            patch("app.routers.oracle.SacredGeometry", return_value=geo),
            patch("app.routers.oracle.PowerGraph", return_value=pg),
            patch("app.routers.oracle.DhumavatiEngine", return_value=dh),
            patch("app.routers.oracle.DecisionVersioner", return_value=ver),
            patch("app.routers.oracle.DriftDetector", return_value=drift),
        ):
            result = await oracle_decide(body, request, fusion, db, graphify, token, None)

        assert result["decision_id"] == "dec-001"
        assert result["answer"] == "42"
        assert result["tenant_id"] == "tenant-1"
        assert result["embedding"] == [0.1, 0.2, 0.3]
        assert result["trust_ledger"] == {"hash": "abc"}
        assert result["invariant_check"] == {"valid": True}
        assert result["failure_prediction"] == {"failure_probability": 0.01}
        fusion.decide.assert_called_once_with(
            query="test query", context={"feedback_accuracy": 0.9}
        )

    @pytest.mark.asyncio(loop_scope="class")
    async def test_with_feedback_context(self):
        from app.routers.oracle import oracle_decide

        body = OracleRequest(prompt="finance query", context={"domain": "finance"})
        request = MagicMock(spec=Request)
        fusion = MagicMock()
        fusion.decide = AsyncMock(
            return_value={
                "decision_id": "dec-002",
                "answer": "buy",
                "confidence": 0.95,
                "confidence_interval": (0.9, 1.0),
                "risk": "medium",
                "risk_score": 0.4,
                "entropy": 0.2,
                "latency_ms": 200,
                "api_cost_usd": 0.02,
                "model_consensus": [],
            }
        )
        db = AsyncMock()
        graphify = MagicMock()
        token = {"sub": "test", "tenant_id": "tenant-2"}

        fb = AsyncMock()
        fb.get_stats = AsyncMock(return_value={"total": 10, "accuracy": 0.95})
        repo = AsyncMock()
        pe = MagicMock()
        pe.get_policies = AsyncMock(return_value=[])
        pe.evaluate.return_value = {"block_required": False, "hitl_required": False}
        pe.log_evaluation = AsyncMock()
        wh = MagicMock()
        wh.dispatch = AsyncMock()
        geo = MagicMock()
        geo.validate.return_value = {"valid": True}
        pg = MagicMock()
        pg.create_decision_node = AsyncMock()
        dh = MagicMock()
        dh.predict.return_value = {"failure_probability": 0.0}
        dh._persist_prediction = AsyncMock()
        ver = MagicMock()
        ver.record_version = AsyncMock()
        drift = MagicMock()
        drift.record = AsyncMock()

        with (
            patch("app.routers.oracle.FeedbackEngine", return_value=fb),
            patch("app.routers.oracle.observe_decision_start"),
            patch("app.routers.oracle.DecisionRepository", return_value=repo),
            patch("app.routers.oracle.mandala.set", new_callable=AsyncMock),
            patch("app.routers.oracle.EmbeddingEngine.generate", return_value=[0.4, 0.5]),
            patch("app.routers.oracle.PolicyEngine", return_value=pe),
            patch("app.routers.oracle.observe_decision_complete"),
            patch("app.routers.oracle.AuditLogger.log_decision"),
            patch("app.routers.oracle.TrustLedger.create_chain", return_value={"hash": "def"}),
            patch("app.routers.oracle.WebhookEngine", return_value=wh),
            patch("app.routers.oracle.SacredGeometry", return_value=geo),
            patch("app.routers.oracle.PowerGraph", return_value=pg),
            patch("app.routers.oracle.DhumavatiEngine", return_value=dh),
            patch("app.routers.oracle.DecisionVersioner", return_value=ver),
            patch("app.routers.oracle.DriftDetector", return_value=drift),
        ):
            result = await oracle_decide(body, request, fusion, db, graphify, token, None)

        assert result["decision_id"] == "dec-002"
        fdc = fusion.decide.call_args[1]
        assert fdc["query"] == "finance query"
        assert fdc["context"]["domain"] == "finance"
        assert fdc["context"]["feedback_accuracy"] == 0.95

    @pytest.mark.asyncio(loop_scope="class")
    async def test_fusion_error(self):
        from app.routers.oracle import oracle_decide

        body = OracleRequest(prompt="fail")
        request = MagicMock(spec=Request)
        fusion = MagicMock()
        fusion.decide = AsyncMock(side_effect=Exception("Fusion crashed"))
        db = AsyncMock()
        graphify = MagicMock()
        token = {"sub": "test", "tenant_id": "tenant-1"}

        fb = AsyncMock()
        fb.get_stats = AsyncMock(return_value={"total": 0})
        repo = AsyncMock()

        with (
            patch("app.routers.oracle.FeedbackEngine", return_value=fb),
            patch("app.routers.oracle.observe_decision_start"),
            patch("app.routers.oracle.DecisionRepository", return_value=repo),
            patch("app.routers.oracle.mandala.set", new_callable=AsyncMock),
        ):
            with pytest.raises(Exception, match="Fusion crashed"):
                await oracle_decide(body, request, fusion, db, graphify, token, None)

    @pytest.mark.asyncio(loop_scope="class")
    async def test_default_tenant_id(self):
        from app.routers.oracle import oracle_decide

        body = OracleRequest(prompt="no tenant")
        request = MagicMock(spec=Request)
        fusion = MagicMock()
        fusion.decide = AsyncMock(
            return_value={
                "decision_id": "dec-003",
                "answer": "ok",
                "confidence": 0.8,
                "confidence_interval": (0.7, 0.9),
                "risk": "low",
                "risk_score": 0.1,
                "entropy": 0.4,
                "latency_ms": 100,
                "api_cost_usd": 0.005,
                "model_consensus": [],
            }
        )
        db = AsyncMock()
        graphify = MagicMock()
        token = {"sub": "test"}

        fb = AsyncMock()
        fb.get_stats = AsyncMock(return_value={"total": 0})
        repo = AsyncMock()
        pe = MagicMock()
        pe.get_policies = AsyncMock(return_value=[])
        pe.evaluate.return_value = {"block_required": False, "hitl_required": False}
        pe.log_evaluation = AsyncMock()
        wh = MagicMock()
        wh.dispatch = AsyncMock()
        geo = MagicMock()
        geo.validate.return_value = {"valid": True}
        pg = MagicMock()
        pg.create_decision_node = AsyncMock()
        dh = MagicMock()
        dh.predict.return_value = {}
        dh._persist_prediction = AsyncMock()
        ver = MagicMock()
        ver.record_version = AsyncMock()
        drift = MagicMock()
        drift.record = AsyncMock()

        with (
            patch("app.routers.oracle.FeedbackEngine", return_value=fb),
            patch("app.routers.oracle.observe_decision_start"),
            patch("app.routers.oracle.DecisionRepository", return_value=repo),
            patch("app.routers.oracle.mandala.set", new_callable=AsyncMock),
            patch("app.routers.oracle.EmbeddingEngine.generate", return_value=[]),
            patch("app.routers.oracle.PolicyEngine", return_value=pe),
            patch("app.routers.oracle.observe_decision_complete"),
            patch("app.routers.oracle.AuditLogger.log_decision"),
            patch("app.routers.oracle.TrustLedger.create_chain", return_value={}),
            patch("app.routers.oracle.WebhookEngine", return_value=wh),
            patch("app.routers.oracle.SacredGeometry", return_value=geo),
            patch("app.routers.oracle.PowerGraph", return_value=pg),
            patch("app.routers.oracle.DhumavatiEngine", return_value=dh),
            patch("app.routers.oracle.DecisionVersioner", return_value=ver),
            patch("app.routers.oracle.DriftDetector", return_value=drift),
        ):
            result = await oracle_decide(body, request, fusion, db, graphify, token, None)

        assert result["tenant_id"] == "default"


class TestGraphSearch:
    """graph_search — simple, just needs graphify mock."""

    @pytest.mark.asyncio(loop_scope="class")
    async def test_success(self):
        from app.routers.oracle import graph_search

        graphify = MagicMock()
        graphify.search_relevant = AsyncMock(
            return_value=[{"node": "test", "score": 0.95}]
        )
        token = {"sub": "test", "tenant_id": "tenant-1"}

        result = await graph_search("test query", graphify, token)
        assert isinstance(result, Envelope)
        assert result.data == [{"node": "test", "score": 0.95}]
        graphify.search_relevant.assert_called_once_with("test query")

    @pytest.mark.asyncio(loop_scope="class")
    async def test_error(self):
        from app.routers.oracle import graph_search

        graphify = MagicMock()
        graphify.search_relevant = AsyncMock(side_effect=Exception("search error"))
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with pytest.raises(Exception, match="search error"):
            await graph_search("test query", graphify, token)

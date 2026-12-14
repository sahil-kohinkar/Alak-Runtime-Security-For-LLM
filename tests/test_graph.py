"""Tests for graph router endpoints with mocked engines."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.schemas.response import Envelope


class TestGraph:
    """Graph route tests — mocked engines, no graph database."""

    # ─── graph_ingest — full coverage ──────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_ingest_success(self):
        from app.routers.graph import graph_ingest

        mock_engine = MagicMock()
        mock_engine.ingest_text = AsyncMock(
            return_value={
                "entities_found": ["gdpr", "openai"],
                "relations_added": 3,
                "graph_nodes": 10,
                "graph_edges": 5,
            }
        )

        with patch("app.routers.graph.GraphIngestionEngine", return_value=mock_engine):
            result = await graph_ingest("test openai gdpr", MagicMock(), {"sub": "test"})

        assert isinstance(result, Envelope)
        assert result.data["entities_found"] == ["gdpr", "openai"]
        assert result.data["relations_added"] == 3

    @pytest.mark.asyncio(loop_scope="class")
    async def test_ingest_error(self):
        from app.routers.graph import graph_ingest

        mock_engine = MagicMock()
        mock_engine.ingest_text = AsyncMock(side_effect=Exception("Ingestion failed"))

        with patch("app.routers.graph.GraphIngestionEngine", return_value=mock_engine):
            with pytest.raises(Exception, match="Ingestion failed"):
                await graph_ingest("bad", MagicMock(), {"sub": "test"})

    # ─── graph_influence — full coverage ───────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_influence_success(self):
        from app.routers.graph import graph_influence

        mock_engine = MagicMock()
        mock_engine.trace = AsyncMock(
            return_value={
                "target": "gdpr",
                "top_influencer": "openai",
                "influence_score": 0.85,
                "paths": [],
            }
        )

        with patch("app.routers.graph.InfluenceEngine", return_value=mock_engine):
            result = await graph_influence("gdpr", "", MagicMock(), {"sub": "test"})

        assert isinstance(result, Envelope)
        assert result.data["target"] == "gdpr"
        assert result.data["top_influencer"] == "openai"

    @pytest.mark.asyncio(loop_scope="class")
    async def test_influence_error(self):
        from app.routers.graph import graph_influence

        mock_engine = MagicMock()
        mock_engine.trace = AsyncMock(side_effect=RuntimeError("Trace failed"))

        with patch("app.routers.graph.InfluenceEngine", return_value=mock_engine):
            with pytest.raises(RuntimeError, match="Trace failed"):
                await graph_influence("gdpr", "", MagicMock(), {"sub": "test"})

    # ─── top_influencers — full coverage ───────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_top_influencers_success(self):
        from app.routers.graph import top_influencers

        mock_engine = MagicMock()
        mock_engine.top_influencers = AsyncMock(
            return_value=[
                {"entity": "openai", "influence": 0.95},
                {"entity": "gdpr", "influence": 0.90},
            ]
        )

        with patch("app.routers.graph.InfluenceEngine", return_value=mock_engine):
            result = await top_influencers(5, MagicMock(), {"sub": "test"})

        assert isinstance(result, Envelope)
        assert len(result.data) == 2
        assert result.data[0]["entity"] == "openai"

    @pytest.mark.asyncio(loop_scope="class")
    async def test_top_influencers_error(self):
        from app.routers.graph import top_influencers

        mock_engine = MagicMock()
        mock_engine.top_influencers = AsyncMock(side_effect=ValueError("Bad limit"))

        with patch("app.routers.graph.InfluenceEngine", return_value=mock_engine):
            with pytest.raises(ValueError, match="Bad limit"):
                await top_influencers(-1, MagicMock(), {"sub": "test"})

    # ─── hidden_drivers ────────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_hidden_drivers(self):
        from app.routers.graph import hidden_drivers

        mock_engine = MagicMock()
        mock_engine.hidden_drivers = AsyncMock(
            return_value={
                "target": "gdpr",
                "drivers": [{"entity": "api_subprocessors", "hops": 2}],
            }
        )

        with patch("app.routers.graph.InfluenceEngine", return_value=mock_engine):
            result = await hidden_drivers("gdpr", 2, MagicMock(), {"sub": "test"})

        assert result.data["target"] == "gdpr"

    # ─── graph_decay ───────────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_graph_decay(self):
        from app.routers.graph import graph_decay

        mock_engine = MagicMock()
        mock_engine.decaying_relationships = AsyncMock(
            return_value=[
                {"source": "openai", "target": "pii", "current_weight": 0.3},
            ]
        )

        with patch("app.routers.graph.DecayEngine", return_value=mock_engine):
            result = await graph_decay(0.5, MagicMock(), {"sub": "test"})

        assert len(result.data) == 1

    # ─── verify_relationship ───────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_verify_relationship(self):
        from app.routers.graph import verify_relationship

        mock_engine = MagicMock()
        mock_engine.verify_relationship = AsyncMock(
            return_value={
                "source": "openai",
                "target": "gdpr",
                "fresh": True,
            }
        )

        with patch("app.routers.graph.DecayEngine", return_value=mock_engine):
            result = await verify_relationship("openai", "gdpr", MagicMock(), {"sub": "test"})

        assert result.data["fresh"] is True

    # ─── predict_decay ─────────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_predict_decay(self):
        from app.routers.graph import predict_decay

        mock_engine = MagicMock()
        mock_engine.predict_failure = AsyncMock(
            return_value={
                "source": "openai",
                "target": "gdpr",
                "days_to_failure": 120,
            }
        )

        with patch("app.routers.graph.DecayEngine", return_value=mock_engine):
            result = await predict_decay("openai", "gdpr", MagicMock(), {"sub": "test"})

        assert result.data["days_to_failure"] == 120

    # ─── counterfactual_node ───────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_counterfactual_node(self):
        from app.routers.graph import counterfactual_node

        mock_engine = MagicMock()
        mock_engine.remove_node_impact = AsyncMock(
            return_value={
                "removed_node": "openai",
                "impact": "high",
                "connections": 5,
            }
        )

        with patch("app.routers.graph.CounterfactualEngine", return_value=mock_engine):
            result = await counterfactual_node("openai", MagicMock(), {"sub": "test"})

        assert result.data["impact"] == "high"

    # ─── counterfactual_edge ───────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_counterfactual_edge(self):
        from app.routers.graph import counterfactual_edge

        mock_engine = MagicMock()
        mock_engine.edge_removal_impact = AsyncMock(
            return_value={
                "source": "openai",
                "target": "gdpr",
                "impact": "medium",
            }
        )

        with patch("app.routers.graph.CounterfactualEngine", return_value=mock_engine):
            result = await counterfactual_edge("openai", "gdpr", MagicMock(), {"sub": "test"})

        assert result.data["impact"] == "medium"

    # ─── weakest_link ──────────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_weakest_link(self):
        from app.routers.graph import weakest_link

        mock_engine = MagicMock()
        mock_engine.weakest_link = AsyncMock(
            return_value={
                "weakest_node": "api_subprocessors",
                "strength": 0.4,
            }
        )

        with patch("app.routers.graph.CounterfactualEngine", return_value=mock_engine):
            result = await weakest_link(MagicMock(), {"sub": "test"})

        assert result.data["weakest_node"] == "api_subprocessors"

    # ─── record_temporal_edge ──────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_record_temporal_edge(self):
        from app.routers.graph import record_temporal_edge

        mock_pg = MagicMock()
        mock_pg.record_temporal_edge = AsyncMock(
            return_value={
                "id": "edge-1",
                "source": "openai",
                "target": "gdpr",
                "version": 1,
            }
        )

        with patch("app.routers.graph.PowerGraphV2", return_value=mock_pg):
            result = await record_temporal_edge(
                "openai",
                "gdpr",
                "RELATED_TO",
                0.5,
                0.5,
                0.02,
                MagicMock(),
                AsyncMock(),
                {"sub": "test"},
            )

        assert result.data["source"] == "openai"

    # ─── edge_history ──────────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_edge_history(self):
        from app.routers.graph import edge_history

        mock_pg = MagicMock()
        mock_pg.get_edge_history = AsyncMock(
            return_value=[
                {"id": "e1", "version": 2, "weight": 0.8, "active": True},
                {"id": "e2", "version": 1, "weight": 0.5, "active": False},
            ]
        )

        with patch("app.routers.graph.PowerGraphV2", return_value=mock_pg):
            result = await edge_history("openai", "gdpr", MagicMock(), AsyncMock(), {"sub": "test"})

        assert len(result.data) == 2

    # ─── graph_drift ───────────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_graph_drift(self):
        from app.routers.graph import graph_drift

        mock_pg = MagicMock()
        mock_pg.detect_graph_drift = AsyncMock(
            return_value={
                "status": "stable",
                "drift_detected": False,
                "nodes": 10,
                "edges": 5,
            }
        )

        with patch("app.routers.graph.PowerGraphV2", return_value=mock_pg):
            result = await graph_drift(MagicMock(), AsyncMock(), {"sub": "test"})

        assert result.data["status"] == "stable"

    # ─── influence_rankings ────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_influence_rankings(self):
        from app.routers.graph import influence_rankings

        mock_pg = MagicMock()
        mock_pg.get_influence_rankings = AsyncMock(
            return_value=[
                {"node_id": "openai", "influence_score": 0.95},
                {"node_id": "gdpr", "influence_score": 0.88},
            ]
        )

        with patch("app.routers.graph.PowerGraph", return_value=mock_pg):
            result = await influence_rankings(10, MagicMock(), {"sub": "test"})

        assert len(result.data) == 2

    # ─── graph_dependencies ────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_graph_dependencies(self):
        from app.routers.graph import graph_dependencies

        mock_pg = MagicMock()
        mock_pg.trace_dependencies = AsyncMock(
            return_value={
                "decision_id": "dec-1",
                "dependencies": [{"source": "Evidence:ev-1", "chain_strength": 0.85}],
            }
        )

        with patch("app.routers.graph.PowerGraph", return_value=mock_pg):
            result = await graph_dependencies("dec-1", MagicMock(), {"sub": "test"})

        assert result.data["decision_id"] == "dec-1"

    # ─── decision_lineage ──────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_decision_lineage(self):
        from app.routers.graph import decision_lineage

        mock_pg = MagicMock()
        mock_pg.get_decision_lineage = AsyncMock(
            return_value={
                "decision_id": "dec-1",
                "dependencies": [],
                "mode": "graph_native",
            }
        )

        with patch("app.routers.graph.PowerGraph", return_value=mock_pg):
            result = await decision_lineage("dec-1", MagicMock(), {"sub": "test"})

        assert result.data["decision_id"] == "dec-1"

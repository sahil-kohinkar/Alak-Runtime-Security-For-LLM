"""Tests for memory routes with mocked dependencies."""

from unittest.mock import AsyncMock, patch

import pytest


class TestMemory:
    """Memory route tests."""

    # ─── mandala_stats ───────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_mandala_stats_success(self):
        from app.routers.memory import mandala_stats

        fake_stats = {"size": 42, "cache_hits": 10}
        with patch("app.routers.memory.mandala.stats", new=AsyncMock(return_value=fake_stats)):
            result = await mandala_stats(_={"sub": "test"})
            assert result.data == fake_stats

    @pytest.mark.asyncio(loop_scope="class")
    async def test_mandala_stats_error(self):
        from app.routers.memory import mandala_stats

        with patch("app.routers.memory.mandala.stats", new=AsyncMock(side_effect=ValueError("bad"))):
            with pytest.raises(ValueError):
                await mandala_stats(_={"sub": "test"})

    # ─── find_similar_embeddings ─────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_find_similar_embeddings_success(self):
        from app.routers.memory import find_similar_embeddings

        db = AsyncMock()
        engine_mock = AsyncMock()
        engine_mock.find_similar.return_value = ["result1", "result2"]

        with patch("app.routers.memory.StoryGenomeV2", return_value=engine_mock):
            result = await find_similar_embeddings(query="test query", db=db, _={"sub": "test"})
            assert result.data == ["result1", "result2"]
            engine_mock.find_similar.assert_called_once_with("test query")

    @pytest.mark.asyncio(loop_scope="class")
    async def test_find_similar_embeddings_error(self):
        from app.routers.memory import find_similar_embeddings

        db = AsyncMock()
        engine_mock = AsyncMock()
        engine_mock.find_similar.side_effect = Exception("search failed")

        with patch("app.routers.memory.StoryGenomeV2", return_value=engine_mock):
            with pytest.raises(Exception):
                await find_similar_embeddings(query="fail", db=db, _={"sub": "test"})

    # ─── populate_embeddings ─────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_populate_embeddings_success(self):
        from app.routers.memory import populate_embeddings

        db = AsyncMock()
        engine_mock = AsyncMock()
        engine_mock.populate_embeddings.return_value = {"count": 5}

        with patch("app.routers.memory.StoryGenomeV2", return_value=engine_mock):
            result = await populate_embeddings(db=db, _={"sub": "test"})
            assert result.data == {"count": 5}

    # ─── patterns_v2 ─────────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_patterns_v2_success(self):
        from app.routers.memory import patterns_v2

        db = AsyncMock()
        engine_mock = AsyncMock()
        engine_mock.detect_patterns_v2.return_value = {"patterns": ["p1"]}

        with patch("app.routers.memory.StoryGenomeV2", return_value=engine_mock):
            result = await patterns_v2(db=db, _={"sub": "test"})
            assert result.data == {"patterns": ["p1"]}

    # ─── narrative_patterns ──────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_narrative_patterns_success(self):
        from app.routers.memory import narrative_patterns

        db = AsyncMock()
        engine_mock = AsyncMock()
        engine_mock.detect_patterns.return_value = {"domain": "finance", "patterns": []}

        with patch("app.routers.memory.StoryGenome", return_value=engine_mock):
            result = await narrative_patterns(domain="finance", db=db, _={"sub": "test"})
            assert result.data == {"domain": "finance", "patterns": []}
            engine_mock.detect_patterns.assert_called_once_with("finance")

    # ─── similar_decisions ───────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_similar_decisions_success(self):
        from app.routers.memory import similar_decisions

        db = AsyncMock()
        engine_mock = AsyncMock()
        engine_mock.find_similar.return_value = [{"id": 1}]

        with patch("app.routers.memory.StoryGenome", return_value=engine_mock):
            result = await similar_decisions(query="test", db=db, _={"sub": "test"})
            assert result.data == [{"id": 1}]

    # ─── recall_decision ─────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_recall_decision_success(self):
        from app.routers.memory import recall_decision

        db = AsyncMock()
        memory_mock = AsyncMock()
        memory_mock.recall.return_value = {"decision": "x", "context": "y"}

        with patch("app.routers.memory.DecisionMemory", return_value=memory_mock):
            result = await recall_decision(query="test", domain="finance", db=db, _={"sub": "test"})
            assert result.data == {"decision": "x", "context": "y"}
            memory_mock.recall.assert_called_once_with("test", "finance")

    @pytest.mark.asyncio(loop_scope="class")
    async def test_recall_decision_error(self):
        from app.routers.memory import recall_decision

        db = AsyncMock()
        memory_mock = AsyncMock()
        memory_mock.recall.side_effect = Exception("recall failed")

        with patch("app.routers.memory.DecisionMemory", return_value=memory_mock):
            with pytest.raises(Exception):
                await recall_decision(query="test", db=db, _={"sub": "test"})

    # ─── memory_summary ──────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_memory_summary_success(self):
        from app.routers.memory import memory_summary

        db = AsyncMock()
        memory_mock = AsyncMock()
        memory_mock.pattern_summary.return_value = {"total": 100, "domains": ["general"]}

        with patch("app.routers.memory.DecisionMemory", return_value=memory_mock):
            result = await memory_summary(db=db, _={"sub": "test"})
            assert result.data == {"total": 100, "domains": ["general"]}

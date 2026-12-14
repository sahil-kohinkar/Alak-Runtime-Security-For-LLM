"""Tests for feedback routes with mocked dependencies."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest


class TestFeedback:
    """Feedback route tests."""

    # ─── record_feedback ─────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_record_feedback_success(self):
        from app.routers.feedback import record_feedback

        db = AsyncMock()
        engine_mock = AsyncMock()
        record_mock = MagicMock()
        record_mock.id = "fb-123"
        engine_mock.record.return_value = record_mock

        with patch("app.routers.feedback.FeedbackEngine", return_value=engine_mock):
            result = await record_feedback(
                decision_id="dec-1", was_correct=True, domain="general",
                notes="good", db=db, _={"sub": "test"}
            )
            assert result.data == {"status": "recorded", "id": "fb-123"}
            engine_mock.record.assert_called_once_with("dec-1", True, "general", "good")

    @pytest.mark.asyncio(loop_scope="class")
    async def test_record_feedback_error(self):
        from app.routers.feedback import record_feedback

        db = AsyncMock()
        engine_mock = AsyncMock()
        engine_mock.record.side_effect = Exception("db error")

        with patch("app.routers.feedback.FeedbackEngine", return_value=engine_mock):
            with pytest.raises(Exception):
                await record_feedback(
                    decision_id="dec-1", was_correct=False, db=db, _={"sub": "test"}
                )

    # ─── feedback_stats ──────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_feedback_stats_success(self):
        from app.routers.feedback import feedback_stats

        db = AsyncMock()
        engine_mock = AsyncMock()
        engine_mock.get_stats.return_value = {"positive": 10, "negative": 2}

        with patch("app.routers.feedback.FeedbackEngine", return_value=engine_mock):
            result = await feedback_stats(db=db, _={"sub": "test"})
            assert result.data == {"positive": 10, "negative": 2}

    @pytest.mark.asyncio(loop_scope="class")
    async def test_feedback_stats_error(self):
        from app.routers.feedback import feedback_stats

        db = AsyncMock()
        engine_mock = AsyncMock()
        engine_mock.get_stats.side_effect = RuntimeError("stats unavailable")

        with patch("app.routers.feedback.FeedbackEngine", return_value=engine_mock):
            with pytest.raises(RuntimeError):
                await feedback_stats(db=db, _={"sub": "test"})

    # ─── cost_stats ──────────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_cost_stats_success(self):
        from app.routers.feedback import cost_stats

        result = await cost_stats(_={"sub": "test"})
        assert result.data["model"] == "cost_intelligence_v1"
        assert "deepseek-v4-flash" in result.data["tier1_model"]

    @pytest.mark.asyncio(loop_scope="class")
    async def test_cost_stats_structure(self):
        from app.routers.feedback import cost_stats

        result = await cost_stats(_={"sub": "admin"})
        assert "tier2_models" in result.data
        assert "strategy" in result.data
        assert "estimated_savings_per_request" in result.data

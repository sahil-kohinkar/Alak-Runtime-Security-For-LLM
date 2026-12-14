"""Tests for Events router — timeline and replay endpoints."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.schemas.response import Envelope


class TestDecisionTimeline:
    @pytest.mark.asyncio(loop_scope="class")
    async def test_success(self):
        from app.routers.events import decision_timeline

        store = MagicMock()
        store.get_timeline = AsyncMock(
            return_value=[
                {
                    "event_type": "decision.requested",
                    "data": {"query": "test"},
                    "timestamp": "2026-01-01T00:00:00+00:00",
                }
            ]
        )
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.events.EventStore", return_value=store):
            result = await decision_timeline("dec-001", token)

        assert isinstance(result, Envelope)
        assert result.data[0]["event_type"] == "decision.requested"
        store.get_timeline.assert_called_once_with("dec-001")

    @pytest.mark.asyncio(loop_scope="class")
    async def test_empty(self):
        from app.routers.events import decision_timeline

        store = MagicMock()
        store.get_timeline = AsyncMock(return_value=[])
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.events.EventStore", return_value=store):
            result = await decision_timeline("nonexistent", token)

        assert result.data == []

    @pytest.mark.asyncio(loop_scope="class")
    async def test_error(self):
        from app.routers.events import decision_timeline

        store = MagicMock()
        store.get_timeline = AsyncMock(side_effect=Exception("db error"))
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.events.EventStore", return_value=store):
            with pytest.raises(Exception, match="db error"):
                await decision_timeline("dec-001", token)


class TestReplayDecision:
    @pytest.mark.asyncio(loop_scope="class")
    async def test_replay_found(self):
        from app.routers.events import replay_decision

        store = MagicMock()
        store.replay_decision = AsyncMock(
            return_value={
                "decision_id": "dec-001",
                "total_steps": 5,
                "timeline": [],
                "replayable": True,
            }
        )
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.events.EventStore", return_value=store):
            result = await replay_decision("dec-001", token)

        assert isinstance(result, Envelope)
        assert result.data["decision_id"] == "dec-001"
        assert result.data["replayable"] is True
        store.replay_decision.assert_called_once_with("dec-001")

    @pytest.mark.asyncio(loop_scope="class")
    async def test_not_found(self):
        from app.routers.events import replay_decision

        store = MagicMock()
        store.replay_decision = AsyncMock(
            return_value={"status": "not_found", "decision_id": "unknown"}
        )
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.events.EventStore", return_value=store):
            result = await replay_decision("unknown", token)

        assert result.data["status"] == "not_found"

    @pytest.mark.asyncio(loop_scope="class")
    async def test_error(self):
        from app.routers.events import replay_decision

        store = MagicMock()
        store.replay_decision = AsyncMock(side_effect=Exception("replay failed"))
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.events.EventStore", return_value=store):
            with pytest.raises(Exception, match="replay failed"):
                await replay_decision("dec-001", token)

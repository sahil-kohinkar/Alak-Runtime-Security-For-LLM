"""Tests for Senate router — debate V1 and V2 endpoints."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.schemas.response import Envelope


class TestSenateDebate:
    @pytest.mark.asyncio(loop_scope="class")
    async def test_success(self):
        from app.routers.senate import senate_debate

        consensus = MagicMock()
        senate = MagicMock()
        senate.debate = AsyncMock(
            return_value={
                "answer": "Invest in cloud",
                "agreement": 0.85,
                "votes": [],
                "debate_rounds": [],
                "total_rounds": 1,
            }
        )
        db = AsyncMock()
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with (
            patch("app.routers.senate.get_consensus", return_value=consensus),
            patch("app.routers.senate.OracleSenate", return_value=senate),
        ):
            result = await senate_debate(
                "Should we invest?",
                "context data",
                "opencode-flash,opencode-mimo",
                2,
                db,
                token,
            )

        assert isinstance(result, Envelope)
        assert result.data["answer"] == "Invest in cloud"
        senate.debate.assert_called_once_with(
            "Should we invest?",
            "context data",
            ["opencode-flash", "opencode-mimo"],
            2,
        )

    @pytest.mark.asyncio(loop_scope="class")
    async def test_default_args(self):
        from app.routers.senate import senate_debate

        consensus = MagicMock()
        senate = MagicMock()
        senate.debate = AsyncMock(return_value={"answer": "yes"})
        db = AsyncMock()
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with (
            patch("app.routers.senate.get_consensus", return_value=consensus),
            patch("app.routers.senate.OracleSenate", return_value=senate),
        ):
            result = await senate_debate("Test?", db=db, _=token)

        senate.debate.assert_called_once_with(
            "Test?", "", ["opencode-flash", "opencode-mimo", "opencode-pro"], 1
        )

    @pytest.mark.asyncio(loop_scope="class")
    async def test_error(self):
        from app.routers.senate import senate_debate

        consensus = MagicMock()
        senate = MagicMock()
        senate.debate = AsyncMock(side_effect=Exception("debate failed"))
        db = AsyncMock()
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with (
            patch("app.routers.senate.get_consensus", return_value=consensus),
            patch("app.routers.senate.OracleSenate", return_value=senate),
        ):
            with pytest.raises(Exception, match="debate failed"):
                await senate_debate("Q?", db=db, _=token)


class TestSenateV2Debate:
    @pytest.mark.asyncio(loop_scope="class")
    async def test_success(self):
        from app.routers.senate import senate_v2_debate

        consensus = MagicMock()
        senate_v2 = MagicMock()
        senate_v2.debate = AsyncMock(
            return_value={
                "answer": "Consensus reached",
                "proposer": "opencode-pro",
                "critic": "opencode-flash",
            }
        )
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with (
            patch("app.routers.senate.get_consensus", return_value=consensus),
            patch("app.routers.senate.OracleSenateV2", return_value=senate_v2),
        ):
            result = await senate_v2_debate(
                "Should we pivot?",
                "market data",
                "opencode-pro",
                "opencode-flash",
                "opencode-mimo",
                "opencode-pro",
                token,
            )

        assert isinstance(result, Envelope)
        assert result.data["answer"] == "Consensus reached"
        senate_v2.debate.assert_called_once_with(
            "Should we pivot?",
            "market data",
            "opencode-pro",
            "opencode-flash",
            "opencode-mimo",
            "opencode-pro",
        )

    @pytest.mark.asyncio(loop_scope="class")
    async def test_default_args(self):
        from app.routers.senate import senate_v2_debate

        consensus = MagicMock()
        senate_v2 = MagicMock()
        senate_v2.debate = AsyncMock(return_value={"answer": "default"})
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with (
            patch("app.routers.senate.get_consensus", return_value=consensus),
            patch("app.routers.senate.OracleSenateV2", return_value=senate_v2),
        ):
            result = await senate_v2_debate("Test?", _=token)

        senate_v2.debate.assert_called_once_with(
            "Test?", "", "opencode-pro", "opencode-flash", "opencode-mimo", "opencode-pro"
        )

    @pytest.mark.asyncio(loop_scope="class")
    async def test_error(self):
        from app.routers.senate import senate_v2_debate

        consensus = MagicMock()
        senate_v2 = MagicMock()
        senate_v2.debate = AsyncMock(side_effect=Exception("V2 debate error"))
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with (
            patch("app.routers.senate.get_consensus", return_value=consensus),
            patch("app.routers.senate.OracleSenateV2", return_value=senate_v2),
        ):
            with pytest.raises(Exception, match="V2 debate error"):
                await senate_v2_debate("Q?", _=token)

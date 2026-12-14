"""Tests for policy routes with mocked dependencies."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest


class TestPolicies:
    """Policy route tests."""

    # ─── list_policies ──────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_list_policies_success(self):
        from app.routers.policies import list_policies

        db = AsyncMock()
        engine_mock = AsyncMock()
        engine_mock.get_policies.return_value = [
            MagicMock(id="p-1", name="policy1"),
            MagicMock(id="p-2", name="policy2"),
        ]

        with patch("app.routers.policies.PolicyEngine", return_value=engine_mock):
            result = await list_policies(policy_type="", db=db, _={"sub": "test"})
            assert len(result.data) == 2
            engine_mock.get_policies.assert_called_once_with(None)

    @pytest.mark.asyncio(loop_scope="class")
    async def test_list_policies_filtered(self):
        from app.routers.policies import list_policies

        db = AsyncMock()
        engine_mock = AsyncMock()
        engine_mock.get_policies.return_value = [MagicMock(id="p-3")]

        with patch("app.routers.policies.PolicyEngine", return_value=engine_mock):
            result = await list_policies(policy_type="access", db=db, _={"sub": "test"})
            assert len(result.data) == 1
            engine_mock.get_policies.assert_called_once_with("access")

    # ─── create_policy ──────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_create_policy_success(self):
        from app.routers.policies import create_policy

        db = AsyncMock()
        engine_mock = AsyncMock()
        policy_mock = MagicMock()
        policy_mock.id = "p-new"
        policy_mock.name = "test policy"
        policy_mock.condition = "role == admin"
        policy_mock.action = "allow"
        engine_mock.add_policy.return_value = policy_mock

        with patch("app.routers.policies.PolicyEngine", return_value=engine_mock):
            result = await create_policy(
                name="test policy", policy_type="access",
                condition="role == admin", action="allow",
                priority="high", db=db, _={"sub": "test"}
            )
            assert result.data["id"] == "p-new"
            assert result.data["name"] == "test policy"
            engine_mock.add_policy.assert_called_once_with(
                "test policy", "access", "role == admin", "allow", "high"
            )

    @pytest.mark.asyncio(loop_scope="class")
    async def test_create_policy_error(self):
        from app.routers.policies import create_policy

        db = AsyncMock()
        engine_mock = AsyncMock()
        engine_mock.add_policy.side_effect = ValueError("invalid condition")

        with patch("app.routers.policies.PolicyEngine", return_value=engine_mock):
            with pytest.raises(ValueError):
                await create_policy(
                    name="bad", policy_type="access",
                    condition="1", action="deny",
                    db=db, _={"sub": "test"}
                )

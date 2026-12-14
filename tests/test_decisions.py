"""Tests for decision routes with mocked dependencies."""

from unittest.mock import AsyncMock, patch

import pytest
from fastapi import HTTPException


class TestDecisions:
    """Decision route tests."""

    # ─── list_decisions ─────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_list_decisions_recent(self):
        from app.routers.decisions import list_decisions

        db = AsyncMock()
        repo_mock = AsyncMock()
        repo_mock.list_recent.return_value = [{"id": 1}, {"id": 2}]

        with patch("app.routers.decisions.DecisionRepository", return_value=repo_mock):
            result = await list_decisions(db=db, token={"sub": "test", "tenant_id": "t1"}, flagged=False)
            assert len(result.data) == 2
            repo_mock.list_recent.assert_called_once_with(50, "t1")

    @pytest.mark.asyncio(loop_scope="class")
    async def test_list_decisions_flagged(self):
        from app.routers.decisions import list_decisions

        db = AsyncMock()
        repo_mock = AsyncMock()
        repo_mock.list_flagged.return_value = [{"id": 3}]

        with patch("app.routers.decisions.DecisionRepository", return_value=repo_mock):
            result = await list_decisions(db=db, token={"sub": "test", "tenant_id": "t1"}, flagged=True)
            assert len(result.data) == 1
            repo_mock.list_flagged.assert_called_once_with(50, "t1")

    @pytest.mark.asyncio(loop_scope="class")
    async def test_list_decisions_default_tenant(self):
        from app.routers.decisions import list_decisions

        db = AsyncMock()
        repo_mock = AsyncMock()
        repo_mock.list_recent.return_value = []

        with patch("app.routers.decisions.DecisionRepository", return_value=repo_mock):
            result = await list_decisions(db=db, token={"sub": "test"}, flagged=False)
            repo_mock.list_recent.assert_called_once_with(50, "default")

    # ─── login ──────────────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_login_success(self):
        from app.routers.decisions import login

        with patch("app.routers.decisions.settings") as mock_settings:
            mock_settings.jwt_secret_key = "secret123"
            with patch("app.middleware.auth.create_access_token", return_value="tok") as mock_create:
                result = await login(username="admin", password="secret123", tenant_id="t1")
                assert result.data["access_token"] == "tok"
                assert result.data["token_type"] == "bearer"
                assert result.data["tenant_id"] == "t1"
                mock_create.assert_called_once_with({"sub": "admin"}, "t1")

    @pytest.mark.asyncio(loop_scope="class")
    async def test_login_invalid_credentials(self):
        from app.routers.decisions import login

        with patch("app.routers.decisions.settings") as mock_settings:
            mock_settings.jwt_secret_key = "secret123"
            with pytest.raises(HTTPException) as exc:
                await login(username="admin", password="wrong", tenant_id="default")
            assert exc.value.status_code == 401
            assert "Invalid credentials" in exc.value.detail

    @pytest.mark.asyncio(loop_scope="class")
    async def test_login_default_tenant(self):
        from app.routers.decisions import login

        with patch("app.routers.decisions.settings") as mock_settings:
            mock_settings.jwt_secret_key = "secret123"
            with patch("app.middleware.auth.create_access_token", return_value="tok"):
                result = await login(username="admin", password="secret123")
                assert result.data["tenant_id"] == "default"

"""Tests for Marketplace router — package listing & install endpoints."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.schemas.response import Envelope


class TestListMarketplace:
    @pytest.mark.asyncio(loop_scope="class")
    async def test_success(self):
        from app.routers.marketplace import list_marketplace

        mp = MagicMock()
        mp.list_packages = AsyncMock(
            return_value=[
                {"name": "finance-pack", "version": "2.0.0", "category": "finance"},
            ]
        )
        db = AsyncMock()
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.marketplace.Marketplace", return_value=mp):
            result = await list_marketplace("", db, token)

        assert isinstance(result, Envelope)
        assert result.data == [
            {"name": "finance-pack", "version": "2.0.0", "category": "finance"},
        ]
        mp.list_packages.assert_called_once_with(None)

    @pytest.mark.asyncio(loop_scope="class")
    async def test_with_category_filter(self):
        from app.routers.marketplace import list_marketplace

        mp = MagicMock()
        mp.list_packages = AsyncMock(return_value=[])
        db = AsyncMock()
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.marketplace.Marketplace", return_value=mp):
            result = await list_marketplace("medical", db, token)

        mp.list_packages.assert_called_once_with("medical")
        assert result.data == []

    @pytest.mark.asyncio(loop_scope="class")
    async def test_error(self):
        from app.routers.marketplace import list_marketplace

        mp = MagicMock()
        mp.list_packages = AsyncMock(side_effect=Exception("market down"))
        db = AsyncMock()
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.marketplace.Marketplace", return_value=mp):
            with pytest.raises(Exception, match="market down"):
                await list_marketplace("", db, token)


class TestInstallPackage:
    @pytest.mark.asyncio(loop_scope="class")
    async def test_success(self):
        from app.routers.marketplace import install_package

        mp = MagicMock()
        mp.install = AsyncMock(return_value={"status": "installed", "name": "security-pack"})
        graphify = MagicMock()
        db = AsyncMock()
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.marketplace.Marketplace", return_value=mp):
            result = await install_package("security-pack", graphify, db, token)

        assert result.data == {"status": "installed", "name": "security-pack"}
        mp.install.assert_called_once_with("security-pack", graphify)

    @pytest.mark.asyncio(loop_scope="class")
    async def test_error(self):
        from app.routers.marketplace import install_package

        mp = MagicMock()
        mp.install = AsyncMock(side_effect=Exception("package not found"))
        graphify = MagicMock()
        db = AsyncMock()
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.marketplace.Marketplace", return_value=mp):
            with pytest.raises(Exception, match="package not found"):
                await install_package("unknown", graphify, db, token)

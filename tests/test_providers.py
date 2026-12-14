"""Tests for Providers router — registry & benchmark endpoints."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.schemas.response import Envelope


class TestListProviders:
    @pytest.mark.asyncio(loop_scope="class")
    async def test_success(self):
        from app.routers.providers import list_providers

        consensus = MagicMock()
        registry = MagicMock()
        registry.list_providers.return_value = [
            {"name": "openai", "status": "online"},
        ]
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with (
            patch("app.routers.providers.get_consensus", return_value=consensus),
            patch("app.routers.providers.ProviderRegistry", return_value=registry),
        ):
            result = await list_providers("", token)

        assert isinstance(result, Envelope)
        assert result.data == [{"name": "openai", "status": "online"}]
        registry.list_providers.assert_called_once_with(None)

    @pytest.mark.asyncio(loop_scope="class")
    async def test_with_tier_filter(self):
        from app.routers.providers import list_providers

        consensus = MagicMock()
        registry = MagicMock()
        registry.list_providers.return_value = []
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with (
            patch("app.routers.providers.get_consensus", return_value=consensus),
            patch("app.routers.providers.ProviderRegistry", return_value=registry),
        ):
            result = await list_providers("premium", token)

        registry.list_providers.assert_called_once_with("premium")
        assert result.data == []

    @pytest.mark.asyncio(loop_scope="class")
    async def test_error(self):
        from app.routers.providers import list_providers

        consensus = MagicMock()
        registry = MagicMock()
        registry.list_providers.side_effect = Exception("registry error")
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with (
            patch("app.routers.providers.get_consensus", return_value=consensus),
            patch("app.routers.providers.ProviderRegistry", return_value=registry),
        ):
            with pytest.raises(Exception, match="registry error"):
                await list_providers("", token)


class TestProviderHealth:
    @pytest.mark.asyncio(loop_scope="class")
    async def test_success(self):
        from app.routers.providers import provider_health

        consensus = MagicMock()
        registry = MagicMock()
        registry.get_health_status = AsyncMock(
            return_value={"openai": "ok", "anthropic": "degraded"}
        )
        db = AsyncMock()
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with (
            patch("app.routers.providers.get_consensus", return_value=consensus),
            patch("app.routers.providers.ProviderRegistry", return_value=registry),
        ):
            result = await provider_health(db, token)

        assert isinstance(result, Envelope)
        assert result.data == {"openai": "ok", "anthropic": "degraded"}
        registry.get_health_status.assert_called_once()

    @pytest.mark.asyncio(loop_scope="class")
    async def test_error(self):
        from app.routers.providers import provider_health

        consensus = MagicMock()
        registry = MagicMock()
        registry.get_health_status = AsyncMock(side_effect=Exception("db down"))
        db = AsyncMock()
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with (
            patch("app.routers.providers.get_consensus", return_value=consensus),
            patch("app.routers.providers.ProviderRegistry", return_value=registry),
        ):
            with pytest.raises(Exception, match="db down"):
                await provider_health(db, token)


class TestCheckProvider:
    @pytest.mark.asyncio(loop_scope="class")
    async def test_success(self):
        from app.routers.providers import check_provider

        consensus = MagicMock()
        registry = MagicMock()
        registry.check_health = AsyncMock(return_value={"provider": "openai", "status": "ok"})
        db = AsyncMock()
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with (
            patch("app.routers.providers.get_consensus", return_value=consensus),
            patch("app.routers.providers.ProviderRegistry", return_value=registry),
        ):
            result = await check_provider("openai", db, token)

        assert result.data == {"provider": "openai", "status": "ok"}
        registry.check_health.assert_called_once_with("openai")

    @pytest.mark.asyncio(loop_scope="class")
    async def test_error(self):
        from app.routers.providers import check_provider

        consensus = MagicMock()
        registry = MagicMock()
        registry.check_health = AsyncMock(side_effect=Exception("provider not found"))
        db = AsyncMock()
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with (
            patch("app.routers.providers.get_consensus", return_value=consensus),
            patch("app.routers.providers.ProviderRegistry", return_value=registry),
        ):
            with pytest.raises(Exception, match="provider not found"):
                await check_provider("unknown", db, token)


class TestProviderRankings:
    @pytest.mark.asyncio(loop_scope="class")
    async def test_success(self):
        from app.routers.providers import provider_rankings

        engine = MagicMock()
        engine.compute_rankings = AsyncMock(
            return_value=[{"provider": "openai", "score": 98}]
        )
        db = AsyncMock()
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.providers.ProviderBenchmarkEngine", return_value=engine):
            result = await provider_rankings(db, token)

        assert result.data == [{"provider": "openai", "score": 98}]

    @pytest.mark.asyncio(loop_scope="class")
    async def test_error(self):
        from app.routers.providers import provider_rankings

        engine = MagicMock()
        engine.compute_rankings = AsyncMock(side_effect=Exception("no data"))
        db = AsyncMock()
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.providers.ProviderBenchmarkEngine", return_value=engine):
            with pytest.raises(Exception, match="no data"):
                await provider_rankings(db, token)


class TestBestProvider:
    @pytest.mark.asyncio(loop_scope="class")
    async def test_success(self):
        from app.routers.providers import best_provider

        engine = MagicMock()
        engine.get_best_provider = AsyncMock(
            return_value={"provider": "claude", "domain": "general", "score": 94}
        )
        db = AsyncMock()
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.providers.ProviderBenchmarkEngine", return_value=engine):
            result = await best_provider("general", db, token)

        assert result.data == {"provider": "claude", "domain": "general", "score": 94}
        engine.get_best_provider.assert_called_once_with("general")

    @pytest.mark.asyncio(loop_scope="class")
    async def test_with_domain(self):
        from app.routers.providers import best_provider

        engine = MagicMock()
        engine.get_best_provider = AsyncMock(
            return_value={"provider": "gpt-4", "domain": "coding", "score": 96}
        )
        db = AsyncMock()
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.providers.ProviderBenchmarkEngine", return_value=engine):
            result = await best_provider("coding", db, token)

        engine.get_best_provider.assert_called_once_with("coding")
        assert result.data["provider"] == "gpt-4"

    @pytest.mark.asyncio(loop_scope="class")
    async def test_error(self):
        from app.routers.providers import best_provider

        engine = MagicMock()
        engine.get_best_provider = AsyncMock(side_effect=Exception("no benchmark data"))
        db = AsyncMock()
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.providers.ProviderBenchmarkEngine", return_value=engine):
            with pytest.raises(Exception, match="no benchmark data"):
                await best_provider("general", db, token)

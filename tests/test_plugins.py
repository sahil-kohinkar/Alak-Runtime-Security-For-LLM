"""Tests for Plugins router — registry & hook endpoints."""

from unittest.mock import MagicMock, patch

import pytest

from app.schemas.response import Envelope


class TestListPlugins:
    @pytest.mark.asyncio(loop_scope="class")
    async def test_success(self):
        from app.routers.plugins import list_plugins

        mock_plugin = MagicMock()
        mock_plugin.name = "test-plugin"
        mock_plugin.version = "1.0.0"
        mock_plugin.plugin_type = "custom"
        mock_plugin.status = MagicMock()
        mock_plugin.status.value = "loaded"
        mock_plugin.author = "alice"
        mock_plugin.description = "A test plugin"

        registry = MagicMock()
        registry.list_all.return_value = [mock_plugin]
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.plugins.plugin_registry", registry):
            result = await list_plugins(token)

        assert isinstance(result, Envelope)
        assert result.data == [
            {
                "name": "test-plugin",
                "version": "1.0.0",
                "type": "custom",
                "status": "loaded",
                "author": "alice",
                "description": "A test plugin",
            }
        ]

    @pytest.mark.asyncio(loop_scope="class")
    async def test_empty(self):
        from app.routers.plugins import list_plugins

        registry = MagicMock()
        registry.list_all.return_value = []
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.plugins.plugin_registry", registry):
            result = await list_plugins(token)

        assert result.data == []

    @pytest.mark.asyncio(loop_scope="class")
    async def test_error(self):
        from app.routers.plugins import list_plugins

        registry = MagicMock()
        registry.list_all.side_effect = Exception("registry failed")
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.plugins.plugin_registry", registry):
            with pytest.raises(Exception, match="registry failed"):
                await list_plugins(token)


class TestRegisterPlugin:
    @pytest.mark.asyncio(loop_scope="class")
    async def test_register_new(self):
        from app.routers.plugins import register_plugin

        registry = MagicMock()
        registry.get.return_value = None
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.plugins.plugin_registry", registry):
            result = await register_plugin("my-plugin", "trust", token)

        assert result.data == {"status": "registered", "name": "my-plugin", "type": "trust"}
        registry.register.assert_called_once()
        registered_plugin = registry.register.call_args[0][0]
        assert registered_plugin.name == "my-plugin"
        assert registered_plugin.plugin_type == "trust"

    @pytest.mark.asyncio(loop_scope="class")
    async def test_already_registered(self):
        from app.routers.plugins import register_plugin

        registry = MagicMock()
        registry.get.return_value = MagicMock()
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.plugins.plugin_registry", registry):
            result = await register_plugin("existing", "custom", token)

        assert result.data == {"status": "already_registered", "name": "existing"}
        registry.register.assert_not_called()

    @pytest.mark.asyncio(loop_scope="class")
    async def test_default_type(self):
        from app.routers.plugins import register_plugin

        registry = MagicMock()
        registry.get.return_value = None
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.plugins.plugin_registry", registry):
            result = await register_plugin("default-plugin", _=token)

        assert result.data["type"] == "custom"
        registered_plugin = registry.register.call_args[0][0]
        assert registered_plugin.plugin_type == "custom"


class TestHookStats:
    @pytest.mark.asyncio(loop_scope="class")
    async def test_success(self):
        from app.routers.plugins import hook_stats

        hooks = MagicMock()
        hooks.stats.return_value = {
            "total_hooks": 5,
            "active": 3,
            "blocked": 1,
        }
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.plugins.hooks", hooks):
            result = await hook_stats(token)

        assert isinstance(result, Envelope)
        assert result.data == {"total_hooks": 5, "active": 3, "blocked": 1}

    @pytest.mark.asyncio(loop_scope="class")
    async def test_error(self):
        from app.routers.plugins import hook_stats

        hooks = MagicMock()
        hooks.stats.side_effect = Exception("stats unavailable")
        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch("app.routers.plugins.hooks", hooks):
            with pytest.raises(Exception, match="stats unavailable"):
                await hook_stats(token)

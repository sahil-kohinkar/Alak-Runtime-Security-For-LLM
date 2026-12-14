"""
Plugin Architecture — Post-Yantra Phase 1.

Transforms Oracle into a modular runtime where every capability is a plugin.
Plugins implement a common interface and are auto-discovered at startup.

Lifecycle: LOAD → INIT → RUN → SHUTDOWN
Hook Points: on_decision_requested, on_decision_completed,
             on_threat_detected, on_compliance_check, on_graph_update
"""

import importlib
import inspect
import os
from abc import ABC
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from sqlalchemy import JSON, Column, DateTime, String, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.decision import Base


class PluginStatus(str, Enum):
    LOADED = "loaded"
    INITIALIZING = "initializing"
    RUNNING = "running"
    PAUSED = "paused"
    ERROR = "error"
    SHUTDOWN = "shutdown"


class PluginManifest(Base):
    __tablename__ = "plugin_manifest"

    id = Column(String, primary_key=True)
    name = Column(String, nullable=False, unique=True)
    version = Column(String, default="0.1.0")
    plugin_type = Column(
        String, nullable=False
    )  # trust, threat, compliance, graph, memory, provider, custom
    status = Column(String, default=PluginStatus.LOADED.value)
    author = Column(String, default="")
    description = Column(String, default="")
    config = Column(JSON, default=dict)
    entry_point = Column(String, nullable=False)  # module.ClassName
    enabled = Column(String, default="true")
    created_at = Column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class OraclePlugin(ABC):
    """Base class for all Alak plugins."""

    # Plugin metadata
    name: str = "unnamed"
    version: str = "0.1.0"
    plugin_type: str = "custom"
    author: str = ""
    description: str = ""

    def __init__(self, config: dict | None = None):
        self.config = config or {}
        self.status = PluginStatus.LOADED
        self._started = False

    # ── Lifecycle Hooks ──

    async def on_load(self):
        """Called when plugin is discovered and loaded."""
        self.status = PluginStatus.LOADED

    async def on_init(self):
        """Called when plugin is initialized (DB connections, etc)."""
        self.status = PluginStatus.INITIALIZING

    async def on_start(self):
        """Called when plugin starts running."""
        self.status = PluginStatus.RUNNING
        self._started = True

    async def on_shutdown(self):
        """Called when plugin is shutting down."""
        self.status = PluginStatus.SHUTDOWN

    # ── Decision Hooks ──

    async def on_decision_requested(self, context: dict) -> dict:
        """Called before Oracle processes a decision. Return modified context."""
        return context

    async def on_decision_completed(self, result: dict) -> dict:
        """Called after Oracle completes a decision. Return modified result."""
        return result

    async def on_threat_detected(self, threat_result: dict) -> dict:
        """Called when a threat is detected."""
        return threat_result

    async def on_compliance_check(self, compliance_result: dict) -> dict:
        """Called after compliance assessment."""
        return compliance_result

    async def on_graph_update(self, graph_change: dict) -> dict:
        """Called when the knowledge graph is updated."""
        return graph_change

    # ── Configuration ──

    def get_config(self, key: str, default=None):
        return self.config.get(key, default)

    def set_config(self, key: str, value):
        self.config[key] = value

    # ── Status ──

    @property
    def is_running(self) -> bool:
        return self._started and self.status == PluginStatus.RUNNING


class PluginRegistry:
    """Discovers, loads, and manages Oracle plugins."""

    def __init__(self, db: AsyncSession | None = None):
        self._plugins: dict[str, OraclePlugin] = {}
        self.db = db

    def register(self, plugin: OraclePlugin):
        """Register a plugin instance."""
        self._plugins[plugin.name] = plugin

    def get(self, name: str) -> Optional[OraclePlugin]:
        return self._plugins.get(name)

    def list_all(self) -> list[OraclePlugin]:
        return list(self._plugins.values())

    def list_by_type(self, plugin_type: str) -> list[OraclePlugin]:
        return [p for p in self._plugins.values() if p.plugin_type == plugin_type]

    def unregister(self, name: str):
        self._plugins.pop(name, None)

    # ── Lifecycle Management ──

    async def start_all(self):
        """Initialize and start all registered plugins."""
        for plugin in self._plugins.values():
            await self._start_plugin(plugin)

    async def shutdown_all(self):
        for plugin in self._plugins.values():
            try:
                await plugin.on_shutdown()
            except Exception:
                pass

    async def _start_plugin(self, plugin: OraclePlugin):
        try:
            await plugin.on_load()
            await plugin.on_init()
            await plugin.on_start()
            if self.db:
                await self._persist_manifest(plugin)
        except Exception as e:
            plugin.status = PluginStatus.ERROR
            if self.db:
                await self._persist_manifest(plugin, error=str(e)[:200])

    # ── Hook Broadcasting ──

    async def broadcast_decision_requested(self, context: dict) -> dict:
        for plugin in self.list_by_type("trust") + self.list_by_type("custom"):
            if plugin.is_running:
                try:
                    context = await plugin.on_decision_requested(context)
                except Exception:
                    pass
        return context

    async def broadcast_decision_completed(self, result: dict) -> dict:
        for plugin in (
            self.list_by_type("compliance")
            + self.list_by_type("memory")
            + self.list_by_type("custom")
        ):
            if plugin.is_running:
                try:
                    result = await plugin.on_decision_completed(result)
                except Exception:
                    pass
        return result

    # ── File-based Discovery ──

    @classmethod
    def discover_from_directory(cls, directory: str = "plugins") -> list[type]:
        """Scan a directory for Python files containing OraclePlugin subclasses."""
        discovered = []
        if not os.path.isdir(directory):
            return discovered

        for filename in os.listdir(directory):
            if filename.endswith(".py") and not filename.startswith("_"):
                module_name = f"plugins.{filename[:-3]}"
                try:
                    module = importlib.import_module(module_name)
                    for _, obj in inspect.getmembers(module, inspect.isclass):
                        if issubclass(obj, OraclePlugin) and obj is not OraclePlugin:
                            discovered.append(obj)
                except Exception:
                    pass

        return discovered

    # ── Persistence ──

    async def _persist_manifest(self, plugin: OraclePlugin, error: str = ""):
        if not self.db:
            return
        existing = await self.db.execute(
            select(PluginManifest).where(PluginManifest.name == plugin.name)
        )
        record = existing.scalar_one_or_none()
        if record:
            record.status = PluginStatus.ERROR.value if error else plugin.status.value
            record.version = plugin.version
            record.config = plugin.config
        else:
            import uuid

            record = PluginManifest(
                id=str(uuid.uuid4()),
                name=plugin.name,
                version=plugin.version,
                plugin_type=plugin.plugin_type,
                status=plugin.status.value,
                author=plugin.author,
                description=plugin.description,
                config=plugin.config,
                entry_point=f"{plugin.__class__.__module__}.{plugin.__class__.__name__}",
            )
            self.db.add(record)
        await self.db.commit()


# Singleton
plugin_registry = PluginRegistry()

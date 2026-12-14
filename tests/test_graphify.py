"""Tests for Graphify — now async with Neo4j backend + NetworkX fallback."""

import pytest

from app.fabrics.knowledge.graphify import Graphify


@pytest.mark.asyncio
async def test_graphify_seed_data():
    g = Graphify()
    health = await g.health()
    assert health["nodes"] > 5  # Fallback seeds 20+ nodes


@pytest.mark.asyncio
async def test_query_existing_entity():
    g = Graphify()
    result = await g.query("openai")
    assert result["entity"] == "openai"
    assert len(result["relations"]) > 0


@pytest.mark.asyncio
async def test_query_missing_entity():
    g = Graphify()
    result = await g.query("nonexistent_entity")
    assert result["relations"] == []
    assert result["coverage"] == 0.0


@pytest.mark.asyncio
async def test_search_relevant():
    g = Graphify()
    result = await g.search_relevant("openai compliance data")
    assert result["total_relevant"] >= 1


@pytest.mark.asyncio
async def test_add_fact():
    g = Graphify()
    health_before = await g.health()
    await g.add_fact("new_source", "new_target", "tests")
    health_after = await g.health()
    assert health_after["nodes"] >= health_before["nodes"]


@pytest.mark.asyncio
async def test_find_paths():
    g = Graphify()
    paths = await g.find_paths("openai", "gdpr")
    assert len(paths) > 0


@pytest.mark.asyncio
async def test_health():
    g = Graphify()
    health = await g.health()
    assert health["backend"] == "networkx_fallback"
    assert health["nodes"] > 0

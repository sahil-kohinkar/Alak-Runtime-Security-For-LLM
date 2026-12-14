"""Tests for Health router — health check, version & observability endpoints."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.schemas.response import Envelope


class TestHealth:
    @pytest.mark.asyncio(loop_scope="class")
    async def test_all_ok(self):
        from app.routers.health import health

        db_session = AsyncMock()
        db_result = MagicMock()
        db_session.__aenter__.return_value = db_session
        db_session.__aexit__.return_value = None
        db_session.execute.return_value = db_result

        redis = AsyncMock()
        redis.ping = AsyncMock(return_value=True)

        async def mock_get_redis():
            return redis

        driver = MagicMock()
        driver.verify_connectivity = AsyncMock()

        with (
            patch("app.database.async_session", return_value=db_session),
            patch("app.cache.get_redis", mock_get_redis),
            patch("app.fabrics.knowledge.neo4j_client.Neo4jClient._driver", driver),
        ):
            result = await health()

        assert result.status == "ok"
        assert result.checks["database"] == "ok"
        assert result.checks["redis"] == "ok"
        assert result.checks["neo4j"] == "ok"
        assert result.fabrics == {
            "trust": "online",
            "knowledge": "online",
            "model": "online",
            "threat": "online",
            "oracle": "online",
        }

    @pytest.mark.asyncio(loop_scope="class")
    async def test_database_error(self):
        from app.routers.health import health

        db_session = AsyncMock()
        db_session.__aenter__.side_effect = Exception("db connection refused")

        redis = AsyncMock()
        redis.ping = AsyncMock(return_value=True)

        async def mock_get_redis():
            return redis

        driver = MagicMock()
        driver.verify_connectivity = AsyncMock()

        with (
            patch("app.database.async_session", return_value=db_session),
            patch("app.cache.get_redis", mock_get_redis),
            patch("app.fabrics.knowledge.neo4j_client.Neo4jClient._driver", driver),
        ):
            result = await health()

        assert result.status == "degraded"
        assert result.checks["database"] == "error"
        assert result.checks["redis"] == "ok"
        assert result.checks["neo4j"] == "ok"

    @pytest.mark.asyncio(loop_scope="class")
    async def test_redis_unavailable(self):
        from app.routers.health import health

        db_session = AsyncMock()
        db_result = MagicMock()
        db_session.__aenter__.return_value = db_session
        db_session.__aexit__.return_value = None
        db_session.execute.return_value = db_result

        async def mock_get_redis():
            return None

        driver = MagicMock()
        driver.verify_connectivity = AsyncMock()

        with (
            patch("app.database.async_session", return_value=db_session),
            patch("app.cache.get_redis", mock_get_redis),
            patch("app.fabrics.knowledge.neo4j_client.Neo4jClient._driver", driver),
        ):
            result = await health()

        assert result.checks["redis"] == "unavailable"

    @pytest.mark.asyncio(loop_scope="class")
    async def test_neo4j_no_driver(self):
        from app.routers.health import health

        db_session = AsyncMock()
        db_result = MagicMock()
        db_session.__aenter__.return_value = db_session
        db_session.__aexit__.return_value = None
        db_session.execute.return_value = db_result

        redis = AsyncMock()
        redis.ping = AsyncMock(return_value=True)

        async def mock_get_redis():
            return redis

        with (
            patch("app.database.async_session", return_value=db_session),
            patch("app.cache.get_redis", mock_get_redis),
            patch("app.fabrics.knowledge.neo4j_client.Neo4jClient._driver", None),
        ):
            result = await health()

        assert result.checks["neo4j"] == "unavailable"


class TestPlatformVersion:
    @pytest.mark.asyncio(loop_scope="class")
    async def test_version(self):
        from app.routers.health import platform_version

        result = await platform_version()

        assert isinstance(result, Envelope)
        assert result.data["version"] == "0.3.0"
        assert result.data["api_version"] == "v1"
        assert "python" in str(result.data["compatible_sdks"])


class TestObservabilityStats:
    @pytest.mark.asyncio(loop_scope="class")
    async def test_success(self):
        from app.routers.health import observability_stats

        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch(
            "app.observability.get_stats_summary",
            return_value={"total_decisions": 42, "total_threats": 7},
        ):
            result = await observability_stats(token)

        assert isinstance(result, Envelope)
        assert result.data["total_decisions"] == 42
        assert result.data["total_threats"] == 7

    @pytest.mark.asyncio(loop_scope="class")
    async def test_error(self):
        from app.routers.health import observability_stats

        token = {"sub": "test", "tenant_id": "tenant-1"}

        with patch(
            "app.observability.get_stats_summary",
            side_effect=Exception("metrics unavailable"),
        ):
            with pytest.raises(Exception, match="metrics unavailable"):
                await observability_stats(token)

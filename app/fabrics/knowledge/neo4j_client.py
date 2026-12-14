"""
Neo4j client singleton for graph operations.
Handles connection lifecycle, constraint creation, and query execution.
"""

from neo4j import AsyncGraphDatabase, NotificationSeverity

from app.config import settings


class Neo4jClient:
    """Async Neo4j driver wrapper. Singleton per process."""

    _driver = None

    @classmethod
    def get_driver(cls):
        if cls._driver is None:
            cls._driver = AsyncGraphDatabase.driver(
                settings.neo4j_url,
                auth=(settings.neo4j_user, settings.neo4j_password),
                connection_acquisition_timeout=3,
                max_connection_lifetime=30,
            )
        return cls._driver

    @classmethod
    async def init_schema(cls):
        """Create constraints and indexes for all node types."""
        constraints = [
            "CREATE CONSTRAINT decision_id IF NOT EXISTS FOR (d:Decision) REQUIRE d.id IS UNIQUE",
            "CREATE CONSTRAINT evidence_id IF NOT EXISTS FOR (e:Evidence) REQUIRE e.id IS UNIQUE",
            "CREATE CONSTRAINT risk_id IF NOT EXISTS FOR (r:Risk) REQUIRE r.id IS UNIQUE",
            "CREATE CONSTRAINT entity_name IF NOT EXISTS FOR (e:Entity) REQUIRE e.name IS UNIQUE",
            "CREATE CONSTRAINT domain_name IF NOT EXISTS FOR (d:Domain) REQUIRE d.name IS UNIQUE",
            "CREATE CONSTRAINT model_id IF NOT EXISTS FOR (m:Model) REQUIRE m.name IS UNIQUE",
        ]
        driver = cls.get_driver()
        async with driver.session(
            notifications_min_severity=NotificationSeverity.WARNING
        ) as session:
            for c in constraints:
                try:
                    await session.run(c)
                except Exception:
                    pass  # Constraint already exists

    @classmethod
    async def close(cls):
        if cls._driver:
            await cls._driver.close()
            cls._driver = None

    @classmethod
    async def run(cls, query: str, params: dict | None = None) -> list[dict]:
        driver = cls.get_driver()
        async with driver.session(
            notifications_min_severity=NotificationSeverity.WARNING
        ) as session:
            result = await session.run(query, params or {})
            records = await result.data()
            return records

    @classmethod
    async def write(cls, query: str, params: dict | None = None) -> list[dict]:
        return await cls.run(query, params)

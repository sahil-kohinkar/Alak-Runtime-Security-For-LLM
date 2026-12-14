"""
Counterfactual Influence Graph — simulates structural changes.

Inspiration: Machiavellian State Analysis
"Understanding a system requires understanding what happens when parts disappear."

Answers:
- What happens if node X is removed?
- What happens if relationship Y breaks?
- Which node is the weakest link?
"""


class CounterfactualEngine:
    """Simulates graph topology changes and reports impact."""

    def __init__(self, graphify, influence_engine=None):
        self.graph = graphify
        self.influence = influence_engine

    async def remove_node_impact(self, node_name: str) -> dict:
        """Simulate removing a node from the graph. Report impact."""
        # Find all connections
        from app.fabrics.knowledge.influence import InfluenceEngine

        inf = self.influence or InfluenceEngine(self.graph)

        # Get current top influencers (with this node)
        await inf.top_influencers(limit=20)

        # Count paths through this node
        if await self.graph._check_neo4j():
            from app.fabrics.knowledge.neo4j_client import Neo4jClient

            records = await Neo4jClient.run(
                """
                MATCH (n:Entity {name: $node})-[r]-(other)
                RETURN count(r) AS connections,
                       avg(coalesce(r.weight, 0.5) * coalesce(r.confidence, 0.5)) AS avg_strength
            """,
                {"node": node_name},
            )

            if not records or records[0]["connections"] == 0:
                return {"removed_node": node_name, "impact": "none", "connections": 0}

            conns = records[0]

            # Find paths that would break
            path_records = await Neo4jClient.run(
                """
                MATCH path = (s:Entity)-[:RELATED_TO*1..4]->(t:Entity)
                WHERE $node IN [n IN nodes(path) | n.name]
                  AND s.name <> $node AND t.name <> $node
                RETURN count(DISTINCT path) AS broken_paths
            """,
                {"node": node_name},
            )

            broken = path_records[0]["broken_paths"] if path_records else 0

            return {
                "removed_node": node_name,
                "connections_lost": conns["connections"],
                "avg_strength_lost": round(conns["avg_strength"], 3),
                "paths_broken": broken,
                "confidence_loss_pct": round(min(broken * 5, 80), 1),
                "risk_increase_pct": round(
                    min(conns["connections"] * 4 + broken * 2, 90), 1
                ),
                "dependency_breaks": conns["connections"],
            }
        else:
            g = self.graph._get_fallback()
            if node_name not in g:
                return {"removed_node": node_name, "impact": "none", "connections": 0}

            conns = g.degree(node_name)
            return {
                "removed_node": node_name,
                "connections_lost": conns,
                "avg_strength_lost": 0.5,
                "paths_broken": conns,
                "confidence_loss_pct": round(min(conns * 8, 80), 1),
                "risk_increase_pct": round(min(conns * 6, 90), 1),
                "dependency_breaks": conns,
            }

    async def edge_removal_impact(self, source: str, target: str) -> dict:
        """Simulate removing a specific relationship."""
        if await self.graph._check_neo4j():
            from app.fabrics.knowledge.neo4j_client import Neo4jClient

            records = await Neo4jClient.run(
                """
                MATCH (s:Entity {name: $source})-[r]->(t:Entity {name: $target})
                RETURN coalesce(r.weight, 0.5) AS weight,
                       coalesce(r.confidence, 0.5) AS confidence
            """,
                {"source": source, "target": target},
            )

            if not records:
                return {"source": source, "target": target, "impact": "no_relationship"}

            r = records[0]
            return {
                "source": source,
                "target": target,
                "weight_lost": round(r["weight"], 3),
                "confidence_lost": round(r["confidence"], 3),
                "impact": "significant" if r["weight"] > 0.7 else "moderate",
                "recommendation": "Critical edge — verify before removal"
                if r["weight"] > 0.7
                else "Edge can be safely removed",
            }
        else:
            g = self.graph._get_fallback()
            if g.has_edge(source, target):
                return {
                    "source": source,
                    "target": target,
                    "weight_lost": 0.5,
                    "confidence_lost": 0.5,
                    "impact": "moderate",
                }
            return {"source": source, "target": target, "impact": "no_relationship"}

    async def weakest_link(self) -> dict:
        """Find the non-critical node whose removal causes least disruption."""
        if await self.graph._check_neo4j():
            from app.fabrics.knowledge.neo4j_client import Neo4jClient

            records = await Neo4jClient.run("""
                MATCH (n:Entity)
                OPTIONAL MATCH (n)-[r]-()
                WITH n, count(r) AS degree
                ORDER BY degree ASC LIMIT 1
                RETURN n.name AS name, degree
            """)

            if records:
                r = records[0]
                return {
                    "weakest_node": r["name"],
                    "connections": r["degree"],
                    "impact_if_removed": "minimal",
                    "recommendation": "Low-priority node — safe to prune",
                }

        return {"weakest_node": "none", "connections": 0, "impact_if_removed": "none"}

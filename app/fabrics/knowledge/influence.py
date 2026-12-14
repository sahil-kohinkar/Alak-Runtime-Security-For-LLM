"""
Influence Propagation Engine — traces power and influence through the knowledge graph.

Inspiration: Machiavelli's Discourses on Livy
"Power rarely resides where it appears. Influence propagates through relationships."

Answers:
- What influenced this decision?
- What is the strongest influence path?
- Which hidden node drives outcomes?
- What dependency is most critical?
"""


class InfluenceEngine:
    """Traces influence propagation through the graph."""

    def __init__(self, graphify):
        self.graph = graphify

    async def trace(self, target: str, source_hint: str | None = None) -> dict:
        """Trace the strongest influence path to a target entity."""
        if not await self.graph._check_neo4j():
            return self._trace_fallback(target, source_hint)

        from app.fabrics.knowledge.neo4j_client import Neo4jClient

        if source_hint:
            records = await Neo4jClient.run(
                """
                MATCH path = shortestPath((s:Entity)-[:RELATED_TO|INFLUENCES*..6]->(t:Entity {name: $target}))
                WHERE s.name CONTAINS $hint OR t.name = $target
                RETURN [n IN nodes(path) | n.name] AS path,
                       reduce(score = 1.0, r IN relationships(path) | score * coalesce(r.weight, 0.5) * coalesce(r.confidence, 0.5)) AS influence_score
                ORDER BY influence_score DESC LIMIT 3
            """,
                {"target": target, "hint": source_hint or target},
            )
        else:
            records = await Neo4jClient.run(
                """
                MATCH path = (s:Entity)-[:RELATED_TO|INFLUENCES*..6]->(t:Entity {name: $target})
                RETURN [n IN nodes(path) | n.name] AS path,
                       reduce(score = 1.0, r IN relationships(path) | score * coalesce(r.weight, 0.5) * coalesce(r.confidence, 0.5)) AS influence_score
                ORDER BY influence_score DESC LIMIT 5
            """,
                {"target": target},
            )

        paths = [
            {"path": r["path"], "influence_score": round(r["influence_score"], 3)}
            for r in records
        ]

        top = paths[0] if paths else {"path": [target], "influence_score": 1.0}
        return {
            "target": target,
            "top_influencer": top["path"][0] if len(top["path"]) > 1 else target,
            "influence_score": top["influence_score"],
            "paths": paths,
        }

    async def top_influencers(self, limit: int = 10) -> list[dict]:
        """Identify nodes with the highest systemic influence (PageRank-like)."""
        if not await self.graph._check_neo4j():
            return self._top_influencers_fallback(limit)

        from app.fabrics.knowledge.neo4j_client import Neo4jClient

        records = await Neo4jClient.run(
            """
            MATCH (n:Entity)<-[r:RELATED_TO|INFLUENCES]-()
            WITH n, count(r) AS degree,
               avg(coalesce(r.weight, 0.5) * coalesce(r.confidence, 0.5)) AS avg_strength
            RETURN n.name AS name, degree, round(avg_strength, 3) AS avg_strength,
                   round(degree * avg_strength, 3) AS influence_index
            ORDER BY influence_index DESC LIMIT $limit
        """,
            {"limit": limit},
        )

        return [
            {
                "entity": r["name"],
                "connections": r["degree"],
                "avg_strength": r["avg_strength"],
                "influence_index": r["influence_index"],
            }
            for r in records
        ]

    async def hidden_drivers(self, target: str, min_hops: int = 2) -> list[dict]:
        """Find nodes 2+ hops away that significantly influence the target."""
        if not await self.graph._check_neo4j():
            return self._hidden_drivers_fallback(target, min_hops)

        from app.fabrics.knowledge.neo4j_client import Neo4jClient

        records = await Neo4jClient.run(
            """
            MATCH path = (s:Entity)-[:RELATED_TO*2..5]->(t:Entity {name: $target})
            WHERE s.name <> t.name
            WITH s, t, path,
                 reduce(s = 1.0, r IN relationships(path) | s * coalesce(r.weight, 0.5) * coalesce(r.confidence, 0.5)) AS score
            RETURN s.name AS hidden_driver,
                   length(path) AS hops,
                   round(score, 3) AS cumulative_influence
            ORDER BY cumulative_influence DESC LIMIT 10
        """,
            {"target": target},
        )

        return [
            {
                "entity": r["hidden_driver"],
                "hops": r["hops"],
                "cumulative_influence": r["cumulative_influence"],
            }
            for r in records
        ]

    # ── Fallback methods (NetworkX) ──

    def _trace_fallback(self, target: str, source_hint: str | None) -> dict:
        g = self.graph._get_fallback()
        import networkx as nx

        paths = []
        for node in g.nodes:
            if source_hint and source_hint.lower() not in node.lower():
                continue
            try:
                for path in nx.all_simple_paths(g, node, target, cutoff=6):
                    score = 1.0
                    for i in range(len(path) - 1):
                        edge = g.get_edge_data(path[i], path[i + 1])
                        if edge:
                            w = edge.get("weight", 0.5)
                            c = (
                                edge.get("confidence", 0.5)
                                if isinstance(edge, dict)
                                else 0.5
                            )
                            score *= (w * c) if isinstance(c, (int, float)) else 0.25
                    paths.append({"path": path, "influence_score": round(score, 3)})
            except (nx.NodeNotFound, nx.NetworkXNoPath):
                pass

        paths.sort(key=lambda p: -p["influence_score"])
        return {
            "target": target,
            "top_influencer": paths[0]["path"][0] if paths else target,
            "influence_score": paths[0]["influence_score"] if paths else 1.0,
            "paths": paths[:5],
        }

    def _top_influencers_fallback(self, limit: int) -> list[dict]:
        g = self.graph._get_fallback()
        results = []
        for node in g.nodes:
            degree = g.degree(node)
            if degree > 0:
                results.append(
                    {
                        "entity": node,
                        "connections": degree,
                        "avg_strength": 0.5,
                        "influence_index": round(degree * 0.5, 3),
                    }
                )
        results.sort(key=lambda r: -r["influence_index"])
        return results[:limit]

    def _hidden_drivers_fallback(self, target: str, min_hops: int) -> list[dict]:
        g = self.graph._get_fallback()
        import networkx as nx

        results = []
        for node in g.nodes:
            if node == target:
                continue
            try:
                for path in nx.all_simple_paths(g, node, target, cutoff=5):
                    if len(path) - 1 >= min_hops:
                        score = 1.0
                        for i in range(len(path) - 1):
                            edge = g.get_edge_data(path[i], path[i + 1])
                            if edge:
                                score *= (
                                    edge.get("weight", 0.5)
                                    * edge.get("confidence", 0.5)
                                    if isinstance(edge, dict)
                                    else 0.25
                                )
                        results.append(
                            {
                                "entity": node,
                                "hops": len(path) - 1,
                                "cumulative_influence": round(score, 3),
                            }
                        )
            except (nx.NodeNotFound, nx.NetworkXNoPath):
                pass
        results.sort(key=lambda r: -r["cumulative_influence"])
        return results[:10]

"""
Knowledge graph using Neo4j (with NetworkX fallback for dev without Neo4j).
Supports: entity queries, relationship pathfinding, domain seeding.
Phase 2 migration — replaced NetworkX with Neo4j Cypher queries.
"""

import logging
from datetime import datetime, timezone

logger = logging.getLogger("alak")


class Graphify:
    """Knowledge graph builder backed by Neo4j (primary) or NetworkX (fallback)."""

    def __init__(self):
        self._fallback = None  # Lazy-loaded NetworkX graph
        self._neo4j_available = None  # Tri-state: None=untested, True, False

    async def _check_neo4j(self) -> bool:
        if self._neo4j_available is not None:
            return self._neo4j_available
        try:
            from app.fabrics.knowledge.neo4j_client import Neo4jClient

            driver = Neo4jClient.get_driver()
            async with driver.session(database="neo4j") as session:
                await session.run("RETURN 1 AS test", timeout=2)
            self._neo4j_available = True
        except Exception:
            self._neo4j_available = False
        return self._neo4j_available

    @property
    def graph(self):
        """Backward-compat: expose fallback NetworkX graph for tests."""
        return self._get_fallback()

    def _get_fallback(self):
        if self._fallback is None:
            import networkx as nx

            self._fallback = nx.DiGraph()
            self._seed_fallback()
        return self._fallback

    def _seed_fallback(self):
        seed = [
            ("openai", "api", "provides_llm_api", 0.9, 0.85),
            ("openai", "pii", "shares_data_with_subprocessors", 0.85, 0.80),
            ("gdpr", "openai", "requires_dpa", 0.95, 0.92),
            ("rbi", "financial_data", "requires_localization", 0.95, 0.90),
            ("llm", "api", "uses_external_inference", 0.7, 0.65),
            ("local_llm", "pii", "keeps_data_private", 0.75, 0.70),
            ("api_subprocessors", "gdpr", "triggers_article_28", 0.85, 0.80),
            ("pii", "gdpr", "regulated_by", 0.90, 0.85),
            ("financial_data", "rbi", "regulated_by", 0.90, 0.88),
            ("local_llm", "compliance", "satisfies", 0.80, 0.75),
            ("openai", "compliance", "requires_dpa", 0.85, 0.82),
        ]
        for src, tgt, rel, weight, confidence in seed:
            self._fallback.add_edge(
                src,
                tgt,
                relation=rel,
                weight=weight,
                confidence=confidence,
                created_at="2026-01-01",
                decay_rate=0.02,
            )

    # ── Public API (same surface for both backends) ──

    async def add_fact(
        self,
        source: str,
        target: str,
        relation: str,
        confidence: float = 0.8,
        weight: float = 0.5,
        source_type: str = "oracle",
    ):
        if await self._check_neo4j():
            from app.fabrics.knowledge.neo4j_client import Neo4jClient

            ts = datetime.now(timezone.utc).isoformat()
            await Neo4jClient.write(
                """
                MERGE (s:Entity {name: $source})
                MERGE (t:Entity {name: $target})
                MERGE (s)-[r:RELATED_TO {relation: $relation}]->(t)
                SET r.confidence = $confidence,
                    r.weight = $weight,
                    r.created_at = $created_at,
                    r.source_type = $source_type
            """,
                {
                    "source": source,
                    "target": target,
                    "relation": relation,
                    "confidence": confidence,
                    "weight": weight,
                    "created_at": ts,
                    "source_type": source_type,
                },
            )
        else:
            g = self._get_fallback()
            g.add_edge(source, target, relation=relation)

    async def query(self, entity: str, depth: int = 2) -> dict:
        if await self._check_neo4j():
            from app.fabrics.knowledge.neo4j_client import Neo4jClient

            records = await Neo4jClient.run(
                """
                MATCH (e:Entity {name: $entity})-[r]-(other)
                RETURN e.name AS entity, type(r) AS relation_type,
                       labels(other)[0] AS target_type, other.name AS target_name,
                       r.relation AS relation
                LIMIT 50
            """,
                {"entity": entity, "depth": depth},
            )

            relations = []
            for rec in records:
                relations.append(
                    {
                        "source": rec.get("entity", entity),
                        "target": rec.get("target_name", ""),
                        "relation": rec.get("relation", rec.get("relation_type", "")),
                    }
                )
            coverage = min(len(relations) / 10.0, 1.0) if relations else 0.0
            return {"entity": entity, "relations": relations, "coverage": coverage}
        else:
            g = self._get_fallback()
            return self._fallback_query(g, entity, depth)

    async def search_relevant(self, query_text: str) -> dict:
        if await self._check_neo4j():
            from app.fabrics.knowledge.neo4j_client import Neo4jClient

            words = [w.lower().strip() for w in query_text.split() if len(w) > 3]
            if not words:
                return {"entities": [], "total_relevant": 0}
            # Match entities containing any keyword
            conditions = " OR ".join(
                [f"e.name CONTAINS $kw{i}" for i in range(len(words))]
            )
            params = {f"kw{i}": w for i, w in enumerate(words)}
            records = await Neo4jClient.run(
                f"""
                MATCH (e:Entity)-[r]-(other)
                WHERE {conditions}
                RETURN DISTINCT e.name AS entity, type(r) AS rel_type,
                       other.name AS target, r.relation AS relation
                LIMIT 30
            """,
                params,
            )

            entities_map = {}
            for rec in records:
                ename = rec.get("entity", "")
                if ename not in entities_map:
                    entities_map[ename] = {
                        "entity": ename,
                        "relations": [],
                        "coverage": 0.0,
                    }
                entities_map[ename]["relations"].append(
                    {
                        "source": ename,
                        "target": rec.get("target", ""),
                        "relation": rec.get("relation", rec.get("rel_type", "")),
                    }
                )

            for e in entities_map.values():
                e["coverage"] = min(len(e["relations"]) / 10.0, 1.0)

            return {
                "entities": list(entities_map.values()),
                "total_relevant": len(entities_map),
            }
        else:
            g = self._get_fallback()
            return self._fallback_search(g, query_text)

    async def find_paths(self, source: str, target: str) -> list[list[str]]:
        if await self._check_neo4j():
            from app.fabrics.knowledge.neo4j_client import Neo4jClient

            records = await Neo4jClient.run(
                """
                MATCH p = shortestPath((a:Entity {name: $source})-[*..6]-(b:Entity {name: $target}))
                RETURN [n IN nodes(p) | n.name] AS path
            """,
                {"source": source, "target": target},
            )
            return [rec["path"] for rec in records]
        else:
            g = self._get_fallback()
            import networkx as nx

            try:
                return list(nx.all_simple_paths(g, source, target, cutoff=4))
            except (nx.NodeNotFound, nx.NetworkXNoPath):
                return []

    # ── Graph health (Neo4j only) ──

    async def health(self) -> dict:
        if await self._check_neo4j():
            from app.fabrics.knowledge.neo4j_client import Neo4jClient

            node_count = await Neo4jClient.run("MATCH (n) RETURN count(n) AS c")
            edge_count = await Neo4jClient.run("MATCH ()-[r]->() RETURN count(r) AS c")
            return {
                "backend": "neo4j",
                "nodes": node_count[0]["c"] if node_count else 0,
                "edges": edge_count[0]["c"] if edge_count else 0,
            }
        else:
            g = self._get_fallback()
            return {
                "backend": "networkx_fallback",
                "nodes": len(g.nodes),
                "edges": len(g.edges),
            }

    def _get_fallback_influence(self, limit: int) -> list[dict]:
        """Fallback influence ranking from NetworkX."""
        import math

        g = self._get_fallback()
        results = []
        for node in g.nodes:
            degree = g.degree(node)
            if degree > 0:
                score = degree * math.log(degree + 1) * 0.5
                results.append(
                    {
                        "type": "Entity",
                        "node_id": node,
                        "connections": degree,
                        "avg_signal": 0.5,
                        "influence_score": round(score, 3),
                    }
                )
        results.sort(key=lambda r: -r["influence_score"])
        return results[:limit]

    # ── NetworkX fallback methods ──

    def _fallback_query(self, g, entity: str, depth: int = 2) -> dict:
        if entity not in g:
            return {"entity": entity, "relations": [], "coverage": 0.0}
        relations, visited = [], set()

        def traverse(node, d):
            if d > depth or node in visited:
                return
            visited.add(node)
            for _, tgt, data in g.out_edges(node, data=True):
                relations.append(
                    {"source": node, "target": tgt, "relation": data["relation"]}
                )
                traverse(tgt, d + 1)
            for src, _, data in g.in_edges(node, data=True):
                relations.append(
                    {"source": src, "target": node, "relation": data["relation"]}
                )
                traverse(src, d + 1)

        traverse(entity, 0)
        return {
            "entity": entity,
            "relations": relations,
            "coverage": min(len(relations) / 10.0, 1.0),
        }

    def _fallback_search(self, g, query_text: str) -> dict:
        keywords = set(query_text.lower().split())
        relevant = []
        for node in g.nodes:
            node_lower = node.replace("_", " ").lower()
            if any(kw in node_lower for kw in keywords):
                relevant.append(self._fallback_query(g, node))
        return {"entities": relevant, "total_relevant": len(relevant)}

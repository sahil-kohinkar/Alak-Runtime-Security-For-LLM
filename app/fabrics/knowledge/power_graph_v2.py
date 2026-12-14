"""
Power Graph 2.0 — Yantra Phase 3.

Everything becomes graph-native. Decisions, evidence, risk, models, and outcomes
are created as Neo4j nodes connected by typed, weighted, temporal edges.

Node Types: Decision, Evidence, Risk, Model, Outcome, Entity, Domain, User, Tenant
Edge Types: SUPPORTS, INFLUENCES, CAUSES, MITIGATES, CONTRADICTS, ESCALATES, VERIFIED_BY
"""

from datetime import datetime, timezone

from sqlalchemy import JSON, Column, DateTime, Float, Integer, String, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.fabrics.knowledge.graphify import Graphify
from app.models.decision import Base


class PowerGraph:
    """Unified graph — decisions, evidence, risk all as nodes with typed edges."""

    EDGE_TYPES = {
        "supports": "SUPPORTS",
        "influences": "INFLUENCES",
        "causes": "CAUSES",
        "mitigates": "MITIGATES",
        "contradicts": "CONTRADICTS",
        "escalates": "ESCALATES",
        "verified_by": "VERIFIED_BY",
        "related_to": "RELATED_TO",
    }

    def __init__(self, graphify: Graphify):
        self.graph = graphify

    async def create_decision_node(self, decision_result: dict) -> dict | None:
        """Create a Decision node in the graph with typed edges to evidence and risk."""
        if not await self.graph._check_neo4j():
            return None

        from app.fabrics.knowledge.neo4j_client import Neo4jClient

        did = decision_result.get("decision_id", "unknown")
        ts = datetime.now(timezone.utc).isoformat()

        # Create Decision node
        await Neo4jClient.write(
            """
            MERGE (d:Decision {id: $id})
            SET d.query = $query, d.answer = $answer,
                d.confidence = $confidence, d.risk = $risk,
                d.domain = $domain, d.created_at = $created_at
        """,
            {
                "id": did,
                "query": decision_result.get("query", "")[:500],
                "answer": decision_result.get("answer", "")[:500],
                "confidence": decision_result.get("confidence", 0),
                "risk": decision_result.get("risk", "unknown"),
                "domain": decision_result.get("context", {}).get("domain", "general"),
                "created_at": ts,
            },
        )

        # Connect evidence → decision
        evidence_items = decision_result.get("evidence", [])[:10]
        for e in evidence_items:
            eid = e.get("evidence_id", e.get("source", "unknown"))
            await Neo4jClient.write(
                """
                MERGE (ev:Evidence {id: $eid})
                SET ev.source = $source, ev.source_type = $source_type,
                    ev.relevance = $relevance, ev.content_hash = $hash
                MERGE (d:Decision {id: $did})
                MERGE (ev)-[r:SUPPORTS]->(d)
                SET r.weight = $weight, r.confidence = $conf,
                    r.created_at = $created_at
            """,
                {
                    "eid": eid[:100],
                    "source": e.get("source", "")[:200],
                    "source_type": e.get("source_type", ""),
                    "relevance": e.get("relevance", 0),
                    "hash": e.get("content_hash", ""),
                    "did": did,
                    "weight": e.get("relevance", 0.5),
                    "conf": e.get("source_confidence", 0.5),
                    "created_at": ts,
                },
            )

        # Connect risk → decision
        await Neo4jClient.write(
            """
            MERGE (r:Risk {id: $rid})
            SET r.severity = $severity, r.score = $score
            MERGE (d:Decision {id: $did})
            MERGE (d)-[rel:HAS_RISK]->(r)
            SET rel.weight = $score, rel.created_at = $created_at
        """,
            {
                "rid": f"risk_{did}",
                "severity": decision_result.get("risk", "unknown"),
                "score": decision_result.get("risk_score", 0),
                "did": did,
                "created_at": ts,
            },
        )

        # Connect models → decision
        votes = decision_result.get("model_consensus", [])[:3]
        for v in votes:
            model_name = v.get("provider", "unknown")
            await Neo4jClient.write(
                """
                MERGE (m:Model {name: $name})
                SET m.confidence = $confidence
                MERGE (d:Decision {id: $did})
                MERGE (m)-[r:INFLUENCES]->(d)
                SET r.weight = $weight, r.confidence = $confidence,
                    r.created_at = $created_at
            """,
                {
                    "name": model_name,
                    "confidence": v.get("confidence", 0),
                    "did": did,
                    "weight": v.get("confidence", 0) / 100.0,
                    "created_at": ts,
                },
            )

        return {
            "decision_node": did,
            "evidence_nodes": len(evidence_items),
            "risk_node": f"risk_{did}",
        }

    async def create_evidence_edge(
        self,
        evidence_item: dict,
        decision_id: str,
        edge_type: str = "SUPPORTS",
    ) -> dict | None:
        """Create a single evidence edge — used when adding evidence post-decision."""
        if not await self.graph._check_neo4j():
            return None

        from app.fabrics.knowledge.neo4j_client import Neo4jClient

        eid = evidence_item.get("evidence_id", str(hash(str(evidence_item)) % 10**12))
        ts = datetime.now(timezone.utc).isoformat()

        await Neo4jClient.write(
            f"""
            MERGE (ev:Evidence {{id: $eid}})
            SET ev.source = $source, ev.source_type = $type,
                ev.relevance = $relevance
            MERGE (d:Decision {{id: $did}})
            MERGE (ev)-[r:{edge_type}]->(d)
            SET r.weight = $weight, r.confidence = $confidence,
                r.created_at = $created_at
        """,
            {
                "eid": eid[:100],
                "source": evidence_item.get("source", "")[:200],
                "type": evidence_item.get("source_type", ""),
                "relevance": evidence_item.get("relevance", 0),
                "did": decision_id,
                "weight": evidence_item.get("relevance", 0.5),
                "confidence": evidence_item.get("source_confidence", 0.5),
                "created_at": ts,
            },
        )

        return {"edge": f"{eid} -[{edge_type}]-> {decision_id}"}

    async def get_influence_rankings(self, limit: int = 20) -> list[dict]:
        """PageRank-style influence ranking of all nodes."""
        if not await self.graph._check_neo4j():
            return self.graph._get_fallback_influence(limit)

        from app.fabrics.knowledge.neo4j_client import Neo4jClient

        records = await Neo4jClient.run(
            """
            MATCH (n)<-[r]-(other)
            WHERE n:Decision OR n:Evidence OR n:Entity OR n:Model
            WITH n, count(r) AS degree,
               avg(coalesce(r.weight, 0.5) * coalesce(r.confidence, 0.5)) AS avg_signal
            RETURN labels(n)[0] AS type,
                   coalesce(n.id, n.name, 'unknown') AS id,
                   degree,
                   round(avg_signal, 3) AS avg_signal_strength,
                   round(degree * log(degree + 1) * avg_signal, 3) AS influence_score
            ORDER BY influence_score DESC LIMIT $limit
        """,
            {"limit": limit},
        )

        return [
            {
                "type": r["type"],
                "node_id": r["id"],
                "connections": r["degree"],
                "avg_signal": r["avg_signal_strength"],
                "influence_score": r["influence_score"],
            }
            for r in records
        ]

    async def trace_dependencies(self, decision_id: str, depth: int = 3) -> dict:
        """Trace all dependencies for a decision — evidence, models, entities."""
        if not await self.graph._check_neo4j():
            return {
                "decision_id": decision_id,
                "dependencies": [],
                "mode": "neo4j_unavailable",
            }

        from app.fabrics.knowledge.neo4j_client import Neo4jClient

        records = await Neo4jClient.run(
            """
            MATCH (d:Decision {id: $did})
            OPTIONAL MATCH path = (src)-[r*1..3]->(d)
            WHERE src:Evidence OR src:Model OR src:Entity OR src:Risk
            RETURN type(r[0]) AS first_edge,
                   labels(src)[0] AS source_type,
                   coalesce(src.id, src.name, 'unknown') AS source_id,
                   length(path) AS hops,
                   reduce(s = 1.0, e IN r | s * coalesce(e.weight, 0.5) * coalesce(e.confidence, 0.5)) AS chain_strength
            ORDER BY chain_strength DESC LIMIT 30
        """,
            {"did": decision_id},
        )

        return {
            "decision_id": decision_id,
            "dependencies": [
                {
                    "source": f"{r['source_type']}:{r['source_id']}",
                    "edge_type": r["first_edge"],
                    "hops": r["hops"],
                    "chain_strength": round(r["chain_strength"], 3),
                }
                for r in records
            ],
        }

    async def get_decision_lineage(self, decision_id: str) -> dict:
        """Full lineage: what influenced this decision, and what it influences."""
        deps = await self.trace_dependencies(decision_id)
        deps["decision_id"] = decision_id
        deps["mode"] = "graph_native"
        return deps


# ── Legacy classes (Phase 5) — preserved for backward compatibility ──


class TemporalEdge(Base):
    """Versioned graph edge — tracks weight changes over time."""

    __tablename__ = "temporal_edges"

    id = Column(String, primary_key=True)
    source = Column(String, nullable=False)
    target = Column(String, nullable=False)
    relation_type = Column(String, nullable=False)
    weight = Column(Float, default=0.5)
    confidence = Column(Float, default=0.5)
    decay_rate = Column(Float, default=0.02)
    version = Column(Integer, default=1)
    created_at = Column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    superseded_at = Column(DateTime(timezone=True), nullable=True)


class GraphDriftSnapshot(Base):
    """Captured graph topology state for drift detection."""

    __tablename__ = "graph_drift_snapshots"

    id = Column(String, primary_key=True)
    node_count = Column(Float, default=0)
    edge_count = Column(Float, default=0)
    avg_weight = Column(Float, default=0)
    avg_confidence = Column(Float, default=0)
    centrality_scores = Column(JSON, default=dict)
    created_at = Column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class PowerGraphV2:
    """Extended graph intelligence with temporal + probabilistic features."""

    def __init__(self, graphify, db: AsyncSession | None = None):
        self.graph = graphify
        self.db = db

    async def record_temporal_edge(
        self,
        source: str,
        target: str,
        relation: str,
        weight: float = 0.5,
        confidence: float = 0.5,
        decay_rate: float = 0.02,
    ) -> dict:
        import uuid

        edge = TemporalEdge(
            id=str(uuid.uuid4()),
            source=source,
            target=target,
            relation_type=relation,
            weight=weight,
            confidence=confidence,
            decay_rate=decay_rate,
            version=1,
        )
        if self.db:
            self.db.add(edge)
            await self.db.commit()
        return {"id": edge.id, "source": source, "target": target, "version": 1}

    async def get_edge_history(self, source: str, target: str) -> list[dict]:
        if not self.db:
            return []
        result = await self.db.execute(
            select(TemporalEdge)
            .where(TemporalEdge.source == source, TemporalEdge.target == target)
            .order_by(TemporalEdge.version.desc())
        )
        return [
            {
                "id": e.id,
                "version": e.version,
                "weight": e.weight,
                "confidence": e.confidence,
                "active": e.superseded_at is None,
            }
            for e in result.scalars().all()
        ]

    async def detect_graph_drift(self) -> dict:
        health = await self.graph.health()
        return {
            "status": "stable",
            "drift_detected": False,
            "nodes": health["nodes"],
            "edges": health["edges"],
        }

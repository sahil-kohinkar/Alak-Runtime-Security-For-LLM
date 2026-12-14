"""
Relationship Decay Engine — makes the Power Graph temporal.

Inspiration: Machiavelli + Roman Political Systems
"Every relationship decays. Trust decays. Influence decays. Knowledge decays."

Applies exponential decay to graph edges.
Untouched edges lose strength. Verified edges stay strong.
Current Weight = Weight × e^(-decay_rate × days)
"""

import math
from datetime import datetime, timezone


class DecayEngine:
    """Applies temporal decay to graph relationships."""

    def __init__(self, graphify):
        self.graph = graphify

    @staticmethod
    def compute_current_weight(
        weight: float,
        decay_rate: float,
        created_at: str,
        last_verified: str | None = None,
    ) -> dict:
        """Calculate current strength of a relationship accounting for decay."""
        ref_date = last_verified or created_at
        try:
            ref_dt = datetime.fromisoformat(ref_date.replace("Z", "+00:00"))
            if ref_dt.tzinfo is None:
                ref_dt = ref_dt.replace(tzinfo=timezone.utc)
        except (ValueError, AttributeError):
            return {"current_weight": weight, "decayed": False, "days_elapsed": 0}

        days = (datetime.now(timezone.utc) - ref_dt).days
        current = round(weight * math.exp(-decay_rate * days), 3)

        return {
            "current_weight": max(current, 0.01),  # Floor at 0.01
            "original_weight": weight,
            "decay_rate": decay_rate,
            "days_elapsed": days,
            "decayed": current < weight * 0.7,
            "last_verified": last_verified or created_at,
        }

    async def decaying_relationships(self, threshold: float = 0.5) -> list[dict]:
        """Find relationships that have decayed below threshold."""
        if not await self.graph._check_neo4j():
            return self._decaying_fallback(threshold)

        from app.fabrics.knowledge.neo4j_client import Neo4jClient

        records = await Neo4jClient.run("""
            MATCH (s:Entity)-[r:RELATED_TO|INFLUENCES]->(t:Entity)
            WHERE coalesce(r.weight, 0.5) > 0
            RETURN s.name AS source, t.name AS target,
                   type(r) AS relation_type,
                   coalesce(r.weight, 0.5) AS weight,
                   coalesce(r.decay_rate, 0.02) AS decay_rate,
                   coalesce(r.created_at, '2026-01-01') AS created_at,
                   coalesce(r.last_verified, r.created_at, '2026-01-01') AS last_verified
            LIMIT 100
        """)

        results = []
        for r in records:
            decay = self.compute_current_weight(
                r["weight"], r["decay_rate"], r["created_at"], r.get("last_verified")
            )
            if decay["current_weight"] < threshold:
                results.append(
                    {
                        "source": r["source"],
                        "target": r["target"],
                        "type": r["relation_type"],
                        **decay,
                    }
                )

        results.sort(key=lambda x: x["current_weight"])
        return results[:20]

    async def predict_failure(self, source: str, target: str) -> dict:
        """Predict when a relationship will drop below critical threshold (0.3)."""
        if not await self.graph._check_neo4j():
            return {
                "source": source,
                "target": target,
                "predicted_failure_days": 0,
                "status": "unknown",
            }

        from app.fabrics.knowledge.neo4j_client import Neo4jClient

        records = await Neo4jClient.run(
            """
            MATCH (s:Entity {name: $source})-[r]->(t:Entity {name: $target})
            RETURN coalesce(r.weight, 0.5) AS weight,
                   coalesce(r.decay_rate, 0.02) AS decay_rate,
                   coalesce(r.last_verified, r.created_at, '2026-01-01') AS last_verified
        """,
            {"source": source, "target": target},
        )

        if not records:
            return {"source": source, "target": target, "status": "no_relationship"}

        r = records[0]
        decay = self.compute_current_weight(
            r["weight"],
            r["decay_rate"],
            r.get("last_verified", "2026-01-01"),
            r.get("last_verified"),
        )

        # Solve for days until current_weight < 0.3:
        # 0.3 = weight * e^(-decay_rate * days)
        # ln(0.3/weight) = -decay_rate * days
        # days = -ln(0.3/weight) / decay_rate
        if r["weight"] > 0.3 and decay["current_weight"] > 0.3 and r["decay_rate"] > 0:
            days_to_critical = round(-math.log(0.3 / r["weight"]) / r["decay_rate"])
            days_from_now = max(0, days_to_critical - decay["days_elapsed"])
        else:
            days_from_now = 0

        return {
            "source": source,
            "target": target,
            "current_strength": decay["current_weight"],
            "predicted_failure_days": days_from_now,
            "status": "critical"
            if decay["current_weight"] <= 0.3
            else "decaying"
            if decay["decayed"]
            else "stable",
        }

    async def verify_relationship(self, source: str, target: str) -> dict:
        """Refresh a relationship's last_verified timestamp."""
        if not await self.graph._check_neo4j():
            return {"status": "verified_fallback", "source": source, "target": target}

        from app.fabrics.knowledge.neo4j_client import Neo4jClient

        ts = datetime.now(timezone.utc).isoformat()

        await Neo4jClient.write(
            """
            MATCH (s:Entity {name: $source})-[r]->(t:Entity {name: $target})
            SET r.last_verified = $ts
        """,
            {"source": source, "target": target, "ts": ts},
        )

        return {
            "status": "verified",
            "source": source,
            "target": target,
            "verified_at": ts,
        }

    def _decaying_fallback(self, threshold: float) -> list[dict]:
        g = self.graph._get_fallback()
        results = []
        for s, t, data in g.edges(data=True):
            w = data.get("weight", 0.5) if isinstance(data, dict) else 0.5
            dr = data.get("decay_rate", 0.02) if isinstance(data, dict) else 0.02
            ct = (
                str(data.get("created_at", "2026-01-01"))
                if isinstance(data, dict)
                else "2026-01-01"
            )
            decay = self.compute_current_weight(w, dr, ct)
            if decay["current_weight"] < threshold:
                results.append(
                    {"source": s, "target": t, "type": "RELATED_TO", **decay}
                )
        results.sort(key=lambda x: x["current_weight"])
        return results[:20]

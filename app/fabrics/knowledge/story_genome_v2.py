"""
Story Genome V2 — Yantra Phase 8.

Embedding-based semantic similarity for cross-decision pattern detection.
Generates lightweight hash-based embeddings for MVP (no external ML models).
Production upgrade path: swap to sentence-transformers.

Detects: Escalation, Collapse, Reversal, Repetition, Blind Spots, Policy Drift
"""

import hashlib
import json
import math

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.decision import Decision


class EmbeddingEngine:
    """Generates and compares decision embeddings."""

    @staticmethod
    def generate(decision_result: dict) -> list[float]:
        """Generate a 64-dim lightweight embedding from decision text.
        Uses hash-based TF-IDF approximations. No external ML models needed.
        Upgrade to sentence-transformers for production."""
        text = json.dumps(
            {
                "query": decision_result.get("query", ""),
                "answer": decision_result.get("answer", ""),
                "risk": decision_result.get("risk", ""),
                "evidence_count": len(decision_result.get("evidence", [])),
                "confidence": decision_result.get("confidence", 0),
                "consensus_agreement": decision_result.get("consensus_agreement", 0),
            },
            sort_keys=True,
        )

        dim = 64
        vec = [0.0] * dim
        words = text.lower().split()
        for i, word in enumerate(words):
            h = int(hashlib.sha256(f"{word}:{i}".encode()).hexdigest()[:8], 16)
            vec[h % dim] += 1.0
        # Normalize
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [round(v / norm, 4) for v in vec]

    @staticmethod
    def cosine_similarity(a: list[float], b: list[float]) -> float:
        if not a or not b or len(a) != len(b):
            return 0.0
        dot = sum(x * y for x, y in zip(a, b))
        norm_a = math.sqrt(sum(x * x for x in a)) or 1.0
        norm_b = math.sqrt(sum(x * x for x in b)) or 1.0
        return round(dot / (norm_a * norm_b), 4)


class StoryGenomeV2:
    """Embedding-based pattern detection across decisions."""

    def __init__(self, db: AsyncSession):
        self.db = db

    async def populate_embeddings(self, limit: int = 100) -> dict:
        """Backfill embeddings for decisions that don't have them."""
        result = await self.db.execute(
            select(Decision).where(Decision.embedding.is_(None)).limit(limit)
        )
        decisions = result.scalars().all()

        populated = 0
        for d in decisions:
            vec = EmbeddingEngine.generate(
                {
                    "query": d.query or "",
                    "answer": d.answer or "",
                    "risk": d.risk or "low",
                    "evidence_count": len(d.evidence) if d.evidence else 0,
                    "confidence": d.confidence or 0,
                    "consensus_agreement": d.consensus_agreement or 0,
                }
            )
            d.embedding = vec
            populated += 1

        await self.db.commit()
        return {"populated": populated, "remaining": len(decisions) - populated}

    async def find_similar_embeddings(
        self, query_embedding: list[float], limit: int = 5
    ) -> list[dict]:
        """Find decisions with similar embeddings using cosine similarity."""
        result = await self.db.execute(
            select(Decision).where(Decision.embedding.isnot(None)).limit(500)
        )
        candidates = result.scalars().all()

        scored = []
        for d in candidates:
            if d.embedding:
                sim = EmbeddingEngine.cosine_similarity(query_embedding, d.embedding)
                if sim > 0.3:  # Threshold
                    scored.append((d, sim))

        scored.sort(key=lambda x: -x[1])

        return [
            {
                "decision_id": d.id,
                "query": (d.query or "")[:150],
                "answer": (d.answer or "")[:150],
                "confidence": d.confidence,
                "risk": d.risk,
                "similarity_score": round(score, 3),
                "created_at": d.created_at.isoformat() if d.created_at else None,
            }
            for d, score in scored[:limit]
        ]

    async def find_similar(self, query_text: str, limit: int = 5) -> dict:
        """Search for decisions similar to a text query."""
        embedding = EmbeddingEngine.generate(
            {
                "query": query_text,
                "answer": "",
                "risk": "low",
                "evidence_count": 0,
                "confidence": 0,
                "consensus_agreement": 0,
            }
        )
        similar = await self.find_similar_embeddings(embedding, limit)
        return {"query": query_text, "similar": similar}

    async def detect_patterns_v2(self, limit: int = 20) -> dict:
        """Advanced pattern detection using embeddings + versioning."""
        # Get recent decisions with embeddings
        result = await self.db.execute(
            select(Decision)
            .where(Decision.embedding.isnot(None))
            .order_by(Decision.created_at.desc())
            .limit(limit * 3)
        )
        decisions = result.scalars().all()

        if len(decisions) < 3:
            return {"patterns": [], "total": 0}

        patterns = []

        # Clustering: group similar decisions
        from collections import defaultdict

        clusters = defaultdict(list)
        for i, d1 in enumerate(decisions):
            for j, d2 in enumerate(decisions):
                if j <= i:
                    continue
                if d1.embedding and d2.embedding:
                    sim = EmbeddingEngine.cosine_similarity(d1.embedding, d2.embedding)
                    if sim > 0.7:
                        clusters[d1.id].append({"id": d2.id, "score": sim})

        for did, similar_ids in clusters.items():
            if len(similar_ids) >= 2:
                patterns.append(
                    {
                        "type": "REPETITION_EMBEDDING",
                        "decision_id": did,
                        "similar_count": len(similar_ids),
                        "avg_similarity": round(
                            sum(s["score"] for s in similar_ids) / len(similar_ids), 3
                        ),
                        "description": f"Decision has {len(similar_ids)} semantically similar predecessors",
                    }
                )

        # Confidence collapse detection
        for i in range(1, len(decisions)):
            curr = decisions[i]
            prev = decisions[i - 1]
            if (
                prev.confidence
                and curr.confidence
                and prev.confidence - curr.confidence > 15
            ):
                if curr.embedding and prev.embedding:
                    sim = EmbeddingEngine.cosine_similarity(
                        curr.embedding, prev.embedding
                    )
                    if sim > 0.5:
                        patterns.append(
                            {
                                "type": "COLLAPSE_EMBEDDING",
                                "decision_id": curr.id,
                                "confidence_drop": round(
                                    prev.confidence - curr.confidence, 1
                                ),
                                "description": f"Confidence dropped {prev.confidence - curr.confidence:.0f}% on semantically similar query",
                            }
                        )

        return {
            "patterns": patterns[:limit],
            "total": len(patterns),
            "decisions_analyzed": len(decisions),
            "method": "embedding_cosine_similarity",
        }

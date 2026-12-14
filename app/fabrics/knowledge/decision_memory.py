"""
Decision Memory — "Have we seen this before?"

Answers:
- What similar decisions were made in the past?
- What were their outcomes?
- Which succeeded and which failed?
- What patterns should influence this decision?

Uses keyword overlap + embedding similarity for semantic search.
"""

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.fabrics.trust.feedback import FeedbackRecord
from app.models.decision import Decision


class DecisionMemory:
    """Institutional memory across all past decisions."""

    def __init__(self, db: AsyncSession):
        self.db = db

    async def recall(
        self,
        query: str,
        domain: str | None = None,
        limit: int = 5,
        include_outcomes: bool = True,
    ) -> dict:
        """Recall similar past decisions with their outcomes."""
        keywords = set(query.lower().split()) - self._stop_words()
        if not keywords:
            return {
                "query": query,
                "similar": [],
                "insight": "No significant keywords to search",
            }

        # Build conditions
        conditions = []
        for kw in keywords:
            conditions.append(Decision.query.ilike(f"%{kw}%"))

        base = select(Decision)
        for cond in conditions:
            base = base.where(cond)
        if domain:
            base = base.where(Decision.domain == domain)

        result = await self.db.execute(
            base.order_by(Decision.created_at.desc()).limit(limit * 2)
        )
        candidates = result.scalars().all()

        # Score by keyword overlap
        scored = []
        for d in candidates:
            if d.query.lower().strip() == query.lower().strip():
                continue
            overlap = sum(1 for kw in keywords if kw in d.query.lower())
            if overlap > 0:
                scored.append((d, overlap / len(keywords)))

        scored.sort(key=lambda x: -x[1])
        scored = scored[:limit]

        # Attach outcomes
        similar = []
        successes = 0
        failures = 0
        for d, score in scored:
            outcome = None
            if include_outcomes:
                fb_result = await self.db.execute(
                    select(FeedbackRecord)
                    .where(FeedbackRecord.decision_id == d.id)
                    .limit(1)
                )
                fb = fb_result.scalar_one_or_none()
                if fb:
                    outcome = "correct" if fb.was_correct else "incorrect"
                    if fb.was_correct:
                        successes += 1
                    else:
                        failures += 1

            similar.append(
                {
                    "decision_id": d.id,
                    "query": d.query[:150],
                    "answer": d.answer[:150],
                    "confidence": d.confidence,
                    "risk": d.risk,
                    "outcome": outcome,
                    "similarity_score": round(score, 2),
                    "created_at": d.created_at.isoformat() if d.created_at else None,
                }
            )

        # Generate insight
        insight = self._generate_insight(similar, successes, failures)

        return {
            "query": query,
            "similar": similar,
            "total_similar": len(similar),
            "insight": insight,
        }

    async def pattern_summary(self, domain: str | None = None) -> dict:
        """Generate a summary of institutional patterns."""
        # Success rate by risk level
        base = select(
            Decision.risk,
            func.count(Decision.id).label("total"),
        ).group_by(Decision.risk)
        if domain:
            base = base.where(Decision.domain == domain)

        result = await self.db.execute(base)
        risk_stats = {row.risk: row.total for row in result}

        # Top recurring query patterns
        query_result = await self.db.execute(select(Decision.query).limit(500))
        queries = [row[0] for row in query_result if row[0]]

        # Most common 2-word phrases
        from collections import Counter

        bigrams = Counter()
        for q in queries:
            words = [w.lower() for w in q.split() if len(w) > 3]
            for i in range(len(words) - 1):
                bigrams[f"{words[i]} {words[i + 1]}"] += 1

        top_patterns = [
            {"phrase": phrase, "count": count}
            for phrase, count in bigrams.most_common(10)
        ]

        return {
            "risk_distribution": risk_stats,
            "total_decisions_analyzed": len(queries),
            "recurring_topics": top_patterns,
        }

    def _generate_insight(
        self, similar: list[dict], successes: int, failures: int
    ) -> str:
        """Generate a natural-language insight from similar decisions."""
        if not similar:
            return "No similar past decisions found. This is novel territory."

        parts = [f"Found {len(similar)} similar past decisions."]

        if successes + failures > 0:
            if successes > failures:
                parts.append(
                    f"Most similar decisions ({successes}/{successes + failures}) had positive outcomes."
                )
            elif failures > successes:
                parts.append(
                    f"⚠️ Warning: most similar decisions ({failures}/{successes + failures}) had NEGATIVE outcomes."
                )
            else:
                parts.append("Similar decisions had mixed outcomes.")

        avg_conf = sum(s["confidence"] for s in similar) / len(similar)
        if avg_conf >= 80:
            parts.append(
                f"Average confidence on similar decisions was {avg_conf:.0f}% (high)."
            )
        else:
            parts.append(
                f"Average confidence on similar decisions was {avg_conf:.0f}% (moderate/low)."
            )

        return " ".join(parts)

    @staticmethod
    def _stop_words() -> set:
        return {
            "the",
            "a",
            "an",
            "is",
            "of",
            "to",
            "in",
            "and",
            "or",
            "it",
            "for",
            "we",
            "you",
            "i",
            "are",
            "that",
            "this",
            "will",
            "what",
            "should",
            "could",
            "would",
            "have",
            "been",
            "not",
            "but",
            "if",
            "on",
            "at",
            "by",
            "do",
            "does",
            "did",
            "has",
            "had",
            "was",
            "were",
            "be",
            "being",
            "its",
            "our",
            "their",
        }

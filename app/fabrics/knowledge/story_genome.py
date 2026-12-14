"""
Story Genome — detects recurring narrative patterns across decision history.

Inspiration: Boccaccio's Decameron — "Human events repeat as narratives."

Detects:
- Escalation patterns: risk rising across related decisions
- Collapse patterns: confidence dropping across versions
- Recovery patterns: previously negative outcomes turning positive
- Repetition: identical or near-identical queries being asked again
- Betrayal/Reversal: decisions flipping from invest to divest (or vice versa)
"""

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.fabrics.trust.versioning import DecisionVersion
from app.models.decision import Decision


class NarrativeType:
    ESCALATION = "escalation"
    COLLAPSE = "collapse"
    RECOVERY = "recovery"
    REPETITION = "repetition"
    REVERSAL = "reversal"
    STAGNATION = "stagnation"


class StoryGenome:
    """Detects narrative patterns across decision history."""

    def __init__(self, db: AsyncSession):
        self.db = db

    async def detect_patterns(self, domain: str | None = None, limit: int = 10) -> dict:
        """Scan decision history for narrative patterns."""
        patterns = []

        # 1. Escalation: risk increasing across decisions in same domain
        esc = await self._detect_escalation(domain)
        patterns.extend(esc)

        # 2. Reversal: answer changed between versions
        rev = await self._detect_reversals(domain)
        patterns.extend(rev)

        # 3. Repetition: near-duplicate queries
        rep = await self._detect_repetition(domain)
        patterns.extend(rep)

        # 4. Collapse/Recovery from version history
        ver = await self._detect_version_patterns(domain)
        patterns.extend(ver)

        patterns.sort(key=lambda p: p.get("confidence", 0), reverse=True)
        return {
            "total_patterns": len(patterns),
            "patterns": patterns[:limit],
            "narrative_types_detected": list(set(p["type"] for p in patterns)),
        }

    async def find_similar(self, query: str, limit: int = 5) -> dict:
        """Find decisions similar to this query using keyword overlap."""
        keywords = set(query.lower().split()) - {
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
        }
        if not keywords:
            return {
                "query": query,
                "similar": [],
                "note": "No significant keywords extracted",
            }

        # Search for decisions containing multiple keywords
        conditions = [Decision.query.ilike(f"%{kw}%") for kw in keywords]
        base_query = select(Decision)
        for cond in conditions:
            base_query = base_query.where(cond)

        base_query = base_query.order_by(Decision.created_at.desc()).limit(limit)
        result = await self.db.execute(base_query)
        decisions = result.scalars().all()

        similar = []
        for d in decisions:
            if d.query.lower().strip() == query.lower().strip():
                continue  # Skip exact self-match
            overlap = len(set(d.query.lower().split()) & keywords) / max(
                len(keywords), 1
            )
            similar.append(
                {
                    "decision_id": d.id,
                    "query": d.query[:150],
                    "answer": d.answer[:150],
                    "confidence": d.confidence,
                    "risk": d.risk,
                    "overlap_score": round(overlap, 2),
                    "created_at": d.created_at.isoformat() if d.created_at else None,
                }
            )

        similar.sort(key=lambda s: -s["overlap_score"])
        return {"query": query, "similar": similar[:limit], "total_found": len(similar)}

    # ── Pattern detectors ──

    async def _detect_escalation(self, domain: str | None) -> list[dict]:
        """Detect risk escalation across sequential decisions in a domain."""
        base = select(Decision).order_by(Decision.created_at.asc())
        if domain:
            base = base.where(Decision.domain == domain)

        result = await self.db.execute(base.limit(200))
        decisions = result.scalars().all()

        patterns = []
        for i in range(len(decisions) - 2):
            a, b, c = decisions[i], decisions[i + 1], decisions[i + 2]
            risks = {"low": 0, "medium": 1, "high": 2, "critical": 3}
            if risks.get(a.risk, 0) < risks.get(b.risk, 0) < risks.get(c.risk, 0):
                patterns.append(
                    {
                        "type": NarrativeType.ESCALATION,
                        "confidence": 0.75,
                        "description": f"Risk escalating: {a.risk} → {b.risk} → {c.risk}",
                        "decisions": [a.id, b.id, c.id],
                        "domain": domain or "general",
                    }
                )

                if len(patterns) >= 5:
                    break

        return patterns

    async def _detect_reversals(self, domain: str | None) -> list[dict]:
        """Detect answer reversals from version history."""
        query = (
            select(DecisionVersion)
            .where(DecisionVersion.change_summary.contains("answer_changed"))
            .order_by(DecisionVersion.created_at.desc())
            .limit(10)
        )
        result = await self.db.execute(query)
        versions = result.scalars().all()

        patterns = []
        for v in versions:
            patterns.append(
                {
                    "type": NarrativeType.REVERSAL,
                    "confidence": 0.85,
                    "description": f"Decision reversed: {v.query_text[:80]}",
                    "decision_id": v.decision_id,
                    "version": v.version,
                    "change": v.change_summary,
                    "domain": domain or "general",
                }
            )
        return patterns

    async def _detect_repetition(self, domain: str | None) -> list[dict]:
        """Detect near-duplicate queries using query hash."""
        subq = (
            select(
                DecisionVersion.query_hash,
                func.count(DecisionVersion.query_hash).label("cnt"),
            )
            .group_by(DecisionVersion.query_hash)
            .having(func.count(DecisionVersion.query_hash) > 1)
            .subquery()
        )
        query = (
            select(DecisionVersion)
            .join(subq, DecisionVersion.query_hash == subq.c.query_hash)
            .order_by(DecisionVersion.created_at.desc())
            .limit(10)
        )
        result = await self.db.execute(query)
        versions = result.scalars().all()

        grouped = {}
        for v in versions:
            h = v.query_hash
            if h not in grouped:
                grouped[h] = []
            grouped[h].append(v)

        patterns = []
        for h, vs in grouped.items():
            if len(vs) >= 3:
                patterns.append(
                    {
                        "type": NarrativeType.REPETITION,
                        "confidence": 0.9,
                        "description": f"Same question asked {len(vs)} times: {vs[0].query_text[:80]}",
                        "query": vs[0].query_text[:100],
                        "count": len(vs),
                        "domain": domain or "general",
                    }
                )

        return patterns

    async def _detect_version_patterns(self, domain: str | None) -> list[dict]:
        """Detect collapse/recovery from confidence shifts across versions."""
        query = (
            select(DecisionVersion)
            .where(DecisionVersion.change_summary.contains("confidence_"))
            .order_by(DecisionVersion.created_at.desc())
            .limit(15)
        )
        result = await self.db.execute(query)
        versions = result.scalars().all()

        patterns = []
        for v in versions:
            if "decreased" in v.change_summary:
                patterns.append(
                    {
                        "type": NarrativeType.COLLAPSE,
                        "confidence": 0.7,
                        "description": f"Confidence dropping: {v.query_text[:80]}",
                        "decision_id": v.decision_id,
                        "version": v.version,
                    }
                )
            elif "increased" in v.change_summary:
                patterns.append(
                    {
                        "type": NarrativeType.RECOVERY,
                        "confidence": 0.7,
                        "description": f"Confidence recovering: {v.query_text[:80]}",
                        "decision_id": v.decision_id,
                        "version": v.version,
                    }
                )

        return patterns[:10]

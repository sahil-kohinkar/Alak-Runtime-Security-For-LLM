"""
Cost Intelligence — Smart Tiered Model Routing.

Strategy:
  Tier 1: Query the cheapest model (deepseek-v4-flash, $0.14/1M)
           → If confidence >= 80%, return immediately (saves cost of 2 more calls)
           → If confidence < 80%, escalate to Tier 2
  Tier 2: Query 2 more models for consensus
           → Full multi-model vote as before

This saves 50-70% API costs when the first model is confident enough.
"""


class TieredRouter:
    """Intelligent model routing to minimize API costs."""

    def __init__(self, consensus_engine):
        self.consensus = consensus_engine
        self._stats = {"tier1_only": 0, "escalated": 0, "total": 0}

    async def decide(
        self,
        prompt: str,
        context: str = "",
        cheap_model: str = "opencode-flash",
        tier2_models: list[str] | None = None,
        min_confidence: float = 80.0,
    ) -> dict:
        """Query cheap model first. Escalate only if confidence is low."""
        self._stats["total"] += 1
        tier2 = tier2_models or ["opencode-mimo", "opencode-pro"]
        total_cost = 0.0
        all_responses = []

        # ── Tier 1: Single cheap model ──
        t1_results = await self.consensus.query_all(
            prompt, context, providers=[cheap_model]
        )
        all_responses.extend(t1_results)
        cost1 = self.consensus.estimate_cost(t1_results)
        total_cost += cost1

        t1_confidence = t1_results[0].confidence if t1_results else 0

        # ── Decision: Return early or escalate? ──
        if t1_confidence >= min_confidence:
            self._stats["tier1_only"] += 1
            agreement = 1.0
            answer = t1_results[0].answer
        else:
            self._stats["escalated"] += 1
            t2_results = await self.consensus.query_all(
                prompt, context, providers=tier2
            )
            all_responses.extend(t2_results)
            total_cost += self.consensus.estimate_cost(t2_results)

            agreement = self.consensus.compute_agreement(all_responses)
            answer = self.consensus.resolve_answer(all_responses)

        return {
            "answer": answer,
            "agreement": agreement,
            "total_cost": round(total_cost, 6),
            "tier": "tier1_only" if t1_confidence >= min_confidence else "tier2_full",
            "responses": all_responses,
        }

    @property
    def stats(self) -> dict:
        t = self._stats["total"]
        return {
            "total": t,
            "tier1_only": self._stats["tier1_only"],
            "tier1_only_pct": round(self._stats["tier1_only"] / max(t, 1) * 100, 1),
            "escalated": self._stats["escalated"],
            "estimated_savings_pct": round(self._stats["tier1_only"] / max(t, 1) * 60),
        }

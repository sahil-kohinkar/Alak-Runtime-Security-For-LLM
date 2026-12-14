from app.config import settings


class ConfidenceEngine:
    """Calculates how certain the Oracle is about a decision.
    Uses Bayesian-inspired weighted fusion of signals."""

    def __init__(self):
        self.weights = {
            "consensus": settings.weight_consensus,
            "evidence": settings.weight_evidence,
            "history": settings.weight_history,
            "coverage": settings.weight_coverage,
        }

    def compute(
        self,
        consensus_agreement: float,
        evidence_strength: float,
        historical_accuracy: float,
        graph_coverage: float,
    ) -> tuple[float, tuple[float, float]]:
        """Returns (confidence, (lower_bound, upper_bound)).
        All inputs are 0.0-1.0."""

        raw = (
            self.weights["consensus"] * consensus_agreement
            + self.weights["evidence"] * evidence_strength
            + self.weights["history"] * historical_accuracy
            + self.weights["coverage"] * graph_coverage
        )

        confidence = raw * 100.0

        # Uncertainty interval: wider when evidence is weak
        uncertainty = (1.0 - evidence_strength) * 15.0 + 5.0
        lower = max(0.0, confidence - uncertainty)
        upper = min(100.0, confidence + uncertainty)

        return round(confidence, 1), (round(lower, 1), round(upper, 1))

    def evidence_strength(self, evidence_items: list[dict]) -> float:
        """How strong is the evidence overall? Based on count and relevance."""
        if not evidence_items:
            return 0.1

        count_score = min(len(evidence_items) / 5.0, 1.0)
        relevance_avg = sum(e.get("relevance", 0.5) for e in evidence_items) / len(
            evidence_items
        )

        return count_score * 0.3 + relevance_avg * 0.7

    def historical_accuracy(
        self, domain: str = "general", actual_accuracy: float | None = None
    ) -> float:
        """Estimated historical accuracy for this domain.
        If actual_accuracy is provided from feedback data, use it directly.
        Falls back to domain priors when no real data exists."""
        if actual_accuracy is not None and actual_accuracy > 0.01:
            return actual_accuracy

        domain_accuracies = {
            "general": 0.85,
            "finance": 0.88,
            "legal": 0.82,
            "medical": 0.80,
            "technology": 0.86,
        }
        return domain_accuracies.get(domain, 0.85)

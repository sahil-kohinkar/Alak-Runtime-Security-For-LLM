"""
Cold Start Handling — graceful degradation for domains with zero data.

Problem: New domains with no graph entities, no historical accuracy,
and no feedback produce false confidence. The Oracle appears certain
when it has no basis for certainty.

Solution:
1. Detect cold domains (graph coverage < 0.3, no feedback history)
2. Amplify uncertainty — widen confidence intervals proportionally
3. Inject common-sense priors — don't leave weights at defaults
4. Tag responses with cold_start warnings
5. Adjust fusion weights: shift from history/coverage toward consensus

Gap: "New domains with zero historical data: no graceful degradation,
no prior injection, no uncertainty amplification."
"""

# ── Domain priors: common-sense confidence baselines ──
# When no specific data exists, use these as reasonable starting points
DOMAIN_PRIORS = {
    "general": {"confidence": 0.65, "risk": 0.35, "min_evidence": 2},
    "technology": {"confidence": 0.70, "risk": 0.30, "min_evidence": 3},
    "finance": {"confidence": 0.55, "risk": 0.50, "min_evidence": 5},  # High stakes
    "legal": {"confidence": 0.50, "risk": 0.55, "min_evidence": 5},  # Very high stakes
    "medical": {"confidence": 0.45, "risk": 0.60, "min_evidence": 6},  # Life-critical
    "defense": {"confidence": 0.40, "risk": 0.65, "min_evidence": 6},
    "education": {"confidence": 0.70, "risk": 0.25, "min_evidence": 2},
    "agriculture": {"confidence": 0.68, "risk": 0.28, "min_evidence": 2},
}


class ColdStartHandler:
    """Detects and mitigates cold-start conditions in the Oracle pipeline."""

    def __init__(self):
        self._domain_feedback_counts: dict[str, int] = {}

    def assess(
        self,
        domain: str,
        graph_coverage: float,
        evidence_count: int,
        feedback_count: int = 0,
        historical_accuracy: float = 0.85,
    ) -> dict:
        """
        Returns cold-start assessment with:
        - is_cold: whether this domain has insufficient data
        - severity: 'none', 'mild', 'moderate', 'severe'
        - adjusted_weights: fusion weights modified for cold start
        - uncertainty_multiplier: how much to widen confidence intervals
        - warnings: human-readable warnings for the response
        """

        # ── Score coldness on 4 dimensions ──
        cold_scores = {
            "graph": self._graph_coldness(graph_coverage),
            "evidence": self._evidence_coldness(evidence_count),
            "history": self._history_coldness(feedback_count, historical_accuracy),
            "domain": self._domain_coldness(domain),
        }

        # Composite cold score (0-1, higher = colder = less data)
        cold_score = round(
            cold_scores["graph"] * 0.35
            + cold_scores["evidence"] * 0.25
            + cold_scores["history"] * 0.25
            + cold_scores["domain"] * 0.15,
            2,
        )

        # ── Severity classification ──
        if cold_score < 0.2:
            severity = "none"
        elif cold_score < 0.4:
            severity = "mild"
        elif cold_score < 0.65:
            severity = "moderate"
        else:
            severity = "severe"

        # ── Adjusted fusion weights ──
        # When cold: shift weight FROM coverage/history TOWARD consensus/evidence
        # Consensus is the only live signal when everything else is missing
        if severity == "severe":
            weights = {
                "consensus": 0.55,
                "evidence": 0.30,
                "history": 0.05,
                "coverage": 0.10,
            }
        elif severity == "moderate":
            weights = {
                "consensus": 0.45,
                "evidence": 0.30,
                "history": 0.10,
                "coverage": 0.15,
            }
        elif severity == "mild":
            weights = {
                "consensus": 0.40,
                "evidence": 0.30,
                "history": 0.15,
                "coverage": 0.15,
            }
        else:
            weights = {
                "consensus": 0.35,
                "evidence": 0.30,
                "history": 0.20,
                "coverage": 0.15,
            }

        # ── Uncertainty multiplier ──
        # No data = high uncertainty. Scale: 1.0 (normal) → 3.0 (extreme)
        uncertainty_mult = round(1.0 + cold_score * 2.5, 1)

        # ── Prior-based confidence cap ──
        # In cold domains, cap confidence at the domain prior level
        prior = DOMAIN_PRIORS.get(domain, DOMAIN_PRIORS["general"])
        confidence_cap = prior["confidence"] * 100

        # ── Warnings ──
        warnings = []
        if severity in ("moderate", "severe"):
            warnings.append(
                f"LOW_DATA_DOMAIN: Alak has limited knowledge about '{domain}'. "
                f"Confidence is capped at {confidence_cap:.0f}% and uncertainty is {uncertainty_mult:.1f}x wider."
            )
            if graph_coverage < 0.1:
                warnings.append(
                    "GRAPH_SPARSE: Knowledge graph has minimal coverage for this domain. "
                    "Entities and relationships are lacking."
                )
            if evidence_count < 3:
                warnings.append(
                    f"EVIDENCE_SPARSE: Only {evidence_count} evidence items found. "
                    f"Minimum recommended: {prior['min_evidence']}."
                )
            if feedback_count == 0:
                warnings.append(
                    "NO_FEEDBACK: No outcome feedback exists for this domain. "
                    "Historical accuracy is estimated, not measured."
                )
        elif severity == "mild":
            warnings.append(
                "PARTIAL_DATA: Some domain knowledge exists but coverage is limited. "
                "Decision confidence may be adjusted."
            )

        return {
            "cold_score": cold_score,
            "severity": severity,
            "is_cold": severity != "none",
            "adjusted_weights": weights,
            "uncertainty_multiplier": uncertainty_mult,
            "confidence_cap": confidence_cap,
            "prior": prior,
            "cold_scores": cold_scores,
            "warnings": warnings,
        }

    def record_feedback(self, domain: str):
        """Track that feedback was given for this domain."""
        self._domain_feedback_counts[domain] = (
            self._domain_feedback_counts.get(domain, 0) + 1
        )

    # ── Individual coldness scorers ──

    def _graph_coldness(self, coverage: float) -> float:
        """0 = fully covered, 1 = no graph data at all."""
        if coverage >= 0.5:
            return 0.0
        if coverage >= 0.3:
            return 0.2
        if coverage >= 0.1:
            return 0.5
        if coverage > 0.0:
            return 0.8
        return 1.0  # Zero coverage = maximum cold

    def _evidence_coldness(self, count: int) -> float:
        """0 = abundant evidence, 1 = no evidence."""
        if count >= 8:
            return 0.0
        if count >= 5:
            return 0.15
        if count >= 3:
            return 0.35
        if count >= 1:
            return 0.65
        return 1.0

    def _history_coldness(self, feedback_count: int, hist_accuracy: float) -> float:
        """0 = rich history, 1 = no feedback + assumed accuracy."""
        score = 0.0
        if feedback_count == 0:
            score += 0.5  # No real feedback = 50% uncertainty
        elif feedback_count < 5:
            score += 0.3
        elif feedback_count < 20:
            score += 0.1

        # If historical accuracy is the default (0.85), we're guessing
        if abs(hist_accuracy - 0.85) < 0.01:
            score += 0.3

        return min(score, 1.0)

    def _domain_coldness(self, domain: str) -> float:
        """Inherent risk/stakes of the domain."""
        if domain in ("medical", "defense", "legal"):
            return 0.5  # High-stakes domains are inherently more uncertain
        if domain in ("finance",):
            return 0.3
        return 0.1


# ── Helper: apply cold start to confidence computation ──


def apply_cold_start(
    raw_confidence: float,
    raw_interval: tuple[float, float],
    assessment: dict,
) -> tuple[float, tuple[float, float], list[str]]:
    """
    Apply cold-start adjustments to confidence and interval.
    Returns (adjusted_confidence, adjusted_interval, warnings).
    """
    if not assessment["is_cold"]:
        return raw_confidence, raw_interval, []

    mult = assessment["uncertainty_multiplier"]
    cap = assessment["confidence_cap"]
    warnings = assessment["warnings"]

    # Cap confidence at domain prior
    adjusted_conf = min(raw_confidence, cap)

    # Widen interval by uncertainty multiplier
    center = (raw_interval[0] + raw_interval[1]) / 2
    half_width = (raw_interval[1] - raw_interval[0]) / 2
    new_half = half_width * mult
    adjusted_interval = (
        round(max(0.0, center - new_half), 1),
        round(min(100.0, center + new_half), 1),
    )

    return round(adjusted_conf, 1), adjusted_interval, warnings

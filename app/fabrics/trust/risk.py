class RiskEngine:
    """Risk = Probability x Impact.
    Classifies risk into: low, medium, high, critical."""

    IMPACT_CATEGORIES = {
        "low": (0.0, 0.15),
        "medium": (0.15, 0.40),
        "high": (0.40, 0.65),
        "critical": (0.65, 1.0),
    }

    def compute(
        self,
        confidence: float,
        threat_score: float,
        entropy: float,
        domain_sensitivity: float = 0.3,
    ) -> tuple[str, float]:
        """Returns (risk_label, risk_score 0-1).
        - confidence: 0-100 scale from Confidence Engine
        - threat_score: 0-1 from Threat DNA
        - entropy: bits from Entropy Engine
        - domain_sensitivity: 0-1 based on domain risk level"""

        # Probability of being wrong
        prob_wrong = 1.0 - (confidence / 100.0)

        # Severity boosts
        severity = domain_sensitivity
        severity += threat_score * 0.2
        severity += min(entropy / 5.0, 1.0) * 0.15

        risk_score = prob_wrong * severity

        # Clamp
        risk_score = max(0.0, min(1.0, risk_score))

        label = self._label(risk_score)
        return label, round(risk_score, 2)

    def _label(self, score: float) -> str:
        for label, (lo, hi) in self.IMPACT_CATEGORIES.items():
            if lo <= score < hi:
                return label
        return "critical"

    def domain_risk(self, domain: str) -> float:
        """Base risk sensitivity per domain. Higher = riskier decisions."""
        sensitivities = {
            "general": 0.30,
            "finance": 0.75,
            "legal": 0.85,
            "medical": 0.95,
            "technology": 0.50,
            "defense": 0.90,
        }
        return sensitivities.get(domain, 0.30)

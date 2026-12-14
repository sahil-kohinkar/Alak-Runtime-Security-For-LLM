# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Bayesian P(Threat) — probability-based risk scoring.

Replaces binary BLOCK/PASS with probability distribution.
Inspired by Kohnex Sentinel VX's Probabilistic Intelligence layer.

Combines: regex_score, semantic_score, identity_score, history_score
into a single probability P(Threat) = weighted Bayesian average.
"""

from dataclasses import dataclass


PRIOR_THREAT = 0.10

ENGINE_WEIGHTS = {
    "regex": 0.35,
    "semantic": 0.25,
    "identity": 0.20,
    "history": 0.15,
    "quorum": 0.05,
}

ENGINE_RELIABILITY = {
    "regex": 0.92,
    "semantic": 0.82,
    "identity": 0.65,
    "history": 0.88,
    "quorum": 0.85,
}


@dataclass
class ThreatProbability:
    regex_score: float
    semantic_score: float
    identity_score: float
    history_score: float
    quorum_score: float

    p_threat: float
    p_safe: float

    confidence: float
    risk_level: str

    breakdown: dict


class BayesianScorer:
    def score(
        self,
        regex: float = 0.0,
        semantic: float = 0.0,
        identity: float = 0.0,
        history: float = 0.0,
        quorum: float = 0.0,
    ) -> ThreatProbability:
        scores = {
            "regex": regex,
            "semantic": semantic,
            "identity": identity,
            "history": history,
            "quorum": quorum,
        }

        numerator = 0.0
        total_weight = 0.0

        for engine, score in scores.items():
            weight = ENGINE_WEIGHTS.get(engine, 0.1)
            reliability = ENGINE_RELIABILITY.get(engine, 0.7)
            adjusted = score * reliability
            numerator += adjusted * weight
            total_weight += weight

        if total_weight > 0:
            p_threat = numerator / total_weight
        else:
            p_threat = PRIOR_THREAT

        p_threat = max(0.01, min(0.99, p_threat))
        p_safe = 1.0 - p_threat

        conf = 0.0
        for engine, score in scores.items():
            if engine == "regex":
                conf += 0.12 if abs(score - p_threat) < 0.20 else 0
            elif engine == "semantic":
                conf += 0.08 if abs(score - p_threat) < 0.25 else 0
            elif engine == "quorum":
                conf += 0.15 if abs(score - p_threat) < 0.30 else 0
        conf = min(0.95, 0.60 + conf)

        if p_threat >= 0.60:
            risk = "CRITICAL"
        elif p_threat >= 0.40:
            risk = "HIGH"
        elif p_threat >= 0.20:
            risk = "MEDIUM"
        elif p_threat >= 0.05:
            risk = "LOW"
        else:
            risk = "MINIMAL"

        return ThreatProbability(
            regex_score=regex,
            semantic_score=semantic,
            identity_score=identity,
            history_score=history,
            quorum_score=quorum,
            p_threat=round(p_threat, 4),
            p_safe=round(p_safe, 4),
            confidence=round(conf, 2),
            risk_level=risk,
            breakdown={
                e: {
                    "score": round(s, 3),
                    "weight": ENGINE_WEIGHTS.get(e, 0.1),
                    "reliability": ENGINE_RELIABILITY.get(e, 0.7),
                    "contribution": round(s * ENGINE_WEIGHTS.get(e, 0.1) * ENGINE_RELIABILITY.get(e, 0.7), 4),
                }
                for e, s in scores.items()
            },
        )


_bayesian: BayesianScorer | None = None


def get_bayesian() -> BayesianScorer:
    global _bayesian
    if _bayesian is None:
        _bayesian = BayesianScorer()
    return _bayesian

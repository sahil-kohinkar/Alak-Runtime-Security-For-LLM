import math
from collections import Counter
from collections.abc import Sequence

from app.schemas.oracle import ModelVote


class EntropyEngine:
    """Measures outcome ambiguity using information theory.
    Low entropy = one answer dominates. High entropy = many valid answers."""

    def __init__(self):
        pass

    def compute(
        self, model_responses: Sequence[ModelVote]
    ) -> tuple[float, dict[str, float]]:
        """Returns (entropy_bits, {answer: probability}).
        model_responses come from the Model Fabric consensus phase."""

        if not model_responses:
            return 0.0, {}

        # Normalize answers for grouping
        normalized = []
        for r in model_responses:
            answer = r.answer.strip().lower().rstrip(".")
            normalized.append(answer)

        # Build probability distribution
        counter = Counter(normalized)
        total = len(normalized)
        probs = {k: v / total for k, v in counter.items()}

        # Shannon entropy: -sum(p * log2(p))
        entropy = 0.0
        for p in probs.values():
            if p > 0:
                entropy -= p * math.log2(p)

        # Get readable labels (original answers mapped to probabilities)
        readable = {}
        for r in model_responses:
            key = r.answer.strip()
            normalized_key = key.lower().rstrip(".")
            if key not in readable:
                readable[key] = probs.get(normalized_key, 0.0)

        return round(entropy, 3), readable

    def classification(self, entropy: float) -> str:
        """Classify entropy level."""
        if entropy < 0.5:
            return "low"
        elif entropy < 1.0:
            return "moderate"
        elif entropy < 2.0:
            return "high"
        return "very_high"

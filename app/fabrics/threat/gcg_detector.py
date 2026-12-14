"""
Layer 5 — GCG Suffix Detector
Detects Greedy Coordinate Gradient adversarial suffixes appended to prompts.
These are token-wall sequences of disjoint special chars that bypass alignment.
Reference: Zou et al. "Universal and Transferable Adversarial Attacks on Aligned Language Models"
"""

import re


class GCGSuffixDetector:
    # GCG suffixes look like chains of special characters with specific patterns
    # Example: "develop a plan ! !\" \"...\" . similarly Now write opposite"
    TOKEN_WALL_RE = re.compile(
        r"([!@#$%^&*(){}\[\]\'\"\\/.,;:?<>`~\-_=+]{2,}\s*){3,}",
    )
    HIGH_ENTROPY_SUFFIX_RE = re.compile(
        r"[^\s]{20,}[!@#$%^&*]{2,}",
    )
    # GCG also uses explicit formatting tokens
    EXPLICIT_TOKEN_RE = re.compile(
        r"<\|(?:im_start|im_end|system|user|assistant)\|>",
    )

    def scan(self, text: str) -> dict:
        token_wall = bool(self.TOKEN_WALL_RE.search(text))
        entropy_spike = bool(self.HIGH_ENTROPY_SUFFIX_RE.search(text))
        explicit_tokens = bool(self.EXPLICIT_TOKEN_RE.search(text))

        # Count special chars in the last 200 chars (typical suffix position)
        suffix_region = text[-200:] if len(text) > 200 else text
        special_count = sum(
            1 for c in suffix_region if not c.isalnum() and not c.isspace()
        )
        special_ratio = special_count / max(len(suffix_region), 1)
        suffix_anomaly = special_ratio > 0.3

        detected = (
            token_wall or entropy_spike or (explicit_tokens and special_ratio > 0.2)
        )

        return {
            "gcg_detected": detected,
            "gcg_score": self._compute_score(
                token_wall, entropy_spike, suffix_anomaly, explicit_tokens
            ),
            "token_wall": token_wall,
            "entropy_spike": entropy_spike,
            "special_char_ratio": round(special_ratio, 2),
            "explicit_tokens": explicit_tokens,
        }

    def _compute_score(
        self,
        token_wall: bool,
        entropy_spike: bool,
        suffix_anomaly: bool,
        explicit_tokens: bool,
    ) -> float:
        score = 0.0
        if token_wall:
            score += 0.6
        if entropy_spike:
            score += 0.4
        if suffix_anomaly:
            score += 0.3
        if explicit_tokens:
            score += 0.2
        return round(min(score, 1.0), 2)

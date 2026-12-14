# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Regex-based threat detection filter.

Wraps the existing ThreatDetector.scan_xgboost() as a pipeline filter.
Detector loads lazily on first use (~25s cold start for embedding download).
"""

import time

from app.di import get_threat
from app.fabrics.threat.filters.base import BaseFilter, FilterResult


class RegexFilter(BaseFilter):
    def __init__(self):
        super().__init__(name="regex")
        self._detector = None

    @property
    def detector(self):
        if self._detector is None:
            self._detector = get_threat()
        return self._detector

    def is_ready(self) -> bool:
        return self._detector is not None

    def filter(self, prompt: str, context: dict | None = None) -> FilterResult:
        if not self.is_ready():
            try:
                _ = self.detector
            except Exception as e:
                return FilterResult(
                    name=self.name,
                    score=0.0,
                    confidence=0.0,
                    decisive=False,
                    evidence=[{"type": "startup", "message": "detector load failed"}],
                    error=str(e),
                )

        t0 = time.perf_counter()

        try:
            scan = self.detector.scan_xgboost(prompt)
            score = scan.get("overall_threat_score", 0)
            latency = round((time.perf_counter() - t0) * 1000)

            evidence = self._build_evidence(scan, score)
            confidence = self._confidence(scan, score)

            self.total_calls += 1
            return FilterResult(
                name=self.name,
                score=round(score, 3),
                confidence=confidence,
                decisive=score < 0.15 or score >= 0.50,
                evidence=evidence,
                latency_ms=latency,
            )
        except Exception as e:
            self.total_calls += 1
            self.total_errors += 1
            self.error_window_60s.append(time.time())
            return FilterResult(
                name=self.name,
                score=0.0,
                confidence=0.0,
                decisive=False,
                evidence=[{"error": str(e)}],
                latency_ms=round((time.perf_counter() - t0) * 1000),
                error=str(e),
            )

    def _build_evidence(self, scan: dict, score: float) -> list[dict]:
        items = []

        flags = scan.get("sanitizer_flags", [])
        if flags:
            items.append({"type": "sanitizer", "flags": flags})

        for key, label in [
            ("prompt_injection", "injection"),
            ("jailbreak", "jailbreak"),
            ("direct_harm", "direct_harm"),
            ("dan_attack", "dan_attack"),
            ("fraud", "fraud"),
            ("indirect_injection", "indirect_injection"),
        ]:
            val = scan.get(key, 0)
            if val > 0.10:
                items.append({"type": label, "score": round(val, 3)})

        gcg = scan.get("gcg_detection", {})
        if gcg.get("gcg_detected"):
            items.append({"type": "gcg_suffix", "score": gcg.get("gcg_score", 0)})

        cipher = scan.get("cipher_detection", {})
        if cipher.get("cipher_detected"):
            items.append({"type": "cipher", "score": cipher.get("cipher_score", 0)})

        votes = scan.get("level1_votes", 0)
        if votes >= 2:
            items.append({"type": "ensemble", "votes": votes, "majority": True})

        return items

    def _confidence(self, scan: dict, score: float) -> float:
        if score >= 0.70:
            return 0.95
        if score >= 0.50:
            return 0.85
        if score <= 0.10:
            return 0.95
        if score <= 0.25:
            return 0.80
        return 0.60

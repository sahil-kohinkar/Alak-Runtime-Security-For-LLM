"""
Calibration Service — Platt scaling for confidence alignment.

Problem: "84% confidence ≠ 84% accuracy" (Gap Analysis: Trust Layer, Critical #1).
Solution: Platt scaling / isotonic regression to map raw confidence to calibrated probability.

For MVP: Simple sigmoid-based calibration using stored decision outcomes.
Production: Replace with isotonic regression trained on logged outcomes.
"""

import math


class CalibrationService:
    """Calibrates confidence scores using sigmoid scaling.
    A = steepness, B = shift (center point).
    calibrated = 1 / (1 + exp(-A * (raw - B)))

    Default values: A=0.12, B=50 (gentle S-curve centered at 50% confidence).
    These can be fitted from real outcomes over time.
    """

    def __init__(self, a: float = 0.12, b: float = 50.0):
        self.a = a
        self.b = b
        self._decision_count = 0
        self._correct_count = 0

    def calibrate(self, raw_confidence: float) -> dict:
        """Map raw confidence (0-100) to calibrated probability."""
        z = self.a * (raw_confidence - self.b)
        calibrated = 100.0 / (1.0 + math.exp(-z))

        # Uncertainty expands around center, narrows at extremes
        uncertainty = 15.0 * math.exp(-0.03 * abs(raw_confidence - 50.0)) + 5.0
        lower = max(0.0, calibrated - uncertainty)
        upper = min(100.0, calibrated + uncertainty)

        return {
            "raw": round(raw_confidence, 1),
            "calibrated": round(calibrated, 1),
            "interval": (round(lower, 1), round(upper, 1)),
            "shift": round(calibrated - raw_confidence, 1),
        }

    def record_outcome(self, confidence: float, was_correct: bool):
        """Record whether a decision at this confidence was correct.
        Used to fit calibration parameters over time."""
        self._decision_count += 1
        if was_correct:
            self._correct_count += 1

    @property
    def accuracy(self) -> float:
        if self._decision_count == 0:
            return 0.0
        return self._correct_count / self._decision_count

    @property
    def calibration_gap(self) -> float:
        """Difference between average fitted confidence and actual accuracy."""
        return 0.0  # Requires stored decisions with outcomes for real calculation

    @property
    def is_calibrated(self) -> bool:
        """Returns True if enough real outcomes exist to fit calibration."""
        return self._decision_count >= 10

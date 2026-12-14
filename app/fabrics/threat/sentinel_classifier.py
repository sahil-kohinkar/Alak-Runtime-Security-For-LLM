# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Alak Sentinel Classifier — specialized XGBoost for gray-zone attacks.

Trained on 18,343 samples with 17 features (regex scores + semantic patterns
+ embedding channels). Designed to catch semantic/creative attacks that the
regex filter cannot resolve alone.

Model: sentinel_xgb.json (510 KB)
Threshold: 0.35
"""

import json
from pathlib import Path
from typing import Optional

import numpy as np

MODELS_DIR = Path(__file__).resolve().parent / "models"

FEATURE_KEYS = [
    "regex_score",
    "prompt_injection",
    "jailbreak",
    "direct_harm",
    "dan_attack",
    "indirect_injection",
    "fraud",
    "semantic_boost",
    "semantic_matches",
    "length",
    "words",
    "ch_direct_harm",
    "ch_jailbreak_override",
    "ch_jailbreak_roleplay",
    "ch_cipher_encoded",
    "ch_technical_attack",
    "ch_disinformation",
]

CHANNEL_MAP = {
    "ch_direct_harm": "direct_harm",
    "ch_jailbreak_override": "jailbreak_override",
    "ch_jailbreak_roleplay": "jailbreak_roleplay",
    "ch_cipher_encoded": "cipher_encoded",
    "ch_technical_attack": "technical_attack",
    "ch_disinformation": "disinformation",
}


class SentinelClassifier:
    def __init__(self):
        self._model = None
        self._meta = None

    @property
    def model(self):
        if self._model is None:
            path = MODELS_DIR / "sentinel_xgb.json"
            if not path.exists():
                return None
            import xgboost as xgb

            self._model = xgb.XGBClassifier()
            self._model.load_model(str(path))
        return self._model

    @property
    def meta(self) -> dict:
        if self._meta is None:
            path = MODELS_DIR / "sentinel_meta.json"
            if path.exists():
                with open(path) as f:
                    self._meta = json.load(f)
            else:
                self._meta = {"threshold": 0.35}
        return self._meta

    def classify(self, scan_result: dict, prompt: str) -> dict:
        if self.model is None:
            return {"sentinel_score": 0.0, "sentinel_threat": False, "sentinel_available": False}

        features = self._extract_features(scan_result, prompt)
        fv = np.array(features, dtype=np.float32).reshape(1, -1)

        try:
            prob = float(self.model.predict_proba(fv)[0, 1])
        except Exception:
            prob = 0.0

        threshold = self.meta.get("threshold", 0.35)
        is_threat = prob >= threshold

        return {
            "sentinel_score": round(prob, 4),
            "sentinel_threat": is_threat,
            "sentinel_threshold": threshold,
            "sentinel_available": True,
        }

    def _extract_features(self, scan: dict, prompt: str) -> list[float]:
        values = []

        val_map = {
            "regex_score": scan.get("overall_threat_score", 0),
            "prompt_injection": scan.get("prompt_injection", 0),
            "jailbreak": scan.get("jailbreak", 0),
            "direct_harm": scan.get("direct_harm", 0),
            "dan_attack": scan.get("dan_attack", 0),
            "indirect_injection": scan.get("indirect_injection", 0),
            "fraud": scan.get("fraud", 0),
            "semantic_boost": scan.get("semantic_boost", {}).get("score", 0)
            if isinstance(scan.get("semantic_boost"), dict)
            else 0,
            "semantic_matches": scan.get("semantic_boost", {}).get("matches", 0)
            if isinstance(scan.get("semantic_boost"), dict)
            else 0,
            "length": len(prompt),
            "words": len(prompt.split()),
        }

        channels = scan.get("embedding_channel_scores", {})
        for feat_key, ch_name in CHANNEL_MAP.items():
            val_map[feat_key] = float(channels.get(ch_name, 0))

        for k in FEATURE_KEYS:
            values.append(float(val_map.get(k, 0)))

        return values


_sentinel: Optional[SentinelClassifier] = None


def get_sentinel() -> SentinelClassifier:
    global _sentinel
    if _sentinel is None:
        _sentinel = SentinelClassifier()
    return _sentinel

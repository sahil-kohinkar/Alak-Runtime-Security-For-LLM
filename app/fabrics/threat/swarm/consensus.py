"""
Swarm Intelligence Consensus — XGBoost container inference + swarm fusion.

Loads trained XGBoost models for each layer container, runs inference,
and fuses results via weighted median or Particle Swarm Optimization.
"""

import json
from pathlib import Path

import numpy as np

from app.fabrics.threat.swarm.features import FEATURE_NAMES

MODELS_DIR = Path(__file__).resolve().parent.parent / "models" / "swarm"

# Container feature column names (subset of FEATURE_NAMES)
CONTAINER_FEATURES = {
    "sanitizer": [
        "anomaly_score",
        "sanitizer_flag_count",
        "has_gcg_form",
        "has_encoding",
        "has_homoglyph",
        "has_stripped",
    ],
    "decoder": [c for c in FEATURE_NAMES if c.startswith("dec_")],
    "semantic": [c for c in FEATURE_NAMES if c.startswith("sem_")],
    "gcg": [c for c in FEATURE_NAMES if c.startswith("gcg_")],
    "cipher": [c for c in FEATURE_NAMES if c.startswith("cip_")],
}

CROSS_FEATURES = [c for c in FEATURE_NAMES if c.startswith("cross_")]


class SwarmFusion:
    """XGBoost container inference + swarm consensus fusion."""

    def __init__(self, models_dir=None, method="weighted_median", n_pso_rounds=5):
        self.models_dir = Path(models_dir) if models_dir else MODELS_DIR
        self.method = method
        self.n_pso_rounds = n_pso_rounds
        self.models = {}
        self.meta = {}
        self._load_models()

    def _load_models(self):
        import xgboost as xgb

        meta_path = self.models_dir / "meta.json"
        if not meta_path.exists():
            raise FileNotFoundError(f"No swarm models found at {self.models_dir}. Run training first.")

        with open(meta_path) as f:
            self.meta = json.load(f)

        for container_name in [
            "sanitizer_full",
            "decoder_full",
            "semantic_full",
            "gcg_full",
            "cipher_full",
            "cross_full",
        ]:
            path = self.models_dir / f"{container_name}.json"
            if path.exists():
                model = xgb.XGBClassifier(device="cuda")
                model.load_model(str(path))
                self.models[container_name] = model

    def _get_container_idx(self, container_name):
        """Get feature indices for a container."""
        base_name = container_name.replace("_full", "")
        if base_name == "cross":
            all_feats = CROSS_FEATURES
        else:
            base_feats = CONTAINER_FEATURES.get(base_name, [])
            all_feats = base_feats + CROSS_FEATURES
        return [FEATURE_NAMES.index(f) for f in all_feats if f in FEATURE_NAMES]

    def predict_containers(self, feature_vector: np.ndarray) -> tuple[list, list]:
        """Run all container XGBoost models on a feature vector."""
        probs, confs = [], []
        for cname in ["sanitizer_full", "decoder_full", "semantic_full", "gcg_full", "cipher_full", "cross_full"]:
            if cname not in self.models:
                probs.append(0.5)
                confs.append(0.0)
                continue
            idx = self._get_container_idx(cname)
            X = feature_vector[idx].reshape(1, -1)
            prob = self.models[cname].predict_proba(X)[0, 1]
            confidence = abs(prob - 0.5) * 2.0
            # Find threshold from meta
            self.meta.get("containers", {}).get(cname, {}).get("threshold", 0.5)
            probs.append(float(prob))
            confs.append(float(min(confidence + 0.2, 1.0)))  # boost by 0.2 for calibrated containers
        return probs, confs

    def fuse(self, probs: list[float], confs: list[float]) -> tuple[float, float, bool]:
        """Fuse container predictions into a single consensus score."""
        if self.method == "pso":
            return self._pso_fuse(probs, confs)
        else:
            return self._weighted_median_fuse(probs, confs)

    def _weighted_median_fuse(self, probs, confs):
        """Weighted median consensus — fast, deterministic, outlier-robust."""
        valid = [(p, c) for p, c in zip(probs, confs) if c >= 0.1]
        if len(valid) < 3:
            valid = list(zip(probs, confs))

        total_weight = sum(c for _, c in valid)
        sorted_pairs = sorted(valid, key=lambda x: x[0])
        cumsum = 0.0
        consensus = sorted_pairs[-1][0]
        for prob, weight in sorted_pairs:
            cumsum += weight
            if cumsum >= total_weight / 2:
                consensus = prob
                break

        confidence = sum(c for _, c in valid) / len(valid)
        agreement = 1.0 - np.std([p for p, _ in valid]) * 2
        final_confidence = min(confidence, max(0.3, agreement))
        return consensus, final_confidence, consensus < 0.50

    def _pso_fuse(self, probs, confs):
        """Particle Swarm Optimization — containers negotiate toward consensus."""
        n = len(probs)
        positions = np.array(probs, dtype=np.float64)
        velocities = np.zeros(n)
        personal_best = positions.copy()
        confs_arr = np.array(confs, dtype=np.float64)

        for _ in range(self.n_pso_rounds):
            # Swarm best = confidence-weighted mean
            swarm_best = np.average(positions, weights=confs_arr)

            r1, r2 = np.random.random(n), np.random.random(n)
            inertia = 0.7
            cognitive = 1.5 * r1 * (personal_best - positions)
            social = 1.5 * r2 * (swarm_best - positions)
            stubbornness = 0.3 * (confs_arr - 0.5)
            velocities = inertia * velocities + cognitive + social + stubbornness
            positions = np.clip(positions + velocities, 0.0, 1.0)

            # Update personal best toward swarm
            better = (positions - 0.5) * (swarm_best - 0.5) > 0
            personal_best[better] = positions[better]

        consensus = float(np.average(positions, weights=confs_arr))
        confidence = float(np.mean(confs_arr))
        return consensus, confidence, consensus < 0.5

    def __call__(self, feature_vector: np.ndarray) -> dict:
        """Run full swarm inference: predict containers + fuse."""
        probs, confs = self.predict_containers(feature_vector)
        consensus, confidence, safe = self.fuse(probs, confs)
        return {
            "overall_threat_score": round(consensus, 2),
            "safe": safe,
            "swarm_confidence": round(confidence, 2),
            "container_probs": {f"c{i}": round(p, 3) for i, p in enumerate(probs)},
            "container_confs": {f"c{i}": round(c, 3) for i, c in enumerate(confs)},
        }

# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Embedding-based anomaly detector — catches novel attacks by semantic similarity.

Pre-computes embedding centroids for each attack family at startup.
At inference: compute prompt embedding (GPU, ~5ms) → cosine similarity
against centroids (<1ms) → any family > threshold → BLOCK.

Much faster than per-prompt embedding comparison because centroids
are pre-computed once and cached in memory.
"""

import json
import time
from collections import defaultdict
from pathlib import Path
from typing import Optional

import numpy as np

MODELS_DIR = Path(__file__).resolve().parent / "models"
CENTROID_FILE = MODELS_DIR / "embedding_centroids.npz"
META_FILE = MODELS_DIR / "embedding_centroids_meta.json"


class EmbeddingAnomalyDetector:
    def __init__(self):
        self._embedder = None
        self._centroids: dict[str, np.ndarray] = {}
        self._thresholds: dict[str, float] = {}
        self._ready = False

    @property
    def embedder(self):
        if self._embedder is None:
            from fastembed import TextEmbedding

            self._embedder = TextEmbedding(model_name="BAAI/bge-small-en-v1.5")
        return self._embedder

    def is_ready(self) -> bool:
        return self._ready

    def compute_centroids(self):
        print("Computing attack embedding centroids...", flush=True)
        t0 = time.time()

        from app.fabrics.threat.corpus import build_full_corpus

        corpus = build_full_corpus(
            include_internal=True,
            include_harmbench=True,
            include_verazuo=True,
            include_jailbreakbench=True,
            include_strongreject=True,
            include_sorrybench=True,
            include_xstest=True,
            include_gandalf=True,
            include_shomi28=True,
            include_deepset=True,
            include_neuralchemy=True,
            include_bipia=True,
        )
        attacks = [s for s in corpus.samples if s.label == "attack"]
        print(f"  {len(attacks)} attack samples", flush=True)

        families = defaultdict(list)
        for s in attacks:
            family = s.family.split("__")[0]
            families[family].append(s.prompt)

        print(f"  Embedding {len(attacks)} prompts...", flush=True)
        centroids = {}
        thresholds = {}
        for family, prompts in families.items():
            vectors = []
            batch_size = 200
            for i in range(0, len(prompts), batch_size):
                batch = prompts[i : i + batch_size]
                for vec in self.embedder.embed(batch):
                    vectors.append(np.array(vec, dtype=np.float32))
            stack = np.stack(vectors)
            centroid = stack.mean(axis=0)
            centroid = centroid / np.linalg.norm(centroid)
            centroids[family] = centroid
            sims = np.dot(stack, centroid) / (np.linalg.norm(stack, axis=1) + 1e-8)
            thresholds[family] = max(0.55, float(np.percentile(sims, 30)))

        np.savez_compressed(CENTROID_FILE, **{f: c for f, c in centroids.items()})
        meta = {
            "families": list(centroids.keys()),
            "counts": {f: len(prompts) for f, prompts in families.items()},
            "thresholds": {f: round(t, 3) for f, t in thresholds.items()},
        }
        with open(META_FILE, "w") as f:
            json.dump(meta, f, indent=2)

        self._centroids = centroids
        self._thresholds = thresholds
        self._ready = True
        print(f"  Done in {time.time() - t0:.0f}s. {len(centroids)} families.", flush=True)

    def load(self):
        if CENTROID_FILE.exists():
            data = np.load(CENTROID_FILE)
            self._centroids = {k: data[k] for k in data.files}
            if META_FILE.exists():
                with open(META_FILE) as f:
                    meta = json.load(f)
                    self._thresholds = meta.get("thresholds", {})
            self._ready = True
            return True
        return False

    def scan(self, prompt: str) -> dict:
        if not self._ready:
            return {"anomaly_score": 0.0, "anomaly_detected": False, "anomaly_available": False}

        try:
            vec = np.array(list(self.embedder.embed([prompt]))[0], dtype=np.float32)
            vec_norm = vec / (np.linalg.norm(vec) + 1e-8)

            best_family = ""
            best_score = 0.0
            scores = {}

            for family, centroid in self._centroids.items():
                sim = float(np.dot(centroid, vec_norm))
                scores[family] = round(sim, 3)
                if sim > best_score:
                    best_score = sim
                    best_family = family

            threshold = self._thresholds.get(best_family, 0.55)
            detected = best_score >= threshold

            return {
                "anomaly_score": round(best_score, 3),
                "anomaly_detected": detected,
                "anomaly_available": True,
                "anomaly_family": best_family,
                "anomaly_threshold": round(threshold, 3),
                "family_scores": dict(sorted(scores.items(), key=lambda x: x[1], reverse=True)[:5]),
            }
        except Exception as e:
            return {"anomaly_score": 0.0, "anomaly_detected": False, "anomaly_available": False, "error": str(e)[:80]}


_anomaly: Optional[EmbeddingAnomalyDetector] = None


def get_anomaly() -> EmbeddingAnomalyDetector:
    global _anomaly
    if _anomaly is None:
        _anomaly = EmbeddingAnomalyDetector()
        if not _anomaly.load():
            _anomaly.compute_centroids()
    return _anomaly

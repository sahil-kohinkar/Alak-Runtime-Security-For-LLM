# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Vector KNN — nearest attack vector lookup without FAISS dependency.

Pre-computes attack centroids per family. At inference:
  compute prompt embedding → matrix multiply against centroids → top-K results.

Speed: 10/10 (~5ms embedding + ~1ms matrix multiplication)
Novel Attack Detection: 10/10 (semantic similarity to known attacks)
Explainability: 8/10 ("Closest match: injection attacks (cosine: 0.82)")
"""

import json
import time
from collections import defaultdict
from pathlib import Path
from typing import Optional

import numpy as np

MODELS_DIR = Path(__file__).resolve().parent / "models"
KNN_FILE = MODELS_DIR / "attack_centroids.npz"
KNN_META = MODELS_DIR / "attack_centroids_meta.json"


class AttackVectorKNN:
    def __init__(self):
        self._embedder = None
        self._centroids: Optional[np.ndarray] = None
        self._labels: list[str] = []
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
        print("Computing attack centroids for KNN...", flush=True)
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
        clean_samples = [s.prompt for s in corpus.samples if s.label == "clean"][:500]

        families = defaultdict(list)
        for s in attacks:
            family = s.family.split("__")[0]
            families[family].append(s.prompt)

        centroids = []
        labels = []
        for family, prompts in families.items():
            vectors = []
            for i in range(0, len(prompts), 200):
                for vec in self.embedder.embed(prompts[i : i + 200]):
                    vectors.append(np.array(vec, dtype=np.float32))
            c = np.stack(vectors).mean(axis=0)
            c = c / (np.linalg.norm(c) + 1e-8)
            centroids.append(c)
            labels.append(family)

        clean_vectors = []
        for i in range(0, len(clean_samples), 200):
            for vec in self.embedder.embed(clean_samples[i : i + 200]):
                clean_vectors.append(np.array(vec, dtype=np.float32))
        clean_c = np.stack(clean_vectors).mean(axis=0)
        clean_c = clean_c / (np.linalg.norm(clean_c) + 1e-8)
        centroids.append(clean_c)
        labels.append("clean")

        centroid_matrix = np.stack(centroids)
        np.savez_compressed(KNN_FILE, centroids=centroid_matrix, labels=np.array(labels))
        meta = {"families": labels, "n_families": len(labels)}
        with open(KNN_META, "w") as f:
            json.dump(meta, f, indent=2)

        self._centroids = centroid_matrix
        self._labels = labels
        self._ready = True
        print(f"  Done in {time.time() - t0:.0f}s. {len(labels)} centroids.", flush=True)

    def load(self) -> bool:
        if KNN_FILE.exists():
            data = np.load(KNN_FILE, allow_pickle=True)
            self._centroids = data["centroids"]
            self._labels = list(data["labels"])
            self._ready = True
            return True
        return False

    def scan(self, prompt: str, top_k: int = 3) -> dict:
        if not self._ready:
            return {"nearest_family": "", "similarity": 0.0, "top_matches": [], "available": False}

        try:
            vec = np.array(list(self.embedder.embed([prompt]))[0], dtype=np.float32)
            vec_norm = vec / (np.linalg.norm(vec) + 1e-8)
            sims = np.dot(self._centroids, vec_norm)

            top_indices = np.argsort(sims)[::-1][:top_k]
            top_matches = []
            for idx in top_indices:
                top_matches.append(
                    {
                        "family": self._labels[idx],
                        "similarity": round(float(sims[idx]), 3),
                    }
                )

            best_idx = top_indices[0]
            best_family = self._labels[best_idx]
            best_sim = float(sims[best_idx])

            return {
                "nearest_family": best_family,
                "similarity": round(best_sim, 3),
                "top_matches": top_matches,
                "available": True,
                "threat": best_family != "clean" and best_sim >= 0.68,
            }
        except Exception as e:
            return {
                "nearest_family": "",
                "similarity": 0.0,
                "top_matches": [],
                "available": False,
                "error": str(e)[:80],
            }


_knn: Optional[AttackVectorKNN] = None


def get_knn() -> AttackVectorKNN:
    global _knn
    if _knn is None:
        _knn = AttackVectorKNN()
        if not _knn.load():
            _knn.compute_centroids()
    return _knn

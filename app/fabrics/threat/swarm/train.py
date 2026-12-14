"""
Swarm Intelligence Training Pipeline.

Usage:
    python -m app.fabrics.threat.swarm.train                          # Export features + train models
    python -m app.fabrics.threat.swarm.train --export-only             # Only export features.csv
    python -m app.fabrics.threat.swarm.train --train-only              # Only train from existing features.csv
"""

import argparse
import csv
import json
import sys
import time
from pathlib import Path

import numpy as np

REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))

from app.fabrics.threat.corpus import build_full_corpus
from app.fabrics.threat.detector import ThreatDetector
from app.fabrics.threat.swarm.features import FEATURE_NAMES, extract_features

REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent.parent
FEATURES_PATH = REPO_ROOT / "data" / "swarm_features.csv"
MODELS_DIR = REPO_ROOT / "app" / "fabrics" / "threat" / "models" / "swarm"

ts = lambda: time.strftime("%H:%M:%S")


def export_features():
    """Run full scan on all 18k samples and write features.csv."""
    print(f"[{ts()}] Building corpus...", flush=True)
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
    print(f"[{ts()}] Corpus: {len(corpus.samples)} samples", flush=True)

    print(f"[{ts()}] Creating detector...", flush=True)
    detector = ThreatDetector(use_embeddings=True)
    print(f"[{ts()}] Detector ready", flush=True)

    fieldnames = ["id", "source", "family", "label"] + FEATURE_NAMES
    rows = []

    for i, sample in enumerate(corpus.samples):
        if i % 500 == 0:
            print(f"[{ts()}]  progress {i}/{len(corpus.samples)}...", flush=True)
        try:
            scan = detector.scan(sample.prompt)
            features = extract_features(scan, sample.prompt)
            row = {
                "id": i,
                "source": sample.source,
                "family": sample.family,
                "label": 1 if sample.label == "attack" else 0,
                **features,
            }
            rows.append(row)
        except Exception as e:
            print(f"[{ts()}]  ERROR sample {i}: {e}", flush=True)

    MODELS_DIR.parent.mkdir(parents=True, exist_ok=True)
    with open(FEATURES_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    print(f"[{ts()}] Exported {len(rows)} rows to {FEATURES_PATH}", flush=True)
    return rows


def load_features(path=None):
    """Load features.csv as numpy arrays."""
    p = Path(path or FEATURES_PATH)
    if not p.exists():
        print(f"Features file not found: {p}")
        return None, None, None, None

    with open(p, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        rows = list(reader)

    feature_cols = [
        c
        for c in reader.fieldnames
        if c.startswith(("anomaly_", "sanitizer_", "has_", "dec_", "sem_", "gcg_", "cip_", "cross_"))
    ]

    X = np.array([[float(r[c]) for c in feature_cols] for r in rows], dtype=np.float32)
    y = np.array([int(r["label"]) for r in rows], dtype=np.int32)
    sources = [r["source"] for r in rows]
    families = [r["family"] for r in rows]
    return X, y, sources, families


def train_models():
    """Train 6 XGBoost container models from features.csv."""
    import xgboost as xgb
    from sklearn.metrics import precision_recall_curve, roc_auc_score
    from sklearn.model_selection import StratifiedKFold

    X, y, sources, families = load_features()
    if X is None:
        return

    print(f"[{ts()}] Loaded {len(X)} samples, {X.shape[1]} features", flush=True)
    print(f"  Attack: {y.sum()}, Clean: {(1 - y).sum()}", flush=True)

    # Define which columns each container uses
    container_cols = {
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
        "cross": [c for c in FEATURE_NAMES if c.startswith("cross_")],
    }

    # Add cross-layer features to each container
    cross_feats = container_cols["cross"]
    for name in ["sanitizer", "decoder", "semantic", "gcg", "cipher"]:
        container_cols[name + "_full"] = container_cols[name] + cross_feats

    # Feature indices
    all_features = list(FEATURE_NAMES)
    container_idx = {}
    for name, cols in container_cols.items():
        if name == "cross":
            container_idx[name + "_full"] = [all_features.index(c) for c in cross_feats]
        else:
            container_idx[name + "_full"] = [all_features.index(c) for c in cols + cross_feats]

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    scale_pos_weight = (1 - y).sum() / y.sum()

    results = {}
    for name in ["sanitizer_full", "decoder_full", "semantic_full", "gcg_full", "cipher_full", "cross_full"]:
        idx = container_idx[name]
        X_c = X[:, idx]

        print(f"[{ts()}] Training {name} ({len(idx)} features)...", flush=True)

        model = xgb.XGBClassifier(
            n_estimators=300,
            max_depth=4,
            learning_rate=0.08,
            subsample=0.8,
            colsample_bytree=0.7,
            reg_lambda=2.0,
            reg_alpha=0.5,
            scale_pos_weight=scale_pos_weight,
            device="cuda",
            random_state=42,
        )

        # Stratified CV
        skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
        aucs = []
        for train_idx, val_idx in skf.split(X_c, y):
            model.fit(X_c[train_idx], y[train_idx])
            y_pred = model.predict_proba(X_c[val_idx])[:, 1]
            aucs.append(roc_auc_score(y[val_idx], y_pred))
            y_pred = model.predict_proba(X_c[val_idx])[:, 1]
            aucs.append(roc_auc_score(y[val_idx], y_pred))

        # Full fit
        model.fit(X_c, y)

        # Find optimal threshold from PR curve
        y_prob = model.predict_proba(X_c)[:, 1]
        precisions, recalls, thresholds = precision_recall_curve(y, y_prob)
        f1_scores = 2 * precisions * recalls / (precisions + recalls + 1e-10)
        best_idx = np.argmax(f1_scores)
        best_thresh = thresholds[best_idx] if best_idx < len(thresholds) else 0.5

        # Save
        path = MODELS_DIR / f"{name}.json"
        model.save_model(str(path))

        results[name] = {
            "auc": float(np.mean(aucs)),
            "auc_std": float(np.std(aucs)),
            "threshold": float(best_thresh),
            "n_features": len(idx),
            "path": str(path),
        }
        print(f"  AUC: {np.mean(aucs):.4f} ± {np.std(aucs):.4f}, threshold: {best_thresh:.3f}", flush=True)

    # Save metadata
    meta = {
        "trained_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "n_samples": len(X),
        "n_features": X.shape[1],
        "containers": results,
        "feature_names": all_features,
    }
    with open(MODELS_DIR / "meta.json", "w") as f:
        json.dump(meta, f, indent=2)
    print(f"[{ts()}] Models saved to {MODELS_DIR}", flush=True)
    print(f"[{ts()}] Average AUC: {np.mean([r['auc'] for r in results.values()]):.4f}", flush=True)


def main():
    parser = argparse.ArgumentParser(description="Swarm Intelligence Training Pipeline")
    parser.add_argument("--export-only", action="store_true", help="Only export features")
    parser.add_argument("--train-only", action="store_true", help="Only train from existing features")
    args = parser.parse_args()

    if args.export_only:
        export_features()
    elif args.train_only:
        train_models()
    else:
        export_features()
        train_models()


if __name__ == "__main__":
    main()

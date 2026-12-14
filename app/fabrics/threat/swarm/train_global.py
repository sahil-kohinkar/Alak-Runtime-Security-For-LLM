"""
Global XGBoost model — single classifier using all 85 features.
More effective than per-container models because it learns cross-layer interactions.
"""

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np

REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))

FEATURES_PATH = REPO_ROOT / "data" / "swarm_features.csv"
MODELS_DIR = REPO_ROOT / "app" / "fabrics" / "threat" / "models"

ts = lambda: time.strftime("%H:%M:%S")


def load_features(path=None):
    import csv

    p = Path(path or FEATURES_PATH)
    if not p.exists():
        print(f"Features file not found: {p}")
        return None, None, None, None

    with open(p, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        rows = list(reader)

    feature_cols = [c for c in reader.fieldnames if c and c not in ("id", "source", "family", "label")]
    X = np.array([[float(r[c]) for c in feature_cols] for r in rows], dtype=np.float32)
    y = np.array([int(r["label"]) for r in rows], dtype=np.int32)
    sources = [r["source"] for r in rows]
    families = [r["family"] for r in rows]
    return X, y, sources, families, feature_cols


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--train-only", action="store_true")
    parser.parse_args()

    import xgboost as xgb
    from sklearn.metrics import precision_recall_curve, roc_auc_score
    from sklearn.model_selection import StratifiedKFold

    X, y, sources, families, feature_cols = load_features()
    if X is None:
        return

    print(f"[{ts()}] Loaded {len(X)} samples, {X.shape[1]} features", flush=True)
    print(f"  Attack: {y.sum()}, Clean: {(1 - y).sum()}", flush=True)

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    scale = (1 - y).sum() / y.sum()

    model = xgb.XGBClassifier(
        n_estimators=500,
        max_depth=5,
        learning_rate=0.06,
        subsample=0.8,
        colsample_bytree=0.6,
        reg_lambda=3.0,
        reg_alpha=0.5,
        scale_pos_weight=scale,
        device="cuda",
        random_state=42,
    )

    # Stratified CV
    print(f"[{ts()}] Cross-validation...", flush=True)
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    aucs = []
    for train_idx, val_idx in skf.split(X, y):
        model.fit(X[train_idx], y[train_idx])
        y_pred = model.predict_proba(X[val_idx])[:, 1]
        aucs.append(roc_auc_score(y[val_idx], y_pred))

    print(f"  CV AUC: {np.mean(aucs):.4f} +/- {np.std(aucs):.4f}", flush=True)

    # Full fit
    print(f"[{ts()}] Full fit...", flush=True)
    model.fit(X, y)

    # Threshold from PR curve
    y_prob = model.predict_proba(X)[:, 1]
    precisions, recalls, thresholds = precision_recall_curve(y, y_prob)
    f1_scores = 2 * precisions * recalls / (precisions + recalls + 1e-10)
    best_idx = np.argmax(f1_scores)
    best_thresh = thresholds[best_idx] if best_idx < len(thresholds) else 0.5

    path = MODELS_DIR / "xgboost_global.json"
    model.save_model(str(path))
    print(f"[{ts()}] Saved to {path}", flush=True)
    print(f"  Threshold: {best_thresh:.3f}", flush=True)

    # Feature importance
    importances = model.feature_importances_
    top_k = min(20, len(feature_cols))
    top_idx = np.argsort(importances)[-top_k:][::-1]
    print(f"\nTop {top_k} features:", flush=True)
    for i in top_idx:
        print(f"  {feature_cols[i]}: {importances[i]:.4f}", flush=True)

    # Save metadata
    meta = {
        "type": "global_xgboost",
        "trained_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "n_samples": len(X),
        "n_features": X.shape[1],
        "cv_auc_mean": float(np.mean(aucs)),
        "cv_auc_std": float(np.std(aucs)),
        "threshold": float(best_thresh),
        "feature_names": feature_cols,
    }
    with open(MODELS_DIR / "xgboost_meta.json", "w") as f:
        json.dump(meta, f, indent=2)
    print(f"[{ts()}] Meta saved", flush=True)


if __name__ == "__main__":
    main()

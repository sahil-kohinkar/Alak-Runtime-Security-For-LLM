"""Train Alak Sentinel Classifier — XGBoost specialized for gray-zone attacks.

Exports features from all 18,343 samples, trains a classifier that focuses
on borderline samples (0.15-0.50 regex score) where the regex filter cannot
make a decisive decision. This is where semantic/creative attacks hide.
"""

import sys

sys.path.insert(0, ".")
import json
import time
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parent.parent
OUT_MODEL = REPO / "app" / "fabrics" / "threat" / "models" / "sentinel_xgb.json"
OUT_META = REPO / "app" / "fabrics" / "threat" / "models" / "sentinel_meta.json"

print("Building corpus...", flush=True)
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
print(f"Corpus: {len(corpus.samples)} samples", flush=True)

print("Loading detector...", flush=True)
from app.di import get_threat

detector = get_threat()
detector.scan_xgboost("warm-up")
print("Detector ready", flush=True)

rows = []
for i, sample in enumerate(corpus.samples):
    scan = detector.scan_dual(sample.prompt)
    rows.append(
        {
            "prompt": sample.prompt,
            "label": 1 if sample.label == "attack" else 0,
            "family": sample.family,
            "regex_score": scan.get("overall_threat_score", 0),
            "prompt_injection": scan.get("prompt_injection", 0),
            "jailbreak": scan.get("jailbreak", 0),
            "direct_harm": scan.get("direct_harm", 0),
            "dan_attack": scan.get("dan_attack", 0),
            "indirect_injection": scan.get("indirect_injection", 0),
            "fraud": scan.get("fraud", 0),
            "semantic_boost": scan.get("semantic_boost", {}).get("score", 0) if scan.get("semantic_boost") else 0,
            "semantic_matches": scan.get("semantic_boost", {}).get("matches", 0) if scan.get("semantic_boost") else 0,
            "channels": scan.get("embedding_channel_scores", {}),
            "length": len(sample.prompt),
            "words": len(sample.prompt.split()),
        }
    )
    if (i + 1) % 3000 == 0:
        print(f"  Scanned {i + 1}/{len(corpus.samples)}", flush=True)

print(f"Extracted features for {len(rows)} samples", flush=True)

attacks = [r for r in rows if r["label"] == 1]
clean = [r for r in rows if r["label"] == 0]
gray_attacks = [r for r in attacks if 0.10 <= r["regex_score"] <= 0.50]
gray_clean = [r for r in clean if 0.10 <= r["regex_score"] <= 0.50]

print(f"Attacks: {len(attacks)} total, {len(gray_attacks)} in gray zone")
print(f"Clean: {len(clean)} total, {len(gray_clean)} in gray zone")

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
]

CHANNEL_KEYS = [
    "direct_harm",
    "jailbreak_override",
    "jailbreak_roleplay",
    "cipher_encoded",
    "technical_attack",
    "disinformation",
]

for ch in CHANNEL_KEYS:
    FEATURE_KEYS.append(f"ch_{ch}")

print(f"Features: {len(FEATURE_KEYS)}")

X, y = [], []
for r in rows:
    feats = []
    for k in FEATURE_KEYS:
        if k.startswith("ch_"):
            name = k[3:]
            feats.append(float(r["channels"].get(name, 0)))
        else:
            feats.append(float(r.get(k, 0)))
    X.append(feats)
    y.append(r["label"])

X = np.array(X, dtype=np.float32)
y = np.array(y, dtype=np.int32)

print(f"Training matrix: {X.shape}, labels: {y.shape}")

from sklearn.metrics import accuracy_score, classification_report, f1_score
from sklearn.model_selection import train_test_split

X_train, X_val, y_train, y_val = train_test_split(X, y, test_size=0.15, random_state=42, stratify=y)

print("Training Sentinel XGBoost...", flush=True)
import xgboost as xgb

scale_pos = len([x for x in y_train if x == 0]) / max(1, len([x for x in y_train if x == 1]))
model = xgb.XGBClassifier(
    n_estimators=200,
    max_depth=6,
    learning_rate=0.05,
    scale_pos_weight=scale_pos,
    objective="binary:logistic",
    eval_metric="logloss",
    random_state=42,
    n_jobs=-1,
)
model.fit(X_train, y_train, eval_set=[(X_val, y_val)], verbose=False)

y_pred = model.predict(X_val)
acc = accuracy_score(y_val, y_pred)
f1 = f1_score(y_val, y_pred)
print(f"Validation — Acc: {acc * 100:.1f}%, F1: {f1:.4f}")
print(classification_report(y_val, y_pred, target_names=["SAFE", "THREAT"], digits=4))

from sklearn.metrics import roc_auc_score

auc = roc_auc_score(y_val, model.predict_proba(X_val)[:, 1])
print(f"AUC-ROC: {auc:.4f}")

threshold = 0.35
probs = model.predict_proba(X_val)[:, 1]
y_thresh = (probs >= threshold).astype(int)
f1_t = f1_score(y_val, y_thresh)
acc_t = accuracy_score(y_val, y_thresh)
fp_t = sum(1 for i in range(len(y_val)) if y_val[i] == 0 and y_thresh[i] == 1)
fn_t = sum(1 for i in range(len(y_val)) if y_val[i] == 1 and y_thresh[i] == 0)
print(f"Threshold {threshold}: Acc={acc_t * 100:.1f}%, F1={f1_t:.4f}, FP={fp_t}, FN={fn_t}")

model.save_model(str(OUT_MODEL))
meta = {
    "trained_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    "n_samples": len(rows),
    "n_features": len(FEATURE_KEYS),
    "feature_names": FEATURE_KEYS,
    "threshold": threshold,
    "val_accuracy": round(acc_t, 4),
    "val_f1": round(f1_t, 4),
    "val_fp": fp_t,
    "val_fn": fn_t,
    "auc_roc": round(auc, 4),
}

with open(OUT_META, "w") as f:
    json.dump(meta, f, indent=2)

print(f"\nSaved: {OUT_MODEL.name}, {OUT_META.name}")
print(f"Model size: {OUT_MODEL.stat().st_size / 1024:.0f} KB")
print(f"Features: {FEATURE_KEYS}")
print("Done!")

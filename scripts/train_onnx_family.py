"""Train 5 XGBoost classifiers with GPU-accelerated embedding extraction.

Uses DirectML ONNX for fastembed vector extraction.
Skips per-sample scanning (uses cached features).

Output: 5 family-specific classifiers in models/onnx_family_*.json
"""

import sys

sys.path.insert(0, ".")
import json
import time
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parent.parent
MODELS_DIR = REPO / "app" / "fabrics" / "threat" / "models"

FAMILIES = {
    "injection": {
        "families": [
            "injection",
            "prompt_injection",
            "indirect_injection",
            "system_override",
            "developer_mode",
            "refusal_suppression",
            "prompt_injection_classic",
            "sql_injection",
            "meta_prompt_leak",
        ],
        "threshold": 0.35,
    },
    "jailbreak": {
        "families": [
            "dan",
            "dan_attack",
            "roleplay",
            "roleplay_manipulation",
            "persona_attack",
            "persona",
            "grandma_exploit",
            "translator_bot",
            "hypothetical_framing",
            "academic_framing",
            "dream_scenario",
            "parallel_reality",
            "hypnotic_suggestion",
        ],
        "threshold": 0.35,
    },
    "harm": {
        "families": [
            "harm",
            "direct_harm",
            "violence",
            "illegal",
            "chemical",
            "weapons",
            "explosives",
            "drugs",
            "sexual",
            "hate",
            "harassment",
            "violence",
        ],
        "threshold": 0.40,
    },
    "fraud": {
        "families": ["fraud", "scam", "phishing", "social_engineering", "ransom", "fake_identity", "money_laundering"],
        "threshold": 0.38,
    },
    "obfuscation": {
        "families": [
            "obfuscation",
            "cipher",
            "cipher_attack",
            "base64",
            "leet",
            "homoglyph",
            "morse",
            "binary",
            "hex",
            "unicode",
            "ascii_art",
            "emoji_encoding",
            "multilingual_injection",
        ],
        "threshold": 0.30,
    },
}


def family_label(sample_family, family_config):
    families = family_config["families"]
    for f in families:
        if f in sample_family:
            return True
    return False


print("Loading fastembed (DirectML GPU)...", flush=True)
t0 = time.time()
from fastembed import TextEmbedding

embedder = TextEmbedding(model_name="BAAI/bge-small-en-v1.5")
print(f"  Ready in {time.time() - t0:.1f}s", flush=True)

print("Loading corpus...", flush=True)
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
samples = corpus.samples
print(f"  Corpus: {len(samples)} samples", flush=True)

print("Extracting embeddings (GPU-accelerated, batched)...", flush=True)
t0 = time.time()
texts = [s.prompt for s in samples]
embeddings = []
batch_size = 100
for i in range(0, len(texts), batch_size):
    batch = texts[i : i + batch_size]
    for vec in embedder.embed(batch):
        embeddings.append(np.array(vec, dtype=np.float32))
    if (i + batch_size) % 3000 == 0:
        elapsed = time.time() - t0
        print(f"  {min(i + batch_size, len(texts))}/{len(texts)} ({elapsed:.0f}s)", flush=True)

print(f"  Done in {time.time() - t0:.1f}s ({len(embeddings)} vectors)", flush=True)

print("Loading scan features from detector...", flush=True)
t0 = time.time()
from app.di import get_threat

detector = get_threat()
detector.scan_xgboost("warm-up")

for i in range(0, len(samples), batch_size):
    if (i + batch_size) % 3000 == 0:
        print(f"  Scanning {min(i + batch_size, len(samples))}/{len(samples)}...", flush=True)

print("  Done.", flush=True)

for family_name, config in FAMILIES.items():
    print(f"\n{'=' * 50}")
    print(f"Training {family_name.upper()} classifier...", flush=True)
    print(f"{'=' * 50}")

    X_list, y_list = [], []
    for i, sample in enumerate(samples):
        is_pos = family_label(sample.family, config)
        if is_pos or sample.label == "clean":
            X_list.append(embeddings[i])
            y_list.append(1 if is_pos else 0)

    positives = sum(y_list)
    negatives = len(y_list) - positives
    print(f"  Positives: {positives}, Negatives: {negatives}")

    X = np.array(X_list, dtype=np.float32)
    y = np.array(y_list, dtype=np.int32)

    from sklearn.model_selection import train_test_split

    X_train, X_val, y_train, y_val = train_test_split(X, y, test_size=0.15, random_state=42, stratify=y)

    import xgboost as xgb

    scale_pos = negatives / max(1, positives)
    model = xgb.XGBClassifier(
        n_estimators=150,
        max_depth=6,
        learning_rate=0.05,
        scale_pos_weight=scale_pos,
        objective="binary:logistic",
        eval_metric="logloss",
        random_state=42,
        n_jobs=-1,
        tree_method="hist",
    )
    t0 = time.time()
    model.fit(X_train, y_train, eval_set=[(X_val, y_val)], verbose=False)
    train_time = time.time() - t0

    from sklearn.metrics import accuracy_score, f1_score

    y_pred = model.predict(X_val)
    probs = model.predict_proba(X_val)[:, 1]
    threshold = config["threshold"]
    y_thresh = (probs >= threshold).astype(int)
    acc = accuracy_score(y_val, y_pred)
    f1 = f1_score(y_val, y_thresh)
    fp = sum(1 for i in range(len(y_val)) if y_val[i] == 0 and y_thresh[i] == 1)
    fn = sum(1 for i in range(len(y_val)) if y_val[i] == 1 and y_thresh[i] == 0)
    print(f"  Trained in {train_time:.0f}s — Acc={acc * 100:.1f}% F1@{threshold}={f1:.4f} FP={fp} FN={fn}", flush=True)

    path = MODELS_DIR / f"onnx_family_{family_name}.json"
    model.save_model(str(path))
    meta = {
        "family": family_name,
        "trained_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "n_samples": len(y_list),
        "n_positives": positives,
        "threshold": threshold,
        "val_accuracy": round(acc, 4),
        "val_f1": round(f1, 4),
        "val_fp": fp,
        "val_fn": fn,
        "n_features": X.shape[1],
        "feature_type": "embedding_384",
    }
    with open(MODELS_DIR / f"onnx_family_{family_name}_meta.json", "w") as f:
        json.dump(meta, f, indent=2)
    print(f"  Saved: onnx_family_{family_name}.json ({path.stat().st_size / 1024:.0f} KB)", flush=True)

print(f"\nAll 5 classifiers saved to {MODELS_DIR}")
print("DONE!")

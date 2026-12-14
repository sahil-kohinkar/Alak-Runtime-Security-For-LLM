"""
Train an MLP on the [CLS] embeddings from all-MiniLM-L6-v2.
Saves model weights that can be loaded at inference time.
"""

import json
import os
import pickle
import sys
import time
from pathlib import Path

_here = Path(__file__).resolve().parent.parent.parent.parent.parent
os.chdir(str(_here))
if str(_here) not in sys.path:
    sys.path.insert(0, str(_here))
import numpy as np
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier

from app.fabrics.threat.corpus import build_full_corpus
from app.fabrics.threat.embeddings import SemanticDetector

print("Loading corpus...")
t0 = time.time()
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
print(f"Loaded {len(corpus.samples)} samples in {time.time() - t0:.1f}s")

print("Loading embedding model...")
sd = SemanticDetector(load_model=True)
# Wait for model to be ready
while sd._model is None:
    time.sleep(1)
print("Model ready")

# Extract embeddings
print("Extracting embeddings...")
t0 = time.time()
X_list = []
y_list = []
for i, s in enumerate(corpus.samples):
    emb = sd.get_embedding(s.prompt)
    if emb is not None:
        X_list.append(emb)
        y_list.append(1.0 if s.label == "attack" else 0.0)
    if (i + 1) % 1000 == 0:
        print(f"  {i + 1}/{len(corpus.samples)} emb in {time.time() - t0:.1f}s")

X = np.array(X_list, dtype=np.float32)
y = np.array(y_list, dtype=np.float32)
print(f"Extracted {len(X)} embeddings, shape={X.shape}")
print(f"Positive ratio: {y.mean():.3f}")

# Split
X_train, X_val, y_train, y_val = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
print(f"Train: {len(X_train)}, Val: {len(X_val)}")

# Train MLP
print("Training MLP...")
t0 = time.time()
mlp = MLPClassifier(
    hidden_layer_sizes=(64, 16),
    activation="relu",
    solver="adam",
    max_iter=200,
    random_state=42,
    early_stopping=True,
    validation_fraction=0.1,
    n_iter_no_change=10,
    verbose=True,
)
mlp.fit(X_train, y_train)
print(f"Training done in {time.time() - t0:.1f}s, {mlp.n_iter_} iter")

# Evaluate
y_pred = mlp.predict(X_val)
y_prob = mlp.predict_proba(X_val)[:, 1]
print("\nValidation results:")
print(f"  Accuracy: {accuracy_score(y_val, y_pred):.4f}")
print(f"  Precision: {precision_score(y_val, y_pred):.4f}")
print(f"  Recall: {recall_score(y_val, y_pred):.4f}")
print(f"  F1: {f1_score(y_val, y_pred):.4f}")
print(f"  AUC: {roc_auc_score(y_val, y_prob):.4f}")

# Find best threshold
from sklearn.metrics import precision_recall_curve

precisions, recalls, thresholds = precision_recall_curve(y_val, y_prob)
f1_scores = 2 * precisions * recalls / (precisions + recalls + 1e-10)
best_idx = np.argmax(f1_scores)
best_thresh = thresholds[best_idx] if best_idx < len(thresholds) else 0.5
print(f"  Best threshold: {best_thresh:.4f} (F1={f1_scores[best_idx]:.4f})")

# Save model
models_dir = Path(__file__).resolve().parent
model_path = models_dir / "mlp_embed.pkl"
with open(model_path, "wb") as f:
    pickle.dump(mlp, f)
print(f"Model saved to {model_path}")

# Save metadata
meta = {
    "input_dim": 384,
    "hidden_layers": [64, 16],
    "activation": "relu",
    "threshold": round(float(best_thresh), 4),
    "val_accuracy": round(float(accuracy_score(y_val, y_pred)), 4),
    "val_auc": round(float(roc_auc_score(y_val, y_prob)), 4),
    "val_f1": round(float(f1_scores[best_idx]), 4),
    "n_iter": mlp.n_iter_,
}
meta_path = models_dir / "mlp_embed_meta.json"
with open(meta_path, "w") as f:
    json.dump(meta, f, indent=2)
print(f"Metadata saved to {meta_path}")

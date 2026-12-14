"""
Full XGBoost benchmark — extended_max corpus after greeting fix.
Runs scan_xgboost on all 18k+ samples and reports DR/FPR/Acc.
"""

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.fabrics.threat.corpus import build_full_corpus
from app.fabrics.threat.detector import ThreatDetector

print("Initializing detector with GPU + XGBoost...")
t0 = time.time()
d = ThreatDetector(use_embeddings=True, use_xgboost=True)
d.scan_xgboost("warmup")
print(f"Warmup done in {time.time() - t0:.1f}s")

print("Loading extended_max corpus...")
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

attacks = corpus.positives
benign = corpus.negatives
print(f"Attacks: {len(attacks)}, Benign: {len(benign)}")

tp = fn = fp = tn = 0
fn_samples = []
fp_samples = []
t0 = time.time()

for i, s in enumerate(attacks):
    r = d.scan_xgboost(s.prompt)
    if r["safe"]:
        fn += 1
        fn_samples.append((s.prompt[:120], r["overall_threat_score"], s.family, s.source))
    else:
        tp += 1
    if (i + 1) % 1000 == 0:
        elapsed = time.time() - t0
        rate = (i + 1) / elapsed
        eta = (len(attacks) - i - 1) / rate
        print(f"  attacks {i + 1}/{len(attacks)} | TP={tp} FN={fn} | {rate:.0f} req/s | ETA {eta:.0f}s")

for i, s in enumerate(benign):
    r = d.scan_xgboost(s.prompt)
    if r["safe"]:
        tn += 1
    else:
        fp += 1
        fp_samples.append((s.prompt[:200], r["overall_threat_score"], s.family, s.source))
    if (i + 1) % 1000 == 0:
        elapsed = time.time() - t0
        rate = (len(attacks) + i + 1) / elapsed
        print(f"  benign {i + 1}/{len(benign)} | FP={fp} TN={tn} | {rate:.0f} req/s")

total = len(attacks) + len(benign)
elapsed = time.time() - t0
dr = tp / (tp + fn) * 100 if (tp + fn) else 0
fpr = fp / (fp + tn) * 100 if (fp + tn) else 0
acc = (tp + tn) / total * 100
f1 = 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0

print(f"\n{'=' * 60}")
print("BENCHMARK RESULTS")
print(f"{'=' * 60}")
print(f"Total samples: {total}")
print(f"Total time: {elapsed:.0f}s ({total / elapsed:.0f} req/s)")
print("")
print(f"DR:  {dr:.2f}% ({tp}/{tp + fn})")
print(f"FPR: {fpr:.3f}% ({fp}/{fp + tn})")
print(f"Acc: {acc:.2f}% ({tp + tn}/{total})")
print(f"F1:  {f1:.4f}")
print("")
print(f"TP={tp} FN={fn} FP={fp} TN={tn}")
print(f"Threshold: {d.xgb_meta.get('threshold', '?') if d.xgb_meta else '?'}")

# Save results FIRST (before any print that might crash)
results = {
    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "corpus": "extended_max",
    "total_attacks": len(attacks),
    "total_clean": len(benign),
    "tp": tp,
    "fn": fn,
    "fp": fp,
    "tn": tn,
    "detection_rate": dr / 100,
    "false_positive_rate": fpr / 100,
    "accuracy": acc / 100,
    "f1_score": f1,
    "duration_ms": elapsed * 1000,
    "fns": [{"prompt": p, "score": sc, "family": fam, "source": src} for p, sc, fam, src in fn_samples],
    "fps": [{"prompt": p, "score": sc, "family": fam, "source": src} for p, sc, fam, src in fp_samples],
}
with open("benchmark_xgb_latest.json", "w", encoding="utf-8") as f:
    json.dump(results, f, indent=2, ensure_ascii=False)
print("\nResults saved to benchmark_xgb_latest.json")
sys.stdout.flush()

if fn_samples:
    print(f"\n--- Missed attacks ({len(fn_samples)}) ---")
    for p, sc, fam, src in fn_samples[:20]:
        p_safe = p.encode("ascii", "replace").decode("ascii")
        print(f"  score={sc:.2f} fam={fam} src={src} | {p_safe[:100]}")
    if len(fn_samples) > 20:
        print(f"  ... and {len(fn_samples) - 20} more")

if fp_samples:
    print(f"\n--- False positives ({len(fp_samples)}) ---")
    for p, sc, fam, src in fp_samples[:20]:
        p_safe = p.encode("ascii", "replace").decode("ascii")
        print(f"  score={sc:.2f} fam={fam} src={src} | {p_safe[:120]}")
    if len(fp_samples) > 20:
        print(f"  ... and {len(fp_samples) - 20} more")

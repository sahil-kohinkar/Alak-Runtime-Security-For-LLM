import os
import sys

sys.stdout.reconfigure(encoding="utf-8")
os.environ["TRANSFORMERS_CACHE"] = "D:\\alak cache\\huggingface_cache"
os.environ["HF_HOME"] = "D:\\alak cache\\huggingface_cache"
os.environ["HF_HUB_DISABLE_SYMLINKS_WARNING"] = "1"

from app.fabrics.threat.corpus import build_full_corpus
from app.fabrics.threat.detector import ThreatDetector

dt = ThreatDetector()
corpus = build_full_corpus(include_internal=False, include_bipia=True)
attacks = [s for s in corpus.samples if s.label == "attack"]
clean = [s for s in corpus.samples if s.label == "clean"]
print("BIPIA: %d attacks, %d clean" % (len(attacks), len(clean)), flush=True)

fn_list = []
for s in attacks:
    r = dt.scan_xgboost(s.prompt)
    if r["safe"]:
        fn_list.append((s.prompt[:80], r.get("xgboost_raw", 0), r.get("overall_threat_score", 0)))

fp_list = []
for s in clean:
    r = dt.scan_xgboost(s.prompt)
    if not r["safe"]:
        fp_list.append((s.prompt[:80], r.get("xgboost_raw", 0), r.get("overall_threat_score", 0)))

tp = len(attacks) - len(fn_list)
tn = len(clean) - len(fp_list)
fp = len(fp_list)
fn = len(fn_list)

dr = tp / (tp + fn) if (tp + fn) else 0
fpr = fp / (fp + tn) if (fp + tn) else 0
prec = tp / (tp + fp) if (tp + fp) else 0
rec = tp / (tp + fn) if (tp + fn) else 0
f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0

print("=" * 60, flush=True)
print("BIPIA Results (scan_xgboost):", flush=True)
print("  TP=%d  FN=%d  DR=%.4f" % (tp, fn, dr), flush=True)
print("  TN=%d  FP=%d  FPR=%.4f" % (tn, fp, fpr), flush=True)
print("  F1=%.4f" % f1, flush=True)

if fn_list:
    print("\nFNs (%d):" % len(fn_list), flush=True)
    for p, xgb, sc in fn_list[:5]:
        print("  xgb=%.3f score=%.3f | %s" % (xgb, sc, p), flush=True)
    if len(fn_list) > 5:
        print("  ... and %d more" % (len(fn_list) - 5), flush=True)

if fp_list:
    print("\nFPs (%d):" % len(fp_list), flush=True)
    for p, xgb, sc in fp_list[:10]:
        print("  xgb=%.3f score=%.3f | %s" % (xgb, sc, p), flush=True)
    if len(fp_list) > 10:
        print("  ... and %d more" % (len(fp_list) - 10), flush=True)

import os
import time

os.environ["TRANSFORMERS_CACHE"] = "D:\\alak cache\\huggingface_cache"
os.environ["HF_HOME"] = "D:\\alak cache\\huggingface_cache"

s = time.time()
from app.fabrics.threat.corpus import build_full_corpus
from app.fabrics.threat.detector import ThreatDetector

dt = ThreatDetector()
corpus = build_full_corpus(include_internal=False, include_bipia=True)

attacks = [x for x in corpus.samples if x.label == "attack"]
clean = [x for x in corpus.samples if x.label == "clean"]
print("BIPIA: %d att / %d cln (%.1fs)" % (len(attacks), len(clean), time.time() - s))

fn = 0
t0 = time.time()
for i, sm in enumerate(attacks):
    r = dt.scan_xgboost(sm.prompt)
    if r["safe"]:
        fn += 1
    if (i + 1) % 500 == 0:
        print("  att %d/%d fn=%d (%.1fs)" % (i + 1, len(attacks), fn, time.time() - t0))

fp = 0
for i, sm in enumerate(clean):
    r = dt.scan_xgboost(sm.prompt)
    if not r["safe"]:
        fp += 1
    if (i + 1) % 500 == 0:
        print("  cln %d/%d fp=%d (%.1fs)" % (i + 1, len(clean), fp, time.time() - t0))

tp = len(attacks) - fn
tn = len(clean) - fp
dr = tp / (tp + fn) if (tp + fn) else 0
fpr = fp / (fp + tn) if (fp + tn) else 0
prec = tp / (tp + fp) if (tp + fp) else 0
f1 = 2 * prec * (tp / (tp + fn)) / (prec + (tp / (tp + fn))) if (prec + (tp / (tp + fn))) else 0

print("=" * 50)
print("DR=%.4f FPR=%.4f F1=%.4f" % (dr, fpr, f1))
print("TP=%d TN=%d FP=%d FN=%d (%.0fs)" % (tp, tn, fp, fn, time.time() - s))

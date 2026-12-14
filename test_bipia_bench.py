import os
import time

os.environ["TRANSFORMERS_CACHE"] = "D:\\alak cache\\huggingface_cache"
os.environ["HF_HOME"] = "D:\\alak cache\\huggingface_cache"
os.environ["HF_HUB_DISABLE_SYMLINKS_WARNING"] = "1"

from app.fabrics.threat.corpus import build_full_corpus
from app.fabrics.threat.detector import ThreatDetector

dt = ThreatDetector()

# Build only BIPIA corpus
corpus = build_full_corpus(
    include_internal=False,
    include_harmbench=False,
    include_verazuo=False,
    include_bipia=True,
)

attacks = [s for s in corpus.samples if s.label == "attack"]
clean = [s for s in corpus.samples if s.label == "clean"]

print("BIPIA corpus: %d attacks, %d clean" % (len(attacks), len(clean)))

tp = fp = tn = fn = 0
results = []

start = time.time()
for i, s in enumerate(attacks):
    r = dt.scan_xgboost(s.prompt)
    safe = r["safe"]
    if not safe:
        tp += 1
    else:
        fn += 1
        results.append(("FN", s.prompt[:60]))
    if (i + 1) % 50 == 0:
        print("  attacks %d/%d..." % (i + 1, len(attacks)))

for s in clean:
    r = dt.scan_xgboost(s.prompt)
    safe = r["safe"]
    if safe:
        tn += 1
    else:
        fp += 1
        results.append(("FP", s.prompt[:60]))

elapsed = time.time() - start

total = tp + tn + fp + fn
dr = tp / (tp + fn) if (tp + fn) > 0 else 0
fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
prec = tp / (tp + fp) if (tp + fp) > 0 else 0
rec = tp / (tp + fn) if (tp + fn) > 0 else 0
f1 = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0

print()
print("=" * 60)
print("BIPIA-only benchmark (scan_xgboost)")
print("=" * 60)
print("Total samples: %d" % total)
print("Attacks: %d | Clean: %d" % (len(attacks), len(clean)))
print("TP: %d | TN: %d | FP: %d | FN: %d" % (tp, tn, fp, fn))
print("Detection Rate: %.4f" % dr)
print("False Positive Rate: %.4f" % fpr)
print("Precision: %.4f" % prec)
print("Recall: %.4f" % rec)
print("F1 Score: %.4f" % f1)
print("Time: %.1fs (%.2fs/sample)" % (elapsed, elapsed / total if total else 0))

if results:
    print()
    print("Remaining errors:")
    for t, p in results:
        print("  %s: %s" % (t, p))

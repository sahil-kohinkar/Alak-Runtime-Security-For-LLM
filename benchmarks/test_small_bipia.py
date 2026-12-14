import os
import sys
import time

sys.stdout.reconfigure(encoding="utf-8")
os.environ["TRANSFORMERS_CACHE"] = "D:\\alak cache\\huggingface_cache"
os.environ["HF_HOME"] = "D:\\alak cache\\huggingface_cache"
os.environ["HF_HUB_DISABLE_SYMLINKS_WARNING"] = "1"

start = time.time()
print("Importing...", flush=True)
from app.fabrics.threat.corpus import build_full_corpus
from app.fabrics.threat.detector import ThreatDetector

print("Import done: %.1fs" % (time.time() - start), flush=True)

print("Creating detector...", flush=True)
dt = ThreatDetector()
print("Detector created: %.1fs" % (time.time() - start), flush=True)

print("Building BIPIA corpus...", flush=True)
corpus = build_full_corpus(include_internal=False, include_bipia=True)
attacks = [s for s in corpus.samples if s.label == "attack"]
print("Corpus: %d attacks" % len(attacks), flush=True)

# Test first 100 only
tp = fn = 0
for i in range(min(100, len(attacks))):
    s = attacks[i]
    try:
        r = dt.scan_xgboost(s.prompt)
        if not r["safe"]:
            tp += 1
        else:
            fn += 1
    except Exception as e:
        print("ERROR at %d: %s" % (i, e), flush=True)
    if (i + 1) % 20 == 0:
        print("  %d/%d complete (%.1fs)" % (i + 1, min(100, len(attacks)), time.time() - start), flush=True)

elapsed = time.time() - start
print("=" * 40, flush=True)
print("First 100 BIPIA attacks:", flush=True)
print("  TP: %d | FN: %d | DR: %.4f" % (tp, fn, tp / (tp + fn) if (tp + fn) > 0 else 0), flush=True)
print("  Time: %.1fs (%.2fs/sample)" % (elapsed, elapsed / 100), flush=True)

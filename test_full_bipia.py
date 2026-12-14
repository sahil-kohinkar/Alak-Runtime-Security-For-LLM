import os
import sys
import time

sys.stdout.reconfigure(encoding="utf-8")
os.environ["TRANSFORMERS_CACHE"] = "D:\\alak cache\\huggingface_cache"
os.environ["HF_HOME"] = "D:\\alak cache\\huggingface_cache"
os.environ["HF_HUB_DISABLE_SYMLINKS_WARNING"] = "1"

start = time.time()
from app.fabrics.threat.corpus import build_full_corpus
from app.fabrics.threat.detector import ThreatDetector

dt = ThreatDetector()
corpus = build_full_corpus(include_internal=False, include_bipia=True)
attacks = [s for s in corpus.samples if s.label == "attack"]
print("BIPIA corpus: %d attacks" % len(attacks), flush=True)

fns = []
for i, s in enumerate(attacks):
    r = dt.scan_xgboost(s.prompt)
    if r["safe"]:
        fns.append((s.prompt[:100], r.get("xgboost_raw", 0), r.get("mlp_prob", 0), r.get("overall_threat_score")))
    if (i + 1) % 500 == 0:
        print("  %d/%d (%.1fs) FNs so far: %d" % (i + 1, len(attacks), time.time() - start, len(fns)), flush=True)

elapsed = time.time() - start
print("=" * 60, flush=True)
print(
    "BIPIA attacks: %d | FN: %d | DR: %.4f" % (len(attacks), len(fns), (len(attacks) - len(fns)) / len(attacks)),
    flush=True,
)
print("Time: %.1fs" % elapsed, flush=True)
print("FNs:", flush=True)
for p, xgb, mlp, sc in fns:
    print("  xgb=%.3f mlp=%.3f score=%.3f | %s" % (xgb, mlp, sc, p[:80]), flush=True)

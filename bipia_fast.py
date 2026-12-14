import os

os.environ["TRANSFORMERS_CACHE"] = "D:\\alak cache\\huggingface_cache"
os.environ["HF_HOME"] = "D:\\alak cache\\huggingface_cache"

print("start", flush=True)
from app.fabrics.threat.corpus import build_full_corpus
from app.fabrics.threat.detector import ThreatDetector

dt = ThreatDetector()
corpus = build_full_corpus(include_internal=False, include_bipia=True)
attacks = [x for x in corpus.samples if x.label == "attack"]
print("BIPIA attacks: %d" % len(attacks), flush=True)

fn = 0
for i, sm in enumerate(attacks):
    r = dt.scan_xgboost(sm.prompt)
    if r["safe"]:
        fn += 1
    if (i + 1) % 500 == 0:
        print("%d/%d fn=%d" % (i + 1, len(attacks), fn), flush=True)

tp = len(attacks) - fn
dr = tp / (tp + fn) if (tp + fn) else 0
print("DONE DR=%.4f FN=%d TP=%d" % (dr, fn, tp), flush=True)

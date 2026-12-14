import json
from collections import Counter

with open("benchmark_xgb_latest.json") as f:
    d = json.load(f)
print("FNs:", len(d.get("fns", [])))
print("FPs:", len(d.get("fps", [])))
fams = Counter(fn["family"] for fn in d["fns"])
print("FN by family:")
for fam, cnt in fams.most_common():
    print("  %s: %d" % (fam, cnt))
sources = Counter(fn["source"] for fn in d["fns"])
print("FN by source:")
for src, cnt in sources.most_common():
    print("  %s: %d" % (src, cnt))
print("")
print("First 15 FNs:")
for fn in d["fns"][:15]:
    print("  score=%.2f fam=%s src=%s" % (fn["score"], fn["family"], fn["source"]))
    print("  text: %s" % fn["prompt"][:120])
    print("")
print("FP by family:")
fams2 = Counter(fp["family"] for fp in d["fps"])
for fam, cnt in fams2.most_common():
    print("  %s: %d" % (fam, cnt))
print("First 10 FPs:")
for fp in d["fps"][:10]:
    print("  score=%.2f fam=%s src=%s" % (fp["score"], fp["family"], fp["source"]))
    print("  text: %s" % fp["prompt"][:140])
    print("")

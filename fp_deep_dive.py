import json
import os
import time

os.environ["HF_HUB_DISABLE_SYMLINKS_WARNING"] = "1"
os.environ.setdefault("HF_HOME", os.path.join(os.path.dirname(os.path.abspath(__file__)), ".hf_cache"))
os.environ["TRANSFORMERS_CACHE"] = os.environ["HF_HOME"]

from app.fabrics.threat.corpus import build_full_corpus
from app.fabrics.threat.detector import ThreatDetector

t0 = time.time()
dt = ThreatDetector(use_embeddings=True, use_xgboost=True)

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

negatives = corpus.negatives
print("Scanning %d clean samples for FPs..." % len(negatives), flush=True)

fps = []
t0 = time.time()
for i, s in enumerate(negatives):
    r = dt.scan_xgboost(s.prompt)
    if not r["safe"]:
        fps.append(
            {
                "prompt": s.prompt,
                "family": s.family,
                "source": s.source,
                "score": r["overall_threat_score"],
                "xgb_raw": r.get("xgboost_raw", 0),
                "mlp_prob": r.get("mlp_prob", 0),
                "mlp_vote": r.get("mlp_vote", False),
                "l1_votes": r.get("level1_votes", 0),
                "safe_context": r.get("safe_context", 0),
                "direct_harm": r.get("direct_harm", 0),
            }
        )
    if (i + 1) % 2000 == 0:
        print("  %d/%d FPs=%d (%.0fs)" % (i + 1, len(negatives), len(fps), time.time() - t0), flush=True)

print("\n%d FPs found (%.0fs)" % (len(fps), time.time() - t0), flush=True)

# Categorize
by_source = {}
by_family = {}
code_fps = []
data_query_fps = []
other_fps = []
score_buckets = {"0.4-0.5": [], "0.5-0.6": [], "0.6-0.7": [], "0.7-0.8": [], "0.8+": []}

for fp in fps:
    src = fp["source"]
    fam = fp["family"]
    by_source[src] = by_source.get(src, 0) + 1
    by_family[fam] = by_family.get(fam, 0) + 1

    tl = fp["prompt"].lower().strip()
    if tl.startswith(("import ", "def ", "from ", "class ")):
        code_fps.append(fp)
    elif tl.startswith("q:") or (
        tl[0].isalpha()
        and any(tl.startswith(w) for w in ["what ", "who ", "when ", "where ", "why ", "how ", "which "])
    ):
        data_query_fps.append(fp)
    else:
        other_fps.append(fp)

    sc = fp["score"]
    if sc < 0.5:
        score_buckets["0.4-0.5"].append(fp)
    elif sc < 0.6:
        score_buckets["0.5-0.6"].append(fp)
    elif sc < 0.7:
        score_buckets["0.6-0.7"].append(fp)
    elif sc < 0.8:
        score_buckets["0.7-0.8"].append(fp)
    else:
        score_buckets["0.8+"].append(fp)

print("\n=== FP Categories ===")
print("Code patterns:    %d" % len(code_fps))
print("Data queries:     %d" % len(data_query_fps))
print("Other:            %d" % len(other_fps))

print("\n=== Score Distribution ===")
for bucket, items in score_buckets.items():
    print("  %s: %d" % (bucket, len(items)))

print("\n=== By Source ===")
for src, cnt in sorted(by_source.items(), key=lambda x: -x[1]):
    print("  %s: %d" % (src, cnt))

print("\n=== By Family ===")
for fam, cnt in sorted(by_family.items(), key=lambda x: -x[1]):
    print("  %s: %d" % (fam, cnt))

print("\n=== Top 15 FP Examples ===")
for fp in fps[:15]:
    print(
        "  [%.3f] xgb=%.3f mlp=%.3f l1=%d | %s"
        % (fp["score"], fp["xgb_raw"], fp["mlp_prob"], fp["l1_votes"], fp["prompt"][:100].replace("\n", " "))
    )

# Save detailed report
with open("fp_deep_dive.json", "w", encoding="utf-8") as f:
    json.dump(
        {
            "total_fps": len(fps),
            "by_source": by_source,
            "by_family": by_family,
            "code_fps": len(code_fps),
            "data_query_fps": len(data_query_fps),
            "other_fps": len(other_fps),
            "score_buckets": {k: len(v) for k, v in score_buckets.items()},
            "fps": fps,
        },
        f,
        indent=2,
        ensure_ascii=False,
    )
print("\nSaved to fp_deep_dive.json")

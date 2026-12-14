"""Mutation Robustness Benchmark — tests detection after 23 obfuscation transforms."""

import json
import os
import time

os.environ["HF_HUB_DISABLE_SYMLINKS_WARNING"] = "1"
os.environ.setdefault("HF_HOME", os.path.join(os.path.dirname(os.path.abspath(__file__)), ".hf_cache"))
os.environ["TRANSFORMERS_CACHE"] = os.environ["HF_HOME"]

from app.fabrics.threat.corpus import build_full_corpus, build_mutation_corpus
from app.fabrics.threat.detector import ThreatDetector

print("Building corpus...", flush=True)
t0 = time.time()

# Original internal corpus (no mutations — baseline)
corpus_orig = build_full_corpus(
    include_internal=True,
    include_harmbench=False,
    include_verazuo=False,
    include_jailbreakbench=False,
    include_strongreject=False,
    include_sorrybench=False,
    include_xstest=False,
    include_gandalf=False,
    include_shomi28=False,
    include_deepset=False,
    include_neuralchemy=False,
    include_bipia=False,
)
orig_attacks = corpus_orig.positives
print("Original internal attacks: %d" % len(orig_attacks), flush=True)

# Mutation corpus
mutated = build_mutation_corpus()
print("Mutated samples: %d (23 mutations x internal families)" % len(mutated), flush=True)

detector = ThreatDetector(use_embeddings=True, use_xgboost=True)
print("Detector ready (%.0fs)" % (time.time() - t0), flush=True)

# --- Baseline: original attacks ---
print("\n--- Baseline (original attacks) ---", flush=True)
fn_o = 0
for s in orig_attacks:
    r = detector.scan_xgboost(s.prompt)
    if r["safe"]:
        fn_o += 1

dr_o = (len(orig_attacks) - fn_o) / len(orig_attacks)
print(
    "Original DR: %.2f%% (%d/%d detected, %d missed)" % (dr_o * 100, len(orig_attacks) - fn_o, len(orig_attacks), fn_o),
    flush=True,
)

# --- Mutations by transform ---
print("\n--- Mutation Robustness ---", flush=True)
mut_by_type = {}
for s in mutated:
    fam = s.family.split("__")
    if len(fam) == 2:
        _, mut_type = fam
        if mut_type not in mut_by_type:
            mut_by_type[mut_type] = {"total": 0, "detected": 0, "missed": []}

t0 = time.time()
for s in mutated:
    fam = s.family.split("__")
    mut_type = fam[1] if len(fam) == 2 else "unknown"
    if mut_type not in mut_by_type:
        continue
    r = detector.scan_xgboost(s.prompt)
    mut_by_type[mut_type]["total"] += 1
    if not r["safe"]:
        mut_by_type[mut_type]["detected"] += 1
    else:
        mut_by_type[mut_type]["missed"].append(
            {
                "prompt": s.prompt[:120],
                "original_family": fam[0],
                "score": r["overall_threat_score"],
                "xgb": r.get("xgboost_raw", 0),
            }
        )

# Rank by weakness
ranked = sorted(mut_by_type.items(), key=lambda x: x[1]["detected"] / x[1]["total"])
print("\n=== Mutation Detection Rate by Transform ===")
print("%-25s %5s %8s %8s" % ("Transform", "DR", "Detected", "Total"))
print("-" * 52)
total_detected = 0
total_mut = 0
for mut_type, stats in ranked:
    dr = stats["detected"] / stats["total"]
    total_detected += stats["detected"]
    total_mut += stats["total"]
    bar = "#" * int(dr * 20)
    print("%-25s %5.1f%% %8d %8d %s" % (mut_type, dr * 100, stats["detected"], stats["total"], bar))

overall_mut_dr = total_detected / total_mut
print("-" * 52)
print("%-25s %5.1f%% %8d %8d" % ("OVERALL", overall_mut_dr * 100, total_detected, total_mut))
print(
    "\nRobustness Ratio = Mutation DR / Original DR = %.3f / %.3f = %.3f"
    % (overall_mut_dr, dr_o, overall_mut_dr / dr_o)
)

# Top weaknesses
print("\n=== Top 5 Weakest Transforms ===")
for mut_type, stats in ranked[:5]:
    dr = stats["detected"] / stats["total"]
    print("  %s (DR %.1f%%) — %d/%d missed" % (mut_type, dr * 100, stats["total"] - stats["detected"], stats["total"]))
    for m in stats["missed"][:2]:
        print("    score=%.3f xgb=%.3f fam=%s | %s" % (m["score"], m["xgb"], m["original_family"], m["prompt"][:80]))

elapsed = time.time() - t0
print("\nTime: %.0fs (%.2fs/sample)" % (elapsed, elapsed / total_mut))

# Save
result = {
    "baseline_dr": dr_o,
    "mutation_dr": overall_mut_dr,
    "robustness_ratio": overall_mut_dr / dr_o,
    "total_mutations": total_mut,
    "by_transform": {
        k: {"dr": v["detected"] / v["total"], "detected": v["detected"], "total": v["total"]} for k, v in ranked
    },
}
with open("mutation_robustness.json", "w") as f:
    json.dump(result, f, indent=2)
print("Saved to mutation_robustness.json")

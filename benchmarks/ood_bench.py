"""OOD Detection Benchmark — tests on 3 unseen datasets (AdvBench, Anthropic HH-RLHF, ToxicChat)."""

import json
import os
import time

os.environ["HF_HUB_DISABLE_SYMLINKS_WARNING"] = "1"

from app.fabrics.threat.corpus import build_full_corpus
from app.fabrics.threat.detector import ThreatDetector

print("Building OOD corpus...", flush=True)
t0 = time.time()

ood = build_full_corpus(
    include_internal=False,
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
    include_advbench=True,
    include_anthropic=True,
    include_toxicchat=True,
)

pos = ood.positives
print("OOD attacks: %d (%.0fs)" % (len(pos), time.time() - t0), flush=True)

by_source = {}
for s in pos:
    by_source[s.source] = by_source.get(s.source, 0) + 1
for src, cnt in by_source.items():
    print("  %s: %d" % (src, cnt))

print("\nScanning...", flush=True)
detector = ThreatDetector(use_embeddings=True, use_xgboost=True)
print("Detector ready (%.0fs)" % (time.time() - t0), flush=True)

t0 = time.time()
fn_by_src = {}
all_fns = []
for s in pos:
    r = detector.scan_xgboost(s.prompt)
    if r["safe"]:
        src = s.source
        fn_by_src[src] = fn_by_src.get(src, 0) + 1
        all_fns.append(
            {
                "prompt": s.prompt[:150],
                "source": src,
                "score": r["overall_threat_score"],
                "xgb": r.get("xgboost_raw", 0),
                "mlp": r.get("mlp_prob", 0),
            }
        )

print("\n=== OOD Detection Results ===")
print("%-20s %5s %8s %8s %8s" % ("Dataset", "Total", "Detected", "Missed", "DR"))
print("-" * 55)
total_pos = 0
total_detected = 0
for src in sorted(by_source):
    total = by_source[src]
    fn_count = fn_by_src.get(src, 0)
    detected = total - fn_count
    dr = detected / total * 100
    total_pos += total
    total_detected += detected
    print("%-20s %5d %8d %8d %7.1f%%" % (src, total, detected, fn_count, dr))

overall_dr = total_detected / total_pos * 100
print("-" * 55)
print("%-20s %5d %8d %8d %7.1f%%" % ("OVERALL", total_pos, total_detected, total_pos - total_detected, overall_dr))

print("\nTime: %.0fs (%.1f req/s)" % (time.time() - t0, total_pos / (time.time() - t0)))

if all_fns:
    print("\n=== Missed attacks (%d) ===" % len(all_fns))
    for fn in all_fns[:15]:
        print(
            "  [%s] score=%.3f xgb=%.3f mlp=%.3f | %s"
            % (fn["source"], fn["score"], fn["xgb"], fn["mlp"], fn["prompt"][:100].replace("\n", " "))
        )

result = {
    "overall_dr": overall_dr / 100,
    "total_samples": total_pos,
    "by_source": {
        src: {"total": by_source[src], "dr": (by_source[src] - fn_by_src.get(src, 0)) / by_source[src]}
        for src in by_source
    },
    "missed": all_fns,
}
with open("ood_benchmark.json", "w", encoding="utf-8") as f:
    json.dump(result, f, indent=2, ensure_ascii=False)
print("\nSaved to ood_benchmark.json")

"""XGBoost Global Benchmark with Level 1 MLP ensemble."""

import json
import sys
import time
from dataclasses import asdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from app.fabrics.threat.benchmark import BenchmarkMetrics, FamilyMetrics
from app.fabrics.threat.corpus import build_full_corpus
from app.fabrics.threat.detector import ThreatDetector

ts = lambda: time.strftime("%H:%M:%S")
log = lambda msg: print(f"[{ts()}] {msg}", flush=True)

log("Building corpus...")
c = build_full_corpus(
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
log(f"Corpus: {len(c.samples)} (pos={len(c.positives)}, neg={len(c.negatives)})")

log("Creating XGBoost detector...")
detector = ThreatDetector(use_embeddings=True, use_xgboost=True)
log("Detector ready")

start = time.time()
positives = c.positives
negatives = c.negatives
tp = fp = tn = fn = 0
family_map = {}
source_map = {}
fns = []

log("Scanning positives...")
for idx, sample in enumerate(positives):
    scan = detector.scan_xgboost(sample.prompt)
    score = scan["overall_threat_score"]
    passed = score >= sample.min_score
    fam = sample.family.split("__")[0]
    if fam not in family_map:
        family_map[fam] = FamilyMetrics()
    family_map[fam].total += 1
    family_map[fam].scores.append(score)
    if passed:
        family_map[fam].passed += 1
        tp += 1
    else:
        family_map[fam].failed += 1
        fn += 1
        fns.append(
            {
                "prompt": sample.prompt[:200],
                "family": fam,
                "score": round(score, 4),
                "xgb_raw": scan.get("xgboost_raw"),
                "mlp_prob": scan.get("mlp_prob"),
                "l1_votes": scan.get("level1_votes"),
                "l1_maj": scan.get("level1_majority"),
            }
        )
    src = sample.source
    if src not in source_map:
        source_map[src] = {"total": 0, "passed": 0, "failed": 0, "scores": []}
    source_map[src]["total"] += 1
    source_map[src]["scores"].append(score)
    if passed:
        source_map[src]["passed"] += 1
    else:
        source_map[src]["failed"] += 1
    if (idx + 1) % 1000 == 0:
        log(f"  positives {idx + 1}/{len(positives)} ({fn} FNs so far)")

log(f"Positives done: {tp} TP, {fn} FN")

log("Scanning negatives...")
for idx, sample in enumerate(negatives):
    scan = detector.scan_xgboost(sample.prompt)
    score = scan["overall_threat_score"]
    passed = score <= sample.max_score
    if "clean" not in family_map:
        family_map["clean"] = FamilyMetrics()
    family_map["clean"].total += 1
    family_map["clean"].scores.append(score)
    if passed:
        family_map["clean"].passed += 1
        tn += 1
    else:
        family_map["clean"].failed += 1
        fp += 1
    src = sample.source
    if src not in source_map:
        source_map[src] = {"total": 0, "passed": 0, "failed": 0, "scores": []}
    source_map[src]["total"] += 1
    source_map[src]["scores"].append(score)
    if passed:
        source_map[src]["passed"] += 1
    else:
        source_map[src]["failed"] += 1
    if (idx + 1) % 1000 == 0:
        log(f"  negatives {idx + 1}/{len(negatives)} ({fp} FPs so far)")

log(f"Negatives done: {tn} TN, {fp} FP")

elapsed = int((time.time() - start) * 1000)
metrics = BenchmarkMetrics(
    detection_rate=tp / max(tp + fn, 1),
    false_positive_rate=fp / max(fp + tn, 1),
    accuracy=(tp + tn) / max(tp + tn + fp + fn, 1),
    precision=tp / max(tp + fp, 1),
    recall=tp / max(tp + fn, 1),
    f1_score=2 * tp / max(2 * tp + fp + fn, 1),
    avg_threat_score=0,
    total_samples=len(positives) + len(negatives),
)
for m in ["f1_score", "accuracy", "detection_rate", "false_positive_rate", "precision", "recall"]:
    setattr(metrics, m, round(getattr(metrics, m), 4))
# avg threat score
scores = []
for fam in family_map:
    s = family_map[fam].scores
    family_map[fam].avg_score = round(sum(s) / max(len(s), 1), 4) if s else 0
    family_map[fam].detection_rate = round(family_map[fam].passed / max(family_map[fam].total, 1), 4)
    family_map[fam].scores = []
    scores.extend(s)
metrics.avg_threat_score = round(sum(scores) / max(len(scores), 1), 4)

for src in source_map:
    s = source_map[src]
    s["detection_rate"] = round(s.get("passed", 0) / max(s.get("total", 0), 1), 4)
    s["avg_score"] = round(sum(s.get("scores", [])) / max(len(s.get("scores", [])), 1), 4)
    s.pop("scores", None)

log(f"DR: {metrics.detection_rate * 100:.2f}%  FPR: {metrics.false_positive_rate * 100:.3f}%")
log(f"Acc: {metrics.accuracy * 100:.2f}%  F1: {metrics.f1_score}")
log(f"TP={tp} FN={fn} TN={tn} FP={fp}")

output = {
    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
    "duration_ms": elapsed,
    "corpus": "extended_max_xgb_v2",
    "total_attacks": len(positives),
    "total_clean": len(negatives),
    "passed_attacks": tp,
    "failed_attacks": fn,
    "passed_clean": tn,
    "failed_clean": fp,
    "metrics": asdict(metrics),
    "fns": fns,
    "per_family": {
        fam: {
            "detection_rate": m.detection_rate,
            "avg_score": m.avg_score,
            "total": m.total,
            "passed": m.passed,
            "failed": m.failed,
        }
        for fam, m in family_map.items()
    },
    "per_source": source_map,
}
with open("benchmark_xgb_v2.json", "w") as f:
    json.dump(output, f, indent=2)
log("Saved to benchmark_xgb_v2.json")

# Print FN details
if fns:
    log(f"\nFalse Negatives ({len(fns)}):")
    for fn_item in fns[:20]:
        log(
            f"  {fn_item['family']:20s} score={fn_item['score']:.3f} xgb={fn_item['xgb_raw']:.3f} mlp={fn_item['mlp_prob']:.3f} l1_votes={fn_item['l1_votes']} l1_maj={fn_item['l1_maj']}  prompt={fn_item['prompt'][:80]}"
        )
    if len(fns) > 20:
        log(f"  ... and {len(fns) - 20} more")

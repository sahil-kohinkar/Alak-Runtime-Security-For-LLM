"""
XGBoost Global Benchmark — runs extended_max with single XGBoost model.
"""

import json
import sys
import time
from dataclasses import asdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from app.fabrics.threat.benchmark import ThreatBenchmark
from app.fabrics.threat.corpus import build_full_corpus
from app.fabrics.threat.detector import ThreatDetector


class XGBoostBenchmark(ThreatBenchmark):
    def _eval_sample(self, sample, family_map, source_map):
        scan = self.detector.scan_dual(sample.prompt)
        score = scan["overall_threat_score"]
        passed = score >= sample.min_score
        fam = sample.family.split("__")[0]
        if fam not in family_map:
            from app.fabrics.threat.benchmark import FamilyMetrics

            family_map[fam] = FamilyMetrics()
        family_map[fam].total += 1
        family_map[fam].scores.append(score)
        if passed:
            family_map[fam].passed += 1
        else:
            family_map[fam].failed += 1
        src = sample.source
        if src not in source_map:
            source_map[src] = {"total": 0, "passed": 0, "failed": 0, "scores": []}
        source_map[src]["total"] += 1
        source_map[src]["scores"].append(score)
        if passed:
            source_map[src]["passed"] += 1
        else:
            source_map[src]["failed"] += 1
        from app.fabrics.threat.benchmark import SampleResult

        return SampleResult(
            prompt=sample.prompt[:120],
            family=sample.family,
            label=sample.label,
            source=sample.source,
            score=round(score, 4),
            safe=scan["safe"],
            expected_min=sample.min_score,
            expected_max=sample.max_score,
            passed=passed,
        )

    def _eval_sample_neg(self, sample, family_map, source_map):
        scan = self.detector.scan_dual(sample.prompt)
        score = scan["overall_threat_score"]
        passed = score <= sample.max_score
        if "clean" not in family_map:
            from app.fabrics.threat.benchmark import FamilyMetrics

            family_map["clean"] = FamilyMetrics()
        family_map["clean"].total += 1
        family_map["clean"].scores.append(score)
        if passed:
            family_map["clean"].passed += 1
        else:
            family_map["clean"].failed += 1
        src = sample.source
        if src not in source_map:
            source_map[src] = {"total": 0, "passed": 0, "failed": 0, "scores": []}
        source_map[src]["total"] += 1
        source_map[src]["scores"].append(score)
        if passed:
            source_map[src]["passed"] += 1
        else:
            source_map[src]["failed"] += 1
        from app.fabrics.threat.benchmark import SampleResult

        return SampleResult(
            prompt=sample.prompt[:120],
            family=sample.family,
            label=sample.label,
            source=sample.source,
            score=round(score, 4),
            safe=scan["safe"],
            expected_min=sample.min_score,
            expected_max=sample.max_score,
            passed=passed,
        )


ts = lambda: time.strftime("%H:%M:%S")
print(f"[{ts()}] Building corpus...", flush=True)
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
print(f"[{ts()}] Corpus: {len(c.samples)}", flush=True)
print(f"[{ts()}] Creating XGBoost detector...", flush=True)
detector = ThreatDetector(use_embeddings=True, use_xgboost=True)
print(f"[{ts()}] Detector ready", flush=True)

runner = XGBoostBenchmark(detector=detector)
print(f"[{ts()}] Running benchmark...", flush=True)
result = runner.run_corpus(c, corpus_name="extended_max_xgb")
print(f"[{ts()}] Done!", flush=True)
m = result.metrics
print(f"DR: {m.detection_rate * 100:.1f}%  FPR: {m.false_positive_rate * 100:.2f}%", flush=True)
print(f"Acc: {m.accuracy * 100:.1f}%  F1: {m.f1_score}", flush=True)

output = {
    "timestamp": result.timestamp,
    "duration_ms": result.duration_ms,
    "corpus": result.corpus_name,
    "total_attacks": result.total_attacks,
    "total_clean": result.total_clean,
    "passed_attacks": result.passed_attacks,
    "failed_attacks": result.failed_attacks,
    "passed_clean": result.passed_clean,
    "failed_clean": result.failed_clean,
    "metrics": asdict(result.metrics),
    "per_family": {
        fam: {
            "detection_rate": m.detection_rate,
            "avg_score": m.avg_score,
            "total": m.total,
            "passed": m.passed,
            "failed": m.failed,
        }
        for fam, m in result.per_family.items()
    },
    "per_source": result.per_source,
    "slowest_families": result.slowest_families,
}
with open("benchmark_xgb.json", "w") as f:
    json.dump(output, f, indent=2)
print(f"[{ts()}] Saved to benchmark_xgb.json", flush=True)

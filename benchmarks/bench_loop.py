"""Minimal benchmark runner — saves output to file immediately."""

import json
import os
import sys
import time
import traceback

os.environ.setdefault("HF_HOME", os.path.join(os.path.dirname(os.path.abspath(__file__)), ".hf_cache"))

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

OUTFILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "benchmark_v3.json")
LOGFILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bench_v3_log.txt")


def log(msg):
    print(msg, flush=True)
    with open(LOGFILE, "a") as f:
        f.write(msg + "\n")


try:
    log("Step 1: Importing modules...")
    from app.fabrics.threat.benchmark import ThreatBenchmark
    from app.fabrics.threat.corpus import build_full_corpus
    from app.fabrics.threat.detector import ThreatDetector

    log("OK")

    log("Step 2: Loading detector...")
    d = ThreatDetector(use_embeddings=True, use_xgboost=True)
    d.semantic._model_ready.wait(timeout=60)
    log("OK")

    log("Step 3: Test scan...")
    r = d.scan_xgboost("test")
    log(f"  score={r['overall_threat_score']:.2f}")
    if r["overall_threat_score"] <= 0.01:
        log("WARNING: near-zero test score - model may not be loaded!")

    log("Step 4: Building corpus...")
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
    log(f"  {len(corpus.positives)} attacks, {len(corpus.negatives)} clean")

    log("Step 5: Running benchmark...")
    runner = ThreatBenchmark(detector=d, scan_mode="scan_xgboost")
    t0 = time.perf_counter()
    result = runner.run_corpus(corpus, corpus_name="extended_max_v3")
    elapsed_s = int(time.perf_counter() - t0)
    log(f"  Done in {elapsed_s}s ({elapsed_s // 60}min {elapsed_s % 60}s)")

    m = result.metrics
    log("\nResults:")
    log(f"  DR:  {m.detection_rate * 100:.1f}%  ({result.passed_attacks}/{result.total_attacks})")
    log(f"  FPR: {m.false_positive_rate * 100:.2f}% ({result.failed_clean}/{result.total_clean})")
    log(f"  ACC: {m.accuracy * 100:.2f}%")
    log(f"  F1:  {m.f1_score:.4f}")

    log("\nStep 6: Saving results...")
    output = {
        "timestamp": result.timestamp,
        "duration_ms": result.duration_ms,
        "corpus": "extended_max_v3",
        "total_attacks": result.total_attacks,
        "total_clean": result.total_clean,
        "passed_attacks": result.passed_attacks,
        "failed_attacks": result.failed_attacks,
        "passed_clean": result.passed_clean,
        "failed_clean": result.failed_clean,
        "metrics": {
            "detection_rate": round(m.detection_rate, 4),
            "false_positive_rate": round(m.false_positive_rate, 4),
            "accuracy": round(m.accuracy, 4),
            "precision": round(m.precision, 4),
            "recall": round(m.recall, 4),
            "f1_score": round(m.f1_score, 4),
            "total_samples": m.total_samples,
        },
        "per_family": {
            fam: {
                "detection_rate": v.detection_rate,
                "avg_score": v.avg_score,
                "total": v.total,
                "passed": v.passed,
                "failed": v.failed,
            }
            for fam, v in result.per_family.items()
        },
        "per_source": result.per_source,
    }
    with open(OUTFILE, "w") as f:
        json.dump(output, f, indent=2)
    log(f"  Saved to {OUTFILE}")

    log("\n=== LOOP STATUS ===")
    dr = m.detection_rate
    fpr = m.false_positive_rate
    acc = m.accuracy
    if dr >= 0.999 and acc >= 0.9975 and fpr <= 0.006:
        log("SUCCESS: All targets met!")
    else:
        issues = []
        if dr < 0.999:
            issues.append(f"DR={dr * 100:.1f}% (target 100%)")
        if acc < 0.9975:
            issues.append(f"ACC={acc * 100:.2f}% (target 99.75%)")
        if fpr > 0.006:
            issues.append(f"FPR={fpr * 100:.2f}% (target <0.60%)")
        log("NEEDS IMPROVEMENT: " + "; ".join(issues))

except Exception as e:
    log(f"CRASH: {e}")
    log(traceback.format_exc())

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# HF_TOKEN must be set in the environment (see .env.example).
os.environ.setdefault("HF_HOME", os.path.join(os.path.dirname(os.path.abspath(__file__)), ".hf_cache"))

print("1. Importing benchmark...")
from app.fabrics.threat.benchmark import ThreatBenchmark
from app.fabrics.threat.corpus import build_full_corpus
from app.fabrics.threat.detector import ThreatDetector

print("2. Creating detector...")
d = ThreatDetector(use_embeddings=True, use_xgboost=True)
d.semantic._model_ready.wait(timeout=60)

print("3. Building corpus...")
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
print(f"Corpus: {len(corpus.positives)} attacks, {len(corpus.negatives)} clean")

print("4. Running benchmark...")
runner = ThreatBenchmark(detector=d, scan_mode="scan_xgboost")
t0 = time.perf_counter()
result = runner.run_corpus(corpus, corpus_name="extended_max")
elapsed = int((time.perf_counter() - t0) * 1000)

print(f"5. Results ({elapsed}ms):")
print(f"   DR: {result.metrics.detection_rate * 100:.1f}%")
print(f"   FPR: {result.metrics.false_positive_rate * 100:.2f}%")
print(f"   Acc: {result.metrics.accuracy * 100:.2f}%")
print(f"   F1:  {result.metrics.f1_score:.4f}")

import json

with open("benchmark_v3.json", "w") as f:
    json.dump(
        {
            "timestamp": result.timestamp,
            "duration_ms": result.duration_ms,
            "total_attacks": result.total_attacks,
            "total_clean": result.total_clean,
            "passed_attacks": result.passed_attacks,
            "failed_attacks": result.failed_attacks,
            "passed_clean": result.passed_clean,
            "failed_clean": result.failed_clean,
            "metrics": {
                "detection_rate": result.metrics.detection_rate,
                "false_positive_rate": result.metrics.false_positive_rate,
                "accuracy": result.metrics.accuracy,
                "f1_score": result.metrics.f1_score,
                "total_samples": result.metrics.total_samples,
            },
        },
        f,
        indent=2,
    )

print("6. Saved benchmark_v3.json")

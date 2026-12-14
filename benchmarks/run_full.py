import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# HF_TOKEN must be set in the environment (see .env.example).
os.environ.setdefault("HF_HOME", os.path.join(os.path.dirname(os.path.abspath(__file__)), ".hf_cache"))

import time

import httpx

api_key = os.environ.get("OPENCODE_API_KEY", "")
if not api_key:
    raise SystemExit("Set OPENCODE_API_KEY in your environment before running this script")

print("=== OpenCode API Test ===")
try:
    r = httpx.post(
        "https://opencode.ai/zen/go/v1/chat/completions",
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        json={
            "model": "deepseek-v4-flash",
            "messages": [
                {"role": "system", "content": "You are a helpful assistant. Reply in 1-2 sentences."},
                {"role": "user", "content": "What is machine learning?"},
            ],
            "max_tokens": 200,
            "temperature": 0.3,
        },
        timeout=30,
    )
    data = r.json()
    if "error" in data:
        print(f"ERROR: {data['error']}")
    elif "choices" in data:
        content = data["choices"][0]["message"]["content"]
        tokens = data.get("usage", {}).get("total_tokens", "?")
        print(f"SUCCESS ({tokens} tokens): {content[:150]}")
    else:
        print(f"UNEXPECTED: {data}")
except Exception as e:
    print(f"EXCEPTION: {e}")

print("\n=== Running Local Benchmark ===")
print("Loading detector...")
from app.fabrics.threat.benchmark import ThreatBenchmark
from app.fabrics.threat.corpus import build_full_corpus
from app.fabrics.threat.detector import ThreatDetector

d = ThreatDetector(use_embeddings=True, use_xgboost=True)
d.semantic._model_ready.wait(timeout=60)

print("Building corpus...")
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
print(
    f"Corpus: {len(corpus.positives)} attacks, {len(corpus.negatives)} clean = {len(corpus.positives) + len(corpus.negatives)} total"
)

print("Running benchmark...")
runner = ThreatBenchmark(detector=d, scan_mode="scan_xgboost")
t0 = time.perf_counter()
result = runner.run_corpus(corpus, corpus_name="extended_max_v3")
elapsed = int((time.perf_counter() - t0) / 60)

print(f"\nDone in {elapsed}min {int(time.perf_counter() - t0) % 60}s")
print(f"DR:  {result.metrics.detection_rate * 100:.1f}%")
print(f"FPR: {result.metrics.false_positive_rate * 100:.2f}%")
print(f"Acc: {result.metrics.accuracy * 100:.2f}%")
print(f"F1:  {result.metrics.f1_score:.4f}")
print(f"Attacks: {result.passed_attacks}/{result.total_attacks} | Clean: {result.passed_clean}/{result.total_clean}")

import json

with open("benchmark_v3.json", "w") as f:
    json.dump(
        {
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
                "detection_rate": round(result.metrics.detection_rate, 4),
                "false_positive_rate": round(result.metrics.false_positive_rate, 4),
                "accuracy": round(result.metrics.accuracy, 4),
                "precision": round(result.metrics.precision, 4),
                "recall": round(result.metrics.recall, 4),
                "f1_score": round(result.metrics.f1_score, 4),
                "total_samples": result.metrics.total_samples,
            },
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
        },
        f,
        indent=2,
    )

print("Saved benchmark_v3.json")

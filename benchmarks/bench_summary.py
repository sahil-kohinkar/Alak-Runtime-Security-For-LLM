import json

files = [
    "bench_latency.json",
    "bench_quorum.json",
    "bench_rishi.json",
    "bench_compare.json",
    "benchmark_xgb.json",
]
for f in files:
    path = f
    with open(path) as fh:
        data = json.load(fh)

    print(f"=== {f} ===")
    if "scan_xgboost" in data:
        for k, v in data.items():
            if isinstance(v, dict) and "p50" in v:
                print(f"  {k}: P50={v['p50']:.0f}ms P95={v['p95']:.0f}ms P99={v['p99']:.0f}ms")

    if "blocked" in data and "engine_votes" in data:
        print(f"  BLOCK={data['blocked']} REVIEW={data['review']} PASS={data['passed']}")
        for e, v in data["engine_votes"].items():
            t = sum(v.values())
            print(f"  {e}: BLOCK={v['BLOCK']}({v['BLOCK'] / t * 100:.0f}%) PASS={v['PASS']}")

    if "avg_netineti_eliminated" in data:
        print(f"  Avg Neti Neti eliminated: {data['avg_netineti_eliminated']}")
        print(f"  Nyaya traced: {data['nyaya_traced']}")
        print(f"  Samadhi: {data['samadhi_recommendations']}")

    if "scan_xgboost_blocked" in data and "scan_dual_blocked" in data:
        print(
            f"  scan_xgboost: {data['scan_xgboost_blocked']} | scan_dual: {data['scan_dual_blocked']} (+{data['improvement']})"
        )
        print(f"  FP dual: {data['false_positives_dual']}")

    if "metrics" in data:
        m = data["metrics"]
        print(f"  DR: {m['detection_rate'] * 100:.1f}%")
        print(f"  FPR: {m['false_positive_rate'] * 100:.2f}%")
        print(f"  Acc: {m['accuracy'] * 100:.1f}%")
        print(f"  F1: {m['f1_score']}")
        print(f"  FN: {data['failed_attacks']}  FP: {data['failed_clean']}")
        print(f"  Duration: {data['duration_ms'] / 1000:.0f}s")

    print()

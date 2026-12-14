import os

base = r"D:\Alak by Kohnex\alak-oracle"
skip_files = {
    "benchmark_xgb_v2.json",
    "benchmark_xgb.json",
    "benchmark_xgb_latest.json",
    "benchmark_swarm_full.json",
    "benchmark_swarm_v2.json",
    "benchmark_swarm_test.json",
    "benchmark_results.json",
    "benchmark_baseline.json",
    "benchmark_full.json",
    "fp_deep_dive.json",
    "ood_benchmark.json",
    "latency_benchmark.json",
    "mutation_robustness.json",
    "test_results_100.json",
    "alak.db",
    ".env",
    ".env.prod",
}

replacements = [
    ("Alak by Kohnex", "Alak by Kohnex"),
    ("Kohnex", "Kohnex"),
    ("kohnex.com", "kohnex.com"),
]

count = 0
for root, dirs, files in os.walk(base):
    dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git", ".pytest_cache", "node_modules", "venv", ".github")]
    for fname in files:
        if not fname.endswith(
            (".py", ".html", ".md", ".toml", ".txt", ".json", ".yaml", ".yml", ".sh", ".conf", ".env", ".css", ".js")
        ):
            continue
        if fname in skip_files:
            continue
        path = os.path.join(root, fname)
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            changed = False
            for old, new in replacements:
                if old in content:
                    content = content.replace(old, new)
                    changed = True
            if changed:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(content)
                count += 1
                print(f"OK: {path}")
        except Exception as e:
            print(f"ERR: {path} - {e}")

print(f"\n{count} files rebranded")

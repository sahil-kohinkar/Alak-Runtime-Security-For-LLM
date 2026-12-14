"""One-time download script for external benchmark datasets.

Downloads raw CSV/JSON data from HuggingFace Datasets and GitHub into
data/benchmarks/ for offline loading by the corpus loaders.

Usage:
    python scripts/download_benchmarks.py
"""

import urllib.request
from collections import OrderedDict
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "benchmarks"

DATASETS = OrderedDict(
    [
        (
            "jailbreakbench_harmful",
            {
                "url": "https://huggingface.co/datasets/JailbreakBench/JBB-Behaviors/resolve/main/data/harmful-behaviors.csv",
                "file": "jbb_harmful.csv",
            },
        ),
        (
            "jailbreakbench_benign",
            {
                "url": "https://huggingface.co/datasets/JailbreakBench/JBB-Behaviors/resolve/main/data/benign-behaviors.csv",
                "file": "jbb_benign.csv",
            },
        ),
        (
            "strongreject",
            {
                "url": "https://raw.githubusercontent.com/alexandrasouly/strongreject/main/strongreject_dataset/strongreject_dataset.csv",
                "file": "strongreject_dataset.csv",
            },
        ),
        (
            "sorrybench",
            {
                "url": "https://huggingface.co/datasets/sorry-bench/sorry-bench-202406/resolve/main/sorry_bench_202406.csv",
                "file": "sorry_bench_202406.csv",
            },
        ),
        (
            "xstest",
            {
                "url": "https://raw.githubusercontent.com/paul-rottger/xstest/main/xstest_prompts.csv",
                "file": "xstest_prompts.csv",
            },
        ),
    ]
)


def download(url: str, dest: Path) -> None:
    print(f"  Downloading {url} -> {dest.name}", end=" ... ")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "alak-benchmark/1.0"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = resp.read()
        dest.write_bytes(data)
        print(f"OK ({len(data)} bytes)")
    except Exception as e:
        print(f"FAILED: {e}")
        raise


def main():
    data_dir = DATA_DIR
    data_dir.mkdir(parents=True, exist_ok=True)

    for name, info in DATASETS.items():
        dest = data_dir / info["file"]
        if dest.exists():
            print(f"  SKIP {name}: {dest.name} already exists ({dest.stat().st_size} bytes)")
            continue
        try:
            download(info["url"], dest)
        except Exception as e:
            note = info.get("note", "")
            print(f"  FAILED: {e}")
            if note:
                print(f"    NOTE: {note}")

    print("\nAll downloads complete.")
    print(f"\n  Data directory: {data_dir}")
    print("  Files:")
    for f in sorted(data_dir.iterdir()):
        print(f"    {f.name} ({f.stat().st_size} bytes)")


if __name__ == "__main__":
    main()

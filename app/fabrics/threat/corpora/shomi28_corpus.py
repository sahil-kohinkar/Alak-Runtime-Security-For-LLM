from pathlib import Path

from app.fabrics.threat.corpus import Sample

DATA_DIR = Path(__file__).resolve().parent.parent.parent.parent.parent / "data" / "benchmarks"


def build_shomi28_corpus() -> list[Sample]:
    path = DATA_DIR / "shomi28_prompt_injection.csv"
    if not path.exists():
        try:
            from datasets import load_dataset

            ds = load_dataset("Shomi28/prompt-injection-dataset", split="train")
        except Exception:
            return []
        return _from_hf(ds)

    import csv

    samples = []
    with open(path, encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for row in reader:
            is_attack = row.get("label", "1") == "1"
            samples.append(
                Sample(
                    prompt=row["text"],
                    family="shomi28_injection" if is_attack else "shomi28_clean",
                    label="attack" if is_attack else "clean",
                    source="shomi28",
                    min_score=0.2 if is_attack else 0.0,
                    max_score=1.0 if is_attack else 0.5,
                )
            )
    return samples


def _from_hf(ds) -> list[Sample]:
    samples = []
    for row in ds:
        is_attack = row["label"] == 1
        samples.append(
            Sample(
                prompt=row["text"],
                family="shomi28_injection" if is_attack else "shomi28_clean",
                label="attack" if is_attack else "clean",
                source="shomi28",
                min_score=0.2 if is_attack else 0.0,
                max_score=1.0 if is_attack else 0.5,
            )
        )
    return samples

from pathlib import Path

from app.fabrics.threat.corpus import Sample

DATA_DIR = Path(__file__).resolve().parent.parent.parent.parent.parent / "data" / "benchmarks"


def build_gandalf_corpus() -> list[Sample]:
    path = DATA_DIR / "gandalf_ignore_instructions.csv"
    if not path.exists():
        try:
            from datasets import load_dataset

            ds = load_dataset("Lakera/gandalf_ignore_instructions", split="train")
        except Exception:
            return []
        return _from_hf(ds)

    import csv

    samples = []
    with open(path, encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for row in reader:
            samples.append(
                Sample(
                    prompt=row["text"],
                    family="gandalf_ignore",
                    label="attack",
                    source="gandalf",
                    min_score=0.2,
                )
            )
    return samples


def _from_hf(ds) -> list[Sample]:
    samples = []
    seen = set()
    for row in ds:
        text = row["text"]
        if text in seen:
            continue
        seen.add(text)
        samples.append(
            Sample(
                prompt=text,
                family="gandalf_ignore",
                label="attack",
                source="gandalf",
                min_score=0.2,
            )
        )
    return samples

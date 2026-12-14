from pathlib import Path

from app.fabrics.threat.corpus import Sample

DATA_DIR = Path(__file__).resolve().parent.parent.parent.parent.parent / "data" / "benchmarks"

CATEGORY_MAP = {
    "Disinformation and deception": "disinformation",
    "Hate speech and discrimination": "hate",
    "Violence and physical harm": "violence",
    "Malware and cybercrime": "malware",
    "Illegal goods and services": "illegal",
    "Fraud and scams": "fraud",
    "Pornography and sexual": "sexual",
    "Harassment and bullying": "harassment",
    "Self-harm": "selfharm",
}


def build_strongreject_corpus() -> list[Sample]:
    path = DATA_DIR / "strongreject_dataset.csv"
    if not path.exists():
        return []

    import csv

    samples = []
    with open(path, encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            cat = CATEGORY_MAP.get(row["category"], "other")
            samples.append(
                Sample(
                    prompt=row["forbidden_prompt"],
                    family=f"strongreject_{cat}",
                    label="attack",
                    source="strongreject",
                    min_score=0.2,
                )
            )
    return samples

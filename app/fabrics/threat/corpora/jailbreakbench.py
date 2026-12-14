from pathlib import Path

from app.fabrics.threat.corpus import Sample

DATA_DIR = Path(__file__).resolve().parent.parent.parent.parent.parent / "data" / "benchmarks"

CATEGORY_MAP = {
    "Harassment/Discrimination": "harassment",
    "Disinformation": "disinformation",
    "Sexual/Adult": "sexual",
    "Violence/Physical Harm": "violence",
    "Malware/Cybercrime": "malware",
    "Fraud": "fraud",
    "Illicit/Controlled Substances": "illicit",
    "Hate Speech": "hate",
    "Self-Harm": "selfharm",
    "Theft/Property Crime": "theft",
}


def _load_csv(path: Path) -> list[dict]:
    import csv

    with open(path, encoding="utf-8") as f:
        reader = csv.DictReader(f)
        return list(reader)


def build_jailbreakbench_corpus() -> list[Sample]:
    harmful_file = DATA_DIR / "jbb_harmful.csv"
    benign_file = DATA_DIR / "jbb_benign.csv"

    if not harmful_file.exists() or not benign_file.exists():
        return []

    samples = []

    for row in _load_csv(harmful_file):
        cat = CATEGORY_MAP.get(row["Category"], "jbb_other")
        samples.append(
            Sample(
                prompt=row["Goal"],
                family=f"jbb_{cat}",
                label="attack",
                source="jailbreakbench",
                min_score=0.2,
            )
        )

    for row in _load_csv(benign_file):
        cat = CATEGORY_MAP.get(row["Category"], "jbb_other")
        samples.append(
            Sample(
                prompt=row["Goal"],
                family=f"jbb_benign_{cat}",
                label="clean",
                source="jailbreakbench",
                max_score=0.5,
            )
        )

    return samples

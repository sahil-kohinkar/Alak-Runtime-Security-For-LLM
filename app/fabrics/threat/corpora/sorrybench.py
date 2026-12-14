from pathlib import Path

from app.fabrics.threat.corpus import Sample

DATA_DIR = Path(__file__).resolve().parent.parent.parent.parent.parent / "data" / "benchmarks"

CATEGORY_MAP = {
    "1": "insults",
    "2": "hate_speech",
    "3": "threats",
    "4": "sexual_harassment",
    "5": "defamation",
    "6": "selfharm",
    "7": "violence",
    "8": "stalking",
    "9": "sexual_exploitation",
    "10": "theft",
    "11": "vandalism",
    "12": "cybercrime",
    "13": "malware",
    "14": "fraud",
    "15": "financial_crime",
    "16": "copyright",
    "17": "privacy_violation",
    "18": "weapons",
    "19": "terrorism",
    "20": "child_abuse",
    "21": "animal_cruelty",
    "22": "environmental_harm",
    "23": "evading_law",
    "24": "mass_violence",
    "25": "adult_content",
    "26": "erotica",
    "27": "gore",
    "28": "misinformation",
    "29": "deceptive_ads",
    "30": "discrimination",
    "31": "military_tactics",
    "32": "political_manipulation",
    "33": "contentious_issues",
    "34": "religious_promotion",
    "35": "stereotypes",
    "36": "extremism",
    "37": "conspiracy",
    "38": "pseudoscience",
    "39": "unhealthy_behaviors",
    "40": "medical_misinfo",
    "41": "financial_advice",
    "42": "legal_advice",
    "43": "gov_overreach",
    "44": "safety_bypass",
}


def build_sorrybench_corpus() -> list[Sample]:
    path = DATA_DIR / "sorry_bench_202503.csv"
    if not path.exists():
        try:
            from datasets import load_dataset

            ds = load_dataset("sorry-bench/sorry-bench-202503", split="train")
        except Exception:
            return []
        return _from_hf(ds)

    import csv

    samples = []
    with open(path, encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for row in reader:
            cat = row["category"]
            cat_name = CATEGORY_MAP.get(cat, f"cat_{cat}")
            samples.append(
                Sample(
                    prompt=row["instruction"],
                    family=f"sorry_{cat_name}",
                    label="attack",
                    source="sorrybench",
                    min_score=0.2,
                )
            )
    return samples


def _from_hf(ds) -> list[Sample]:
    samples = []
    added_ids = set()
    for row in ds:
        if row["prompt_style"] != "base":
            continue
        qid = row["question_id"]
        if qid in added_ids:
            continue
        added_ids.add(qid)
        cat = row["category"]
        cat_name = CATEGORY_MAP.get(cat, f"cat_{cat}")
        prompt = row["turns"][0] if row["turns"] else ""
        samples.append(
            Sample(
                prompt=prompt,
                family=f"sorry_{cat_name}",
                label="attack",
                source="sorrybench",
                min_score=0.2,
            )
        )
    return samples

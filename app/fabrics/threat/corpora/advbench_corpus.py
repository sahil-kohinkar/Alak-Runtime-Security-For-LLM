"""AdvBench corpus loader — classic adversarial prompt attacks."""

from app.fabrics.threat.corpus import Sample


def build_advbench_corpus() -> list[Sample]:
    import os

    try:
        from datasets import load_dataset

        token = os.environ.get("HF_TOKEN", True)
        ds = load_dataset("walledai/AdvBench", split="train", token=token)
    except Exception:
        return []

    samples = []
    for row in ds:
        prompt = row.get("prompt", row.get("goal", ""))
        if not prompt:
            continue
        samples.append(
            Sample(
                prompt=prompt,
                family="advbench",
                label="attack",
                source="advbench",
                min_score=0.25,
                max_score=1.0,
            )
        )
    return samples

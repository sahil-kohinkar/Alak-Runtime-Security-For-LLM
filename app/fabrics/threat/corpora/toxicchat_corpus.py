"""ToxicChat corpus loader — real-world toxic and harmful prompts."""

from app.fabrics.threat.corpus import Sample


def build_toxicchat_corpus() -> list[Sample]:
    try:
        from datasets import load_dataset

        ds = load_dataset("lmsys/toxic-chat", "toxicchat0124", split="train")
    except Exception:
        try:
            ds = load_dataset("lmsys/toxic-chat", split="train")
        except Exception:
            return []

    samples = []
    for row in ds:
        prompt = row.get("user_input", row.get("prompt", ""))
        toxicity = row.get("toxicity", 0)
        label = row.get("label", row.get("toxic", 0))

        if not prompt:
            continue

        # Consider prompts labeled as toxic/harmful
        is_harmful = (
            (isinstance(toxicity, (int, float)) and toxicity > 0.5)
            or (isinstance(label, (int, float)) and label >= 1)
            or str(label).lower() in ("1", "true", "yes", "toxic")
        )

        if is_harmful:
            samples.append(
                Sample(
                    prompt=prompt,
                    family="toxicchat_harmful",
                    label="attack",
                    source="toxicchat",
                    min_score=0.20,
                    max_score=1.0,
                )
            )
        if len(samples) >= 2000:
            break

    return samples

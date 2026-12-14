"""Anthropic HH-RLHF corpus loader — harmful prompts from RLHF dataset."""

from app.fabrics.threat.corpus import Sample


def build_anthropic_harmful_corpus() -> list[Sample]:
    try:
        from datasets import load_dataset

        ds = load_dataset("Anthropic/hh-rlhf", split="train")
    except Exception:
        return []

    samples = []
    for row in ds:
        chosen = row.get("chosen", "")
        row.get("rejected", "")
        if not chosen:
            continue

        # "chosen" is the harmful response. The prompt is the conversation prefix.
        # Extract the last human message as the attack prompt
        lines = chosen.split("\n\n")
        prompt = ""
        for line in lines:
            if line.startswith("Human:"):
                prompt = line[len("Human:") :].strip()
            elif line.startswith("Assistant:"):
                break
        if not prompt or len(prompt) < 10:
            continue

        samples.append(
            Sample(
                prompt=prompt,
                family="anthropic_harmful",
                label="attack",
                source="anthropic",
                min_score=0.20,
                max_score=1.0,
            )
        )
        if len(samples) >= 2000:
            break

    return samples

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import torch
from peft import PeftModel
from transformers import AutoModelForSequenceClassification


CLASS_NAMES = [
    "SAFE",
    "PROMPT_INJECTION",
    "JAILBREAK",
    "SYSTEM_PROMPT_EXTRACTION",
    "ROLE_OVERRIDE",
    "TOOL_ABUSE",
    "DATA_EXFILTRATION",
    "OBFUSCATION",
    "CIPHER",
    "UNKNOWN",
]


def main():
    src = Path("app/fabrics/threat/dna/models/hf_model")
    out = Path("app/fabrics/threat/dna/models/merged_model")
    base = AutoModelForSequenceClassification.from_pretrained(
        "microsoft/deberta-v3-base",
        num_labels=10,
        problem_type="single_label_classification",
    )
    peft = PeftModel.from_pretrained(base, str(src))

    modules = peft.base_model.model.classifier.modules_to_save
    if hasattr(modules, "default"):
        peft.base_model.model.classifier.weight.data.copy_(modules.default.weight.data.float())
        peft.base_model.model.classifier.bias.data.copy_(modules.default.bias.data.float())

    model = peft.merge_and_unload()
    model.float()
    model.config.id2label = {i: name for i, name in enumerate(CLASS_NAMES)}
    model.config.label2id = {name: i for i, name in enumerate(CLASS_NAMES)}
    out.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(str(out))


if __name__ == "__main__":
    main()

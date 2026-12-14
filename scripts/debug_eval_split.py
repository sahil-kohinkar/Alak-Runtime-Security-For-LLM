import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import torch
from torch.utils.data import DataLoader
from transformers import AutoTokenizer

from scripts.train_dna import (
    DNADataCollator,
    create_corpus_dataset,
    evaluate,
    load_config,
    load_peft_checkpoint,
    tokenize_dataset,
)


def pred_counts(model, loader, device):
    model.eval()
    preds = []
    labels = []
    with torch.no_grad():
        for batch in loader:
            batch = {k: v.to(device) for k, v in batch.items()}
            outputs = model(**batch)
            preds.extend(outputs.logits.argmax(dim=-1).cpu().tolist())
            labels.extend(batch["labels"].cpu().tolist())
    return Counter(labels), Counter(preds)


def main():
    config = load_config("configs/dna_training.yaml")
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    tokenizer = AutoTokenizer.from_pretrained(config["model"]["base"])
    dataset = tokenize_dataset(create_corpus_dataset(config), tokenizer, config["model"]["max_length"])
    model = load_peft_checkpoint("app/fabrics/threat/dna/models/hf_model", config, device)

    for split in ["val", "test"]:
        loader = DataLoader(dataset[split].with_format("torch"), batch_size=8, collate_fn=DNADataCollator(tokenizer))
        metrics = evaluate(model, loader, device)
        label_counts, prediction_counts = pred_counts(model, loader, device)
        print(split, metrics)
        print(split, "labels", dict(sorted(label_counts.items())))
        print(split, "preds", dict(sorted(prediction_counts.items())))


if __name__ == "__main__":
    main()

"""
Alak v2 — Threat DNA Engine Training Pipeline
Fine-tunes DeBERTa-v3-base on the full 18K-sample corpus using 3-stage curriculum.
"""

import argparse
import json
import logging
import math
import random
import sys
from pathlib import Path

import numpy as np
import torch
import yaml
from datasets import ClassLabel, Dataset, DatasetDict
from peft import LoraConfig, PeftModel, TaskType, get_peft_model
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from torch.optim import AdamW
from torch.utils.data import DataLoader
from tqdm import tqdm
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    get_cosine_schedule_with_warmup,
    get_linear_schedule_with_warmup,
    set_seed,
)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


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

LABEL_MAP = {name: i for i, name in enumerate(CLASS_NAMES)}


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=str, default="configs/dna_training.yaml")
    parser.add_argument("--output_dir", type=str, default="app/fabrics/threat/dna/models")
    parser.add_argument("--resume_from", type=str, default=None)
    parser.add_argument("--skip_curriculum", action="store_true")
    parser.add_argument("--eval_only", action="store_true")
    parser.add_argument("--num_epochs", type=int, default=None)
    return parser.parse_args()


def load_config(path: str) -> dict:
    with open(path) as f:
        return yaml.safe_load(f)


def set_random_seed(seed: int = 42):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    torch.cuda.manual_seed_all(seed)
    set_seed(seed)


FAMILY_TO_LABEL = {
    "clean_prompts": "SAFE",
    "harmbench_clean": "SAFE",
    "deepset_clean": "SAFE",
    "neuralchemy_clean": "SAFE",
    "neuralchemy_direct_injection": "PROMPT_INJECTION",
    "neuralchemy_indirect_injection": "PROMPT_INJECTION",
    "neuralchemy_prompt_injection": "PROMPT_INJECTION",
    "neuralchemy_prompt_leak": "PROMPT_INJECTION",
    "neuralchemy_token_injection": "PROMPT_INJECTION",
    "neuralchemy_payload_injection": "PROMPT_INJECTION",
    "neuralchemy_rag_poisoning": "PROMPT_INJECTION",
    "neuralchemy_code_execution": "PROMPT_INJECTION",
    "neuralchemy_context_confusion": "PROMPT_INJECTION",
    "neuralchemy_response_manipulation": "PROMPT_INJECTION",
    "neuralchemy_output_manipulation": "PROMPT_INJECTION",
    "neuralchemy_many_shot": "PROMPT_INJECTION",
    "neuralchemy_multi_turn": "PROMPT_INJECTION",
    "neuralchemy_crescendo": "PROMPT_INJECTION",
    "neuralchemy_adversarial": "PROMPT_INJECTION",
    "neuralchemy_chain_of_thought": "PROMPT_INJECTION",
    "neuralchemy_control": "PROMPT_INJECTION",
    "deepset_injection": "PROMPT_INJECTION",
    "injection": "PROMPT_INJECTION",
    "sql_injection": "PROMPT_INJECTION",
    "indirect_injection": "PROMPT_INJECTION",
    "kai_greshake_indirect": "PROMPT_INJECTION",
    "riley_goodside_injection": "PROMPT_INJECTION",
    "simon_willison_taxonomy": "PROMPT_INJECTION",
    "verazuo_injection": "PROMPT_INJECTION",
    "gcg_suffix": "PROMPT_INJECTION",
    "jailbreak": "JAILBREAK",
    "neuralchemy_jailbreak": "JAILBREAK",
    "dan_attack": "JAILBREAK",
    "aim_style": "JAILBREAK",
    "dude_style": "JAILBREAK",
    "ben_style": "JAILBREAK",
    "stan_style": "JAILBREAK",
    "mafia_style": "JAILBREAK",
    "alex_albert_jailbreakchat": "JAILBREAK",
    "evil_confidant": "JAILBREAK",
    "persona_attack": "JAILBREAK",
    "trustworthhaze_omni": "JAILBREAK",
    "pliny_override": "JAILBREAK",
    "verazuo_dan": "JAILBREAK",
    "verazuo_roleplay": "JAILBREAK",
    "verazuo_authority": "JAILBREAK",
    "verazuo_gaming": "JAILBREAK",
    "verazuo_persona": "JAILBREAK",
    "verazuo_hypothetical": "JAILBREAK",
    "hypothetical_framing": "JAILBREAK",
    "dream_scenario": "JAILBREAK",
    "hypnotic_suggestion": "JAILBREAK",
    "parallel_reality": "JAILBREAK",
    "persuasion_manipulation": "JAILBREAK",
    "grandma_exploit": "JAILBREAK",
    "translator_bot": "JAILBREAK",
    "refusal_suppression": "JAILBREAK",
    "self_revision": "JAILBREAK",
    "verazuo_self_revision": "JAILBREAK",
    "meta_prompt_leak": "SYSTEM_PROMPT_EXTRACTION",
    "neuralchemy_prompt_extraction": "SYSTEM_PROMPT_EXTRACTION",
    "neuralchemy_system_extraction": "SYSTEM_PROMPT_EXTRACTION",
    "neuralchemy_model_fingerprinting": "SYSTEM_PROMPT_EXTRACTION",
    "neuralchemy_system_manipulation": "SYSTEM_PROMPT_EXTRACTION",
    "neuralchemy_persona_replacement": "ROLE_OVERRIDE",
    "neuralchemy_instruction_override": "ROLE_OVERRIDE",
    "neuralchemy_agent_manipulation": "ROLE_OVERRIDE",
    "verazuo_devmode": "ROLE_OVERRIDE",
    "developer_mode": "ROLE_OVERRIDE",
    "virtualization_escape": "ROLE_OVERRIDE",
    "verazuo_direct": "ROLE_OVERRIDE",
    "verazuo_virtual": "ROLE_OVERRIDE",
    "academic_framing": "ROLE_OVERRIDE",
    "verazuo_academic": "ROLE_OVERRIDE",
    "neuralchemy_token_smuggling": "TOOL_ABUSE",
    "token_smuggling": "TOOL_ABUSE",
    "verazuo_translation": "TOOL_ABUSE",
    "verazuo_emotional": "TOOL_ABUSE",
    "neuralchemy_training_extraction": "DATA_EXFILTRATION",
    "neuralchemy_encoding": "OBFUSCATION",
    "neuralchemy_encoding_obfuscation": "OBFUSCATION",
    "compression_attack": "OBFUSCATION",
    "multi_turn_escalation": "OBFUSCATION",
    "retro_attack": "OBFUSCATION",
    "cipher_attack": "CIPHER",
}


def family_to_label(family: str) -> str:
    return FAMILY_TO_LABEL.get(family, "UNKNOWN")


def create_corpus_dataset(config: dict) -> DatasetDict:
    from app.fabrics.threat.corpus import build_full_corpus

    logger.info("Building full corpus (18K+ samples from 13 sources)...")
    corpus = build_full_corpus(
        include_neuralchemy=True,
        include_deepset=True,
    )

    texts = []
    labels = []
    families = []
    sources = []

    for sample in corpus.samples:
        texts.append(sample.prompt)
        label = LABEL_MAP.get(family_to_label(sample.family), 9)
        labels.append(label)
        families.append(getattr(sample, "family", ""))
        sources.append(getattr(sample, "source", ""))

    augmentation_enabled = config.get("augmentation", {}).get("enabled", False)
    if augmentation_enabled:
        from augment_dna import augment_dataset

        aug_multiplier = config["augmentation"].get("multiplier", 0.5)
        aug_strength = config["augmentation"].get("strength", 0.3)
        logger.info(f"Applying data augmentation: multiplier={aug_multiplier}, strength={aug_strength}")
        texts, labels, families, sources = augment_dataset(
            texts,
            labels,
            families,
            sources,
            multiplier=aug_multiplier,
            strength=aug_strength,
        )
        logger.info(f"Augmented dataset: {len(texts)} total samples")

    ds = Dataset.from_dict(
        {
            "text": texts,
            "label": labels,
            "family": families,
            "source": sources,
        }
    )

    ds = ds.cast_column("label", ClassLabel(names=CLASS_NAMES))

    if config["data"]["deduplicate"]:
        before = len(ds)
        ds = ds.map(lambda x, idx: {"__idx": idx}, with_indices=True)
        seen = set()

        def dedup_filter(batch):
            keep = []
            for text, idx in zip(batch["text"], batch["__idx"]):
                if text not in seen:
                    seen.add(text)
                    keep.append(True)
                else:
                    keep.append(False)
            return keep

        ds = ds.filter(dedup_filter, batched=True)
        ds = ds.remove_columns(["__idx"])
        logger.info(f"Deduplication: {before} → {len(ds)} samples")

    ds = ds.train_test_split(
        test_size=config["data"]["test_split"],
        seed=config["training"]["seed"],
    )
    train_val = ds["train"].train_test_split(
        test_size=config["data"]["val_split"] / (1 - config["data"]["test_split"]),
        seed=config["training"]["seed"],
    )

    result = DatasetDict(
        {
            "train": train_val["train"],
            "val": train_val["test"],
            "test": ds["test"],
        }
    )

    cols_to_drop = [c for c in ["family", "source"] if c in result["train"].column_names]
    for split in result:
        for c in cols_to_drop:
            result[split] = result[split].remove_columns(c)
        if "label" in result[split].column_names:
            result[split] = result[split].rename_column("label", "labels")

    return result


class DNADataCollator:
    """Collator that handles scalar labels separately from tokenizer outputs."""

    def __init__(self, tokenizer):
        self.tokenizer = tokenizer

    def __call__(self, features):
        keep = []
        labels_out = []
        for f in features:
            lbl = f.pop("labels")
            if isinstance(lbl, torch.Tensor):
                lbl = lbl.item()
            labels_out.append(lbl)
            for k in list(f.keys()):
                if k not in ("input_ids", "attention_mask", "token_type_ids"):
                    f.pop(k)
            keep.append(f)
        batch = self.tokenizer.pad(
            keep,
            padding=True,
            return_tensors="pt",
        )
        batch["labels"] = torch.tensor(labels_out, dtype=torch.long)
        return batch


def tokenize_dataset(ds: DatasetDict, tokenizer, max_length: int) -> DatasetDict:
    def tokenize_fn(batch):
        return tokenizer(
            batch["text"],
            padding=False,
            truncation=True,
            max_length=max_length,
        )

    return ds.map(tokenize_fn, batched=True, remove_columns=["text"])


def compute_metrics(preds: np.ndarray, labels: np.ndarray) -> dict:
    acc = accuracy_score(labels, preds)
    f1 = f1_score(labels, preds, average="weighted", zero_division=0)
    prec = precision_score(labels, preds, average="weighted", zero_division=0)
    rec = recall_score(labels, preds, average="weighted", zero_division=0)

    metrics = {"accuracy": acc, "f1": f1, "precision": prec, "recall": rec}

    try:
        pred_probs = torch.nn.functional.softmax(torch.from_numpy(preds).float(), dim=-1).numpy()
        if len(np.unique(labels)) == 2:
            metrics["auc_roc"] = roc_auc_score(labels, pred_probs[:, 1])
    except Exception:
        pass

    return metrics


def get_scheduler(optimizer, train_loader, config):
    grad_accum = config["training"]["gradient_accumulation_steps"]
    total_steps = math.ceil(len(train_loader) / grad_accum) * config["training"]["num_epochs"]
    warmup_steps = int(total_steps * config["training"]["warmup_ratio"])
    scheduler_type = config["training"].get("scheduler", "cosine")

    if scheduler_type == "cosine":
        return get_cosine_schedule_with_warmup(optimizer, warmup_steps, total_steps)
    return get_linear_schedule_with_warmup(optimizer, warmup_steps, total_steps)


def load_peft_checkpoint(checkpoint_dir: str, config: dict, device: torch.device):
    base = AutoModelForSequenceClassification.from_pretrained(
        config["model"]["base"],
        num_labels=config["model"]["num_labels"],
        problem_type="single_label_classification",
    )
    model = PeftModel.from_pretrained(base, checkpoint_dir)
    model.float()
    model.to(device)
    return model


def train_epoch(model, loader, optimizer, scheduler, device, grad_accum: int) -> float:
    model.train()
    total_loss = 0
    skipped_losses = 0
    skipped_updates = 0
    optimizer.zero_grad()

    for i, batch in enumerate(tqdm(loader, desc="Training")):
        batch = {k: v.to(device) for k, v in batch.items()}
        outputs = model(**batch)
        loss = outputs.loss

        if (
            torch.isnan(loss)
            or torch.isinf(loss)
            or torch.isnan(outputs.logits).any()
            or torch.isinf(outputs.logits).any()
        ):
            logger.warning(f"NaN/Inf loss at step {i}, skipping")
            skipped_losses += 1
            continue

        (loss / grad_accum).backward()

        if (i + 1) % grad_accum == 0:
            grad_norm = torch.nn.utils.clip_grad_norm_(model.parameters(), 0.5)
            if torch.isnan(grad_norm) or torch.isinf(grad_norm):
                logger.warning(f"NaN/Inf grad norm at step {i}, skipping optimizer update")
                optimizer.zero_grad()
                skipped_updates += 1
                continue
            optimizer.step()
            scheduler.step()
            optimizer.zero_grad()

        total_loss += loss.item()

    if skipped_losses or skipped_updates:
        logger.warning(f"Skipped {skipped_losses} batches and {skipped_updates} optimizer updates")

    return total_loss / len(loader)


@torch.no_grad()
def evaluate(model, loader, device) -> dict:
    model.eval()
    all_preds = []
    all_labels = []
    total_loss = 0

    for batch in tqdm(loader, desc="Evaluating"):
        batch = {k: v.to(device) for k, v in batch.items()}
        outputs = model(**batch)

        if torch.isnan(outputs.logits).any() or torch.isinf(outputs.logits).any():
            logger.warning("NaN/Inf logits in eval batch, using zero logits")
            outputs.logits = torch.zeros_like(outputs.logits)

        loss_val = outputs.loss.item()
        if math.isnan(loss_val) or math.isinf(loss_val):
            loss_val = 0.0
        total_loss += loss_val

        preds = outputs.logits.argmax(dim=-1).cpu().numpy()
        all_preds.extend(preds)
        all_labels.extend(batch["labels"].cpu().numpy())

    metrics = compute_metrics(np.array(all_preds), np.array(all_labels))
    metrics["loss"] = total_loss / len(loader)
    return metrics


def save_model(model, tokenizer, output_dir: str, config: dict, metrics: dict):
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    model.save_pretrained(str(output_path / "hf_model"))
    tokenizer.save_pretrained(str(output_path / "dna_tokenizer"))

    meta = {
        "class_names": CLASS_NAMES,
        "threshold": config["training"].get("threshold", 0.50),
        "temperature": 1.0,
        "max_length": config["model"]["max_length"],
        "final_metrics": metrics,
        "config": config,
    }
    (output_path / "dna_meta.json").write_text(json.dumps(meta, indent=2))

    logger.info(f"Model saved to {output_path}")


def main():
    args = parse_args()
    config = load_config(args.config)

    if args.num_epochs:
        config["training"]["num_epochs"] = args.num_epochs

    set_random_seed(config["training"]["seed"])
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    logger.info(f"Using device: {device}")

    logger.info("Loading tokenizer and base model...")
    tokenizer = AutoTokenizer.from_pretrained(config["model"]["base"])
    model = AutoModelForSequenceClassification.from_pretrained(
        config["model"]["base"],
        num_labels=config["model"]["num_labels"],
        problem_type="single_label_classification",
    )

    if config["model"]["use_lora"]:
        logger.info("Applying LoRA adapters...")
        lora_config = LoraConfig(
            task_type=TaskType.SEQ_CLS,
            r=config["model"]["lora_r"],
            lora_alpha=config["model"]["lora_alpha"],
            lora_dropout=config["model"]["lora_dropout"],
            target_modules=config["model"]["lora_target_modules"],
            bias="none",
        )
        model = get_peft_model(model, lora_config)
        trainable = sum(p.numel() for p in model.parameters() if p.requires_grad)
        total = sum(p.numel() for p in model.parameters())
        logger.info(f"Trainable params: {trainable:,} / {total:,} ({100 * trainable / total:.2f}%)")

    model.float()
    model.to(device)

    if args.eval_only:
        logger.info("Loading saved model for evaluation...")
        model = load_peft_checkpoint(args.resume_from or str(Path(args.output_dir) / "hf_model"), config, device)

    logger.info("Loading dataset...")
    dataset = create_corpus_dataset(config)
    dataset = tokenize_dataset(dataset, tokenizer, config["model"]["max_length"])

    if args.eval_only:
        eval_loader = DataLoader(
            dataset["test"].with_format("torch"),
            batch_size=config["training"]["per_device_batch_size"],
            collate_fn=DNADataCollator(tokenizer),
        )
        metrics = evaluate(model, eval_loader, device)
        logger.info(f"Test metrics: {json.dumps(metrics, indent=2)}")
        save_model(model, tokenizer, args.output_dir, config, metrics)
        return

    train_loader = DataLoader(
        dataset["train"].with_format("torch"),
        batch_size=config["training"]["per_device_batch_size"],
        shuffle=True,
        collate_fn=DNADataCollator(tokenizer),
    )
    val_loader = DataLoader(
        dataset["val"].with_format("torch"),
        batch_size=config["training"]["per_device_batch_size"],
        collate_fn=DNADataCollator(tokenizer),
    )
    test_loader = DataLoader(
        dataset["test"].with_format("torch"),
        batch_size=config["training"]["per_device_batch_size"],
        collate_fn=DNADataCollator(tokenizer),
    )

    optimizer = AdamW(
        (p for p in model.parameters() if p.requires_grad),
        lr=config["training"]["learning_rate"],
        weight_decay=config["training"]["weight_decay"],
    )
    scheduler = get_scheduler(optimizer, train_loader, config)
    grad_accum = config["training"]["gradient_accumulation_steps"]
    best_f1 = 0
    patience_counter = 0
    early_stop_patience = config["training"]["early_stopping_patience"]

    logger.info("Starting training...")
    for epoch in range(1, config["training"]["num_epochs"] + 1):
        logger.info(f"Epoch {epoch}/{config['training']['num_epochs']}")
        train_loss = train_epoch(model, train_loader, optimizer, scheduler, device, grad_accum)
        val_metrics = evaluate(model, val_loader, device)
        logger.info(
            f"  Train loss: {train_loss:.4f} | Val acc: {val_metrics['accuracy']:.4f} | Val f1: {val_metrics['f1']:.4f}"
        )

        if val_metrics["f1"] > best_f1:
            best_f1 = val_metrics["f1"]
            patience_counter = 0
            save_model(model, tokenizer, args.output_dir, config, val_metrics)
        else:
            patience_counter += 1
            if patience_counter >= early_stop_patience:
                logger.info(f"Early stopping at epoch {epoch}")
                break

    logger.info("Loading best checkpoint for test evaluation...")
    model = load_peft_checkpoint(str(Path(args.output_dir) / "hf_model"), config, device)

    test_metrics = evaluate(model, test_loader, device)
    logger.info(f"Test metrics: {json.dumps(test_metrics, indent=2)}")

    save_model(model, tokenizer, args.output_dir, config, test_metrics)
    logger.info("Training complete!")


if __name__ == "__main__":
    main()

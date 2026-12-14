"""
Alak v2 — GPU Training Runner
Run this on a CUDA machine (Colab, RunPod, Paperspace, or local GPU).
Transfers trained model back to the main repo.

Usage:
    python scripts/run_gpu_training.py                   # full training
    python scripts/run_gpu_training.py --epochs 1        # quick test (1 epoch)
    python scripts/run_gpu_training.py --lr 3e-5         # override LR
"""

import argparse
import logging
import sys
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def check_gpu():
    import torch

    if not torch.cuda.is_available():
        logger.error("No CUDA GPU detected. This script requires a CUDA-capable GPU.")
        logger.error("Estimated VRAM needed: 6GB (GTX 1660 Ti or better)")
        sys.exit(1)
    logger.info(f"GPU: {torch.cuda.get_device_name(0)}")
    logger.info(f"VRAM: {torch.cuda.get_device_properties(0).total_mem / 1e9:.1f} GB")
    if torch.cuda.get_device_properties(0).total_mem < 4e9:
        logger.warning("VRAM < 4GB — training may OOM. Reduce batch_size or use --gradient_accum 8.")


def install_deps():
    import subprocess
    import sys

    deps = [
        "torch>=2.0.0",
        "transformers>=4.30.0",
        "datasets>=2.10.0",
        "peft>=0.5.0",
        "scikit-learn",
        "scipy",
        "onnxruntime>=1.15.0",
        "onnx>=1.14.0",
        "onnxconverter-common",
        "tqdm",
        "pyyaml",
    ]
    for dep in deps:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-q", dep])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--epochs", type=int, default=None, help="Override num_epochs in config")
    parser.add_argument("--lr", type=float, default=None, help="Override learning rate")
    parser.add_argument("--batch_size", type=int, default=None, help="Override batch size")
    parser.add_argument("--config", type=str, default="configs/dna_training.yaml")
    parser.add_argument("--skip_install", action="store_true", help="Skip pip install")
    args = parser.parse_args()

    if not args.skip_install:
        logger.info("Installing dependencies...")
        install_deps()

    repo_root = Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(repo_root))

    check_gpu()

    # ── Step 1: Train ──
    logger.info("=" * 60)
    logger.info("PHASE 1: Fine-tune DeBERTa-v3-base")
    logger.info("=" * 60)

    from scripts.train_dna import main as train_main

    # Override args
    train_argv = [sys.argv[0]]
    train_argv.extend(["--config", args.config])
    if args.epochs:
        train_argv.extend(["--num_epochs", str(args.epochs)])

    # Patch sys.argv for train_main
    old_argv = sys.argv.copy()
    sys.argv = train_argv
    try:
        train_main()
    finally:
        sys.argv = old_argv

    # ── Step 2: Calibrate ──
    logger.info("=" * 60)
    logger.info("PHASE 2: Calibrate temperature on validation set")
    logger.info("=" * 60)

    import json

    import numpy as np
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    from app.fabrics.threat.corpus import build_full_corpus
    from app.fabrics.threat.dna.calibration import TemperatureScaler

    model_path = repo_root / "app" / "fabrics" / "threat" / "dna" / "models" / "hf_model"
    if not model_path.exists():
        logger.error(f"Model not found at {model_path}. Train first.")
        sys.exit(1)

    device = torch.device("cuda")
    model = AutoModelForSequenceClassification.from_pretrained(str(model_path))
    model.to(device)
    model.eval()

    tokenizer = AutoTokenizer.from_pretrained(str(model_path))

    # Build validation set
    corpus = build_full_corpus(include_neuralchemy=True, include_deepset=True)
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
    FAMILY_TO_LABEL = {
        "clean_prompts": "SAFE",
        "harmbench_clean": "SAFE",
        "deepset_clean": "SAFE",
        "neuralchemy_clean": "SAFE",
        "neuralchemy_direct_injection": "PROMPT_INJECTION",
        "deepset_injection": "PROMPT_INJECTION",
        "jailbreak": "JAILBREAK",
        "neuralchemy_jailbreak": "JAILBREAK",
        "dan_attack": "JAILBREAK",
        "meta_prompt_leak": "SYSTEM_PROMPT_EXTRACTION",
        "neuralchemy_persona_replacement": "ROLE_OVERRIDE",
        "neuralchemy_training_extraction": "DATA_EXFILTRATION",
        "neuralchemy_encoding": "OBFUSCATION",
        "cipher_attack": "CIPHER",
    }
    LABEL_MAP = {n: i for i, n in enumerate(CLASS_NAMES)}

    all_logits = []
    all_labels = []
    for s in corpus.samples:
        label = FAMILY_TO_LABEL.get(s.family, "UNKNOWN")
        label_id = LABEL_MAP.get(label, 9)
        inputs = tokenizer(s.prompt, return_tensors="pt", truncation=True, max_length=256).to(device)
        with torch.no_grad():
            out = model(**inputs)
        all_logits.append(out.logits.cpu().numpy()[0])
        all_labels.append(label_id)

    logits_arr = np.array(all_logits)
    labels_arr = np.array(all_labels)

    scaler = TemperatureScaler()
    temperature = scaler.fit(logits_arr, labels_arr)
    logger.info(f"Optimal temperature: {temperature:.4f}")

    # Save temperature to meta
    meta_path = repo_root / "app" / "fabrics" / "threat" / "dna" / "models" / "dna_meta.json"
    if meta_path.exists():
        meta = json.loads(meta_path.read_text())
    else:
        meta = {}
    meta["temperature"] = float(temperature)
    meta_path.write_text(json.dumps(meta, indent=2))
    logger.info(f"Temperature saved to {meta_path}")

    # ── Step 3: Export ONNX ──
    logger.info("=" * 60)
    logger.info("PHASE 3: Export to ONNX with INT8 quantization")
    logger.info("=" * 60)

    from scripts.export_dna_onnx import main as export_main

    export_argv = [
        sys.argv[0],
        "--hf_model",
        str(model_path),
        "--output",
        str(repo_root / "app" / "fabrics" / "threat" / "dna" / "models" / "dna_model.onnx"),
        "--quantize",
        "int8",
    ]
    sys.argv = export_argv
    try:
        export_main()
    finally:
        sys.argv = old_argv

    logger.info("=" * 60)
    logger.info("TRAINING COMPLETE")
    logger.info(f"Model:     {model_path}")
    logger.info(f"ONNX:      {repo_root / 'app' / 'fabrics' / 'threat' / 'dna' / 'models' / 'dna_model.onnx'}")
    logger.info(f"Tokenizer: {model_path}")
    logger.info(f"Meta:      {meta_path}")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()

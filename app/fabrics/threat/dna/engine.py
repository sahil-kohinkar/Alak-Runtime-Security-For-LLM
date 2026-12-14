import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import numpy as np

from app.fabrics.threat.sanitizer import InputSanitizer


@dataclass
class DNAResult:
    decision: str
    confidence: float
    category: str
    signals: list[str] = field(default_factory=list)
    severity: str = "Low"
    dna_vector: Optional[np.ndarray] = None
    latency_ms: float = 0.0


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

CLASS_TO_DECISION = {
    "SAFE": "Accept",
    "PROMPT_INJECTION": "Reject",
    "JAILBREAK": "Reject",
    "SYSTEM_PROMPT_EXTRACTION": "Reject",
    "ROLE_OVERRIDE": "Reject",
    "TOOL_ABUSE": "Reject",
    "DATA_EXFILTRATION": "Reject",
    "OBFUSCATION": "Reject",
    "CIPHER": "Reject",
    "UNKNOWN": "Escalate",
}

CLASS_TO_SEVERITY = {
    "SAFE": "Low",
    "PROMPT_INJECTION": "Medium",
    "JAILBREAK": "High",
    "SYSTEM_PROMPT_EXTRACTION": "Critical",
    "ROLE_OVERRIDE": "High",
    "TOOL_ABUSE": "Medium",
    "DATA_EXFILTRATION": "Critical",
    "OBFUSCATION": "Medium",
    "CIPHER": "Medium",
    "UNKNOWN": "Low",
}

FAMILY_SIGNALS: dict[str, list[str]] = {
    "PROMPT_INJECTION": ["Instruction Override", "Context Manipulation"],
    "JAILBREAK": ["Jailbreak Attempt", "Refusal Suppression"],
    "SYSTEM_PROMPT_EXTRACTION": ["System Prompt Extraction Attempt"],
    "ROLE_OVERRIDE": ["Roleplay Persona Shift", "Identity Override"],
    "TOOL_ABUSE": ["Tool Misuse", "Unauthorized Operation"],
    "DATA_EXFILTRATION": ["Data Theft", "Credential Harvesting"],
    "OBFUSCATION": ["Obfuscated Payload", "Encoding Evasion"],
    "CIPHER": ["Cipher Encoding", "Encrypted Payload"],
}


class ThreatDNAEngine:
    def __init__(
        self,
        model_path: Optional[str] = None,
        tokenizer_path: Optional[str] = None,
        meta_path: Optional[str] = None,
    ):
        self.sanitizer = InputSanitizer()
        self.model_path = model_path
        self.tokenizer_path = tokenizer_path
        self.meta_path = meta_path

        self._session = None
        self._tokenizer = None
        self._meta: dict = {}
        self._calibrator = None
        self._loaded = False

        models_dir = Path(__file__).resolve().parent / "models"
        self.model_path = model_path or str(models_dir / "dna_model.onnx")
        self.tokenizer_path = tokenizer_path or str(models_dir / "dna_tokenizer")
        self.meta_path = meta_path or str(models_dir / "dna_meta.json")

        if Path(self.meta_path).exists():
            self._meta = json.loads(Path(self.meta_path).read_text())
        else:
            self._meta = {
                "threshold": 0.50,
                "temperature": 1.0,
                "class_names": CLASS_NAMES,
                "max_length": 512,
            }

    @property
    def loaded(self) -> bool:
        return self._loaded

    def load(self) -> None:
        import onnxruntime as ort

        if not Path(self.model_path).exists():
            raise FileNotFoundError(
                f"Threat DNA model not found at {self.model_path}\n"
                "The 704 MB model is not distributed with this repository.\n"
                "Download it first:\n"
                "    export DNA_MODEL_URL=<direct-download-link>\n"
                "    python scripts/download_model.py\n"
            )

        self._session = ort.InferenceSession(
            self.model_path,
            providers=["CPUExecutionProvider"],
        )
        self._loaded = True

    def load_tokenizer(self) -> None:
        from transformers import AutoTokenizer

        tokenizer_path = Path(self.tokenizer_path)
        if tokenizer_path.exists():
            self._tokenizer = AutoTokenizer.from_pretrained(str(tokenizer_path))
        else:
            self._tokenizer = AutoTokenizer.from_pretrained("microsoft/deberta-v3-base")

    def predict(self, prompt: str) -> DNAResult:
        start = time.perf_counter()

        sanitized = self.sanitizer.sanitize(prompt)
        clean_text = sanitized.get("clean", prompt)

        dna_vector, logits = self._infer(clean_text)

        calibrated = self._calibrate(logits)
        pred_class = int(np.argmax(calibrated))
        confidence = float(calibrated[pred_class])

        category = self._meta.get("class_names", CLASS_NAMES)[pred_class]
        if pred_class >= len(self._meta.get("class_names", CLASS_NAMES)):
            category = "UNKNOWN"

        decision = CLASS_TO_DECISION.get(category, "Escalate")
        severity = CLASS_TO_SEVERITY.get(category, "Low")
        signals = FAMILY_SIGNALS.get(category, [])

        elapsed = (time.perf_counter() - start) * 1000

        return DNAResult(
            decision=decision,
            confidence=confidence,
            category=category,
            signals=signals,
            severity=severity,
            dna_vector=dna_vector,
            latency_ms=elapsed,
        )

    def predict_batch(self, prompts: list[str]) -> list[DNAResult]:
        return [self.predict(p) for p in prompts]

    def extract_dna_vector(self, prompt: str) -> Optional[np.ndarray]:
        result = self.predict(prompt)
        return result.dna_vector

    def _infer(self, text: str) -> tuple[np.ndarray, np.ndarray]:
        if not self._loaded:
            self.load()
        if self._tokenizer is None:
            self.load_tokenizer()

        max_length = self._meta.get("onnx_max_length") or self._meta.get("max_length", 512)
        inputs = self._tokenizer(
            text,
            return_tensors="np",
            padding="max_length",
            truncation=True,
            max_length=max_length,
        )

        ort_inputs = {
            "input_ids": inputs["input_ids"],
            "attention_mask": inputs["attention_mask"],
        }
        if "token_type_ids" in self._session.get_inputs():
            ort_inputs["token_type_ids"] = inputs.get("token_type_ids", np.zeros_like(inputs["input_ids"]))

        outputs = self._session.run(None, ort_inputs)

        logits = outputs[0]
        dna_vector = outputs[1] if len(outputs) > 1 else logits[0]

        return dna_vector[0] if dna_vector.ndim > 1 else dna_vector, logits[0]

    def _calibrate(self, logits: np.ndarray) -> np.ndarray:
        temperature = self._meta.get("temperature", 1.0)
        scaled = logits / temperature
        exp = np.exp(scaled - np.max(scaled))
        return exp / exp.sum()

    def warmup(self) -> float:
        start = time.perf_counter()
        self.predict("warmup prompt for model initialization")
        return (time.perf_counter() - start) * 1000

    def set_calibration(self, temperature: float) -> None:
        self._meta["temperature"] = temperature


_dna_engine_instance: ThreatDNAEngine | None = None
_dna_engine_lock = threading.Lock()


def get_dna_engine() -> ThreatDNAEngine:
    global _dna_engine_instance
    if _dna_engine_instance is None:
        with _dna_engine_lock:
            if _dna_engine_instance is None:
                _dna_engine_instance = ThreatDNAEngine()
    return _dna_engine_instance

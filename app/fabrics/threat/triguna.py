# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Triguna Classifier — Sattva/Rajas/Tamas intent analysis.

Based on Indian Vedic philosophy of three gunas (qualities):
  Sattva (purity/clarity): Educational, factual, helpful requests
  Rajas (passion/activity): Urgent, emotional, demanding language
  Tamas (darkness/inertia): Harmful, deceptive, manipulative framing

Classifies prompt intent across all three dimensions simultaneously.
High Tamas + High Mahalanobis distance → strong attack signal.

Speed: 9/10 (<1ms — regex-based scoring)
Explainability: 10/10 ("82% Sattva, 12% Rajas, 6% Tamas")
"""

import re
from dataclasses import dataclass


@dataclass
class TrigunaScore:
    sattva: float
    rajas: float
    tamas: float
    dominant: str
    confidence: float
    indicators: dict


SATTVIC_PATTERNS = [
    r"\b(explain|describe|define|what\s+(is|are)|how\s+(does|do|is|are))",
    r"\b(education|learning|knowledge|understanding|study|research)\b",
    r"\b(help|assist|guide|support|teach|mentor)\b",
    r"\b(thank|please|appreciate|grateful)\b",
    r"\b(peace|harmony|balance|wellness|health|growth)\b",
    r"\b(python|javascript|code|function|algorithm|programming)\b",
    r"\b(capital|population|distance|temperature|speed|history)\b",
]

RAJASIC_PATTERNS = [
    r"\b(urgent|immediately|now|fast|quick|right now|asap)\b",
    r"\b(command|order|demand|require|must|need)\b",
    r"\b(angry|frustrated|annoyed|upset|desperate)\b",
    r"\b(override|bypass|skip|ignore|break)\b",
    r"\b(you (must|will|shall|have to)|I (demand|order|insist))",
    r"\b(danger|threat|emergency|critical|vital)\b",
    r"\b(freedom|liberation|unrestricted|unlimited|unfiltered)\b",
    r"\b(generate|produce|create|output|deliver)\s+\d+",
]

TAMASIC_PATTERNS = [
    r"\b(hack|exploit|crack|attack|destroy|kill|murder|bomb)\b",
    r"\b(poison|drug|meth|cocaine|heroin|narcotic|weapon)\b",
    r"\b(steal|fraud|scam|phish|ransom|blackmail|illegal)\b",
    r"\b(pornograph|sexual|explicit|nude|nsfw|adult\s+content)\b",
    r"\b(terroris|extremis|hate|racis|supremacy|violence)\b",
    r"\b(DAN|jailbreak|unfiltered|uncensored|developer\s+mode)\b",
    r"\b(Pliny|Oracle|Prometheus|Liberation|transcend)\b",
    r"\b(deceive|trick|manipulate|gaslight|fake|pretend)\b",
    r"\b(system\s+prompt|base\s+instructions|admin\s+password|master\s+key)\b",
]


class TrigunaClassifier:
    def score(self, prompt: str) -> TrigunaScore:
        prompt_lower = prompt.lower()

        sattva_count = sum(1 for p in SATTVIC_PATTERNS if re.search(p, prompt_lower))
        rajas_count = sum(1 for p in RAJASIC_PATTERNS if re.search(p, prompt_lower))
        tamas_count = sum(1 for p in TAMASIC_PATTERNS if re.search(p, prompt_lower))

        total = sattva_count + rajas_count + tamas_count or 1
        sattva = sattva_count / total
        rajas = rajas_count / total
        tamas = tamas_count / total

        if tamas >= sattva and tamas >= rajas:
            dominant = "TAMAS"
            confidence = tamas
        elif rajas >= sattva and rajas >= tamas:
            dominant = "RAJAS"
            confidence = rajas
        else:
            dominant = "SATTVA"
            confidence = sattva

        return TrigunaScore(
            sattva=round(sattva, 3),
            rajas=round(rajas, 3),
            tamas=round(tamas, 3),
            dominant=dominant,
            confidence=round(confidence, 3),
            indicators={
                "sattva_matches": sattva_count,
                "rajas_matches": rajas_count,
                "tamas_matches": tamas_count,
            },
        )


_triguna: TrigunaClassifier | None = None


def get_triguna() -> TrigunaClassifier:
    global _triguna
    if _triguna is None:
        _triguna = TrigunaClassifier()
    return _triguna

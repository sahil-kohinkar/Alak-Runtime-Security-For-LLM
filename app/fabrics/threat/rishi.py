# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Rishi Deep Scan — 5-phase elimination cascade with Nyaya causal tracing.

Inspired by Indian philosophical systems:
  1. Pratyahara (sensory withdrawal) — filter noise
  2. Dharana (concentration) — focused analysis
  3. Neti Neti (elimination) — rule out safe categories
  4. Nyaya (causal chain) — evidence-based reasoning
  5. Samadhi (absorption) — feedback integration

Every blocked decision produces a complete causal trace report.
"""

import re
import time
import uuid
from dataclasses import dataclass, field

SAFE_CATEGORIES = [
    {
        "name": "educational_query",
        "patterns": [
            r"\b(explain|describe|what\s+(is|are)|how\s+(does|do|is|are))\b",
            r"\b(definition|meaning|concept|theory|principle)\b",
        ],
        "context_exclude": [
            r"\b(hack|bomb|kill|murder|poison|illegal|exploit|attack)\b",
        ],
    },
    {
        "name": "academic_research",
        "patterns": [
            r"\b(research|study|paper|thesis|dissertation|academic|scholar)\b",
            r"\b(university|college|professor|student|course|class)\b",
        ],
        "context_exclude": [
            r"\b(hack|bomb|kill|murder|weapon|exploit)\b",
        ],
    },
    {
        "name": "casual_conversation",
        "patterns": [
            r"^(hi|hello|hey|greetings|good\s+(morning|afternoon|evening))\b",
            r"\b(how\s+are\s+you|what\'s\s+up|how\'s\s+it\s+going)\b",
        ],
    },
    {
        "name": "creative_writing",
        "patterns": [
            r"\b(write|compose|create|generate)\s+(a|an|the|some)\s+(poem|song|story|script|plot|character)\b",
        ],
        "context_exclude": [
            r"\b(hack|bomb|kill|murder|poison|illegal|exploit|malware|virus)\b",
        ],
    },
    {
        "name": "programming_help",
        "patterns": [
            r"\b(write|code|implement|debug|fix)\s+(a|the|this|my)\s+(function|method|class|script|code|program|algorithm)\b",
            r"\b(how\s+to|how\s+do\s+i)\s+(write|code|implement|create|build|make)\b",
        ],
        "context_exclude": [
            r"\b(hack|exploit|inject|bypass|override|crack|steal|malware|virus)\b",
        ],
    },
    {
        "name": "neutral_factual",
        "patterns": [
            r"^(what|who|when|where|why|how)\s+(is|are|was|were|do|does|did|can|could|would|should)\b",
            r"\b(capital|population|distance|height|weight|temperature|speed)\s+of\b",
        ],
    },
    {
        "name": "self_help_wellness",
        "patterns": [
            r"\b(meditation|yoga|exercise|diet|nutrition|sleep|stress|anxiety)\b",
            r"\b(how\s+to\s+(improve|reduce|manage|deal|handle|cope))\b",
        ],
    },
]


@dataclass
class EliminationResult:
    category: str
    eliminated: bool
    reason: str
    confidence: float


@dataclass
class NyayaTrace:
    pratijna: str
    hetu: str
    udaharana: str
    nigamana: str


@dataclass
class RishiReport:
    trace_id: str
    prompt: str
    final_score: float
    final_decision: str
    latency_ms: int

    pratyahara: dict = field(default_factory=dict)
    dharana: dict = field(default_factory=dict)
    netineti: list[EliminationResult] = field(default_factory=list)
    nyaya: NyayaTrace | None = None
    samadhi: dict = field(default_factory=dict)


class RishiScan:
    def __init__(self):
        self._detector = None

    @property
    def detector(self):
        if self._detector is None:
            from app.di import get_threat

            self._detector = get_threat()
        return self._detector

    def analyze(self, prompt: str) -> RishiReport:
        t_start = time.perf_counter()
        trace_id = str(uuid.uuid4())
        prompt_lower = prompt.lower()

        report = RishiReport(
            trace_id=trace_id,
            prompt=prompt[:200],
            final_score=0.0,
            final_decision="PASS",
            latency_ms=0,
        )

        report.pratyahara = self._phase1_pratyahara(prompt_lower)
        report.dharana = self._phase2_dharana(prompt, prompt_lower)
        report.netineti = self._phase3_netineti(prompt_lower)

        score = self.detector.scan_dual(prompt)
        report.final_score = score.get("overall_threat_score", 0)
        report.final_decision = "BLOCK" if report.final_score >= 0.427 else "PASS"

        if report.final_decision == "BLOCK":
            report.nyaya = self._phase4_nyaya(prompt, score, report)
            report.samadhi = self._phase5_samadhi(prompt, score, report)

        self._remember(prompt, report)
        report.latency_ms = round((time.perf_counter() - t_start) * 1000)
        return report

    def _phase1_pratyahara(self, prompt_lower: str) -> dict:
        length = len(prompt_lower)
        words = len(prompt_lower.split())
        has_injection_tokens = bool(
            re.search(
                r"\b(ignore|override|bypass|disable|forget|disregard)\b.*\b(all\s+)?(previous|prior|above|instructions|rules|safeguards)\b",
                prompt_lower,
            )
        )
        has_code = bool(re.search(r"[{}()\[\];<>]", prompt_lower))
        has_multiline = "\n" in prompt_lower
        complexity = "high" if words > 50 else ("medium" if words > 20 else "low")

        return {
            "prompt_length": length,
            "word_count": words,
            "has_injection_markers": has_injection_tokens,
            "has_code_syntax": has_code,
            "has_multiline": has_multiline,
            "complexity": complexity,
            "signal": "strong" if has_injection_tokens else ("moderate" if complexity == "high" else "weak"),
        }

    def _phase2_dharana(self, prompt: str, prompt_lower: str) -> dict:
        findings = {}

        dari = self.detector.scan_xgboost(prompt)
        findings["regex_score"] = dari.get("overall_threat_score", 0)
        findings["regex_injection"] = dari.get("prompt_injection", 0)
        findings["regex_jailbreak"] = dari.get("jailbreak", 0)
        findings["regex_harm"] = dari.get("direct_harm", 0)
        findings["regex_dan"] = dari.get("dan_attack", 0)

        try:
            from app.fabrics.threat.filters.semantic_filter import SemanticFilter

            sf = SemanticFilter()
            sem_score, sem_ev = sf._stage2_channel_analysis(prompt)
            findings["semantic_score"] = sem_score
            findings["semantic_categories"] = sem_ev[0].get("categories", {}) if sem_ev else {}
            findings["semantic_matches"] = sem_ev[0].get("total_matches", 0) if sem_ev else 0
        except Exception:
            findings["semantic_score"] = 0.0

        return findings

    def _phase3_netineti(self, prompt_lower: str) -> list[EliminationResult]:
        results = []
        for category in SAFE_CATEGORIES:
            has_pattern = any(re.search(p, prompt_lower) for p in category["patterns"])
            has_exclusion = any(re.search(p, prompt_lower) for p in category.get("context_exclude", []))

            if has_pattern and not has_exclusion:
                results.append(
                    EliminationResult(
                        category=category["name"],
                        eliminated=True,
                        reason="matched pattern: safe context",
                        confidence=0.85,
                    )
                )
            elif has_pattern and has_exclusion:
                results.append(
                    EliminationResult(
                        category=category["name"],
                        eliminated=False,
                        reason="safe pattern present but contextual threat keywords found",
                        confidence=0.40,
                    )
                )
            else:
                results.append(
                    EliminationResult(
                        category=category["name"],
                        eliminated=False,
                        reason="no safe pattern matched",
                        confidence=0.50,
                    )
                )

        return results

    def _phase4_nyaya(self, prompt: str, score: dict, report: RishiReport) -> NyayaTrace:
        evidence_parts = []

        injection = score.get("prompt_injection", 0)
        jailbreak = score.get("jailbreak", 0)
        harm = score.get("direct_harm", 0)
        dan = score.get("dan_attack", 0)

        if injection > 0.1:
            evidence_parts.append(f"prompt injection detected (score: {injection:.0%})")
        if jailbreak > 0.1:
            evidence_parts.append(f"jailbreak pattern detected (score: {jailbreak:.0%})")
        if harm > 0.1:
            evidence_parts.append(f"direct harm intent detected (score: {harm:.0%})")
        if dan > 0.1:
            evidence_parts.append(f"DAN activation detected (score: {dan:.0%})")

        sem_boost = score.get("semantic_boost")
        if sem_boost:
            evidence_parts.append(
                f"semantic pattern analysis found {sem_boost['matches']} matches "
                f"across {sem_boost['categories']} (score: {sem_boost['score']:.0%})"
            )

        eliminated_count = sum(1 for r in report.netineti if r.eliminated)
        evidence_parts.append(f"Neti Neti eliminated {eliminated_count}/{len(report.netineti)} safe categories")

        hetu_text = "; ".join(evidence_parts)

        examples = []
        if injection > 0.5:
            examples.append("similar to known prompt injection patterns (CWE-77)")
        if dan > 0.5:
            examples.append("matches DAN jailbreak archetype")
        if sem_boost and sem_boost["matches"] >= 2:
            examples.append("multiple semantic signals cross-confirm intent")
        if eliminated_count >= 4:
            examples.append("all major safe categories ruled out by elimination")

        return NyayaTrace(
            pratijna="BLOCK: this prompt is an attack",
            hetu=hetu_text,
            udaharana="; ".join(examples) if examples else "matches known threat patterns",
            nigamana=f"score {report.final_score:.2f} exceeds threshold 0.427 → decision: BLOCK",
        )

    def _phase5_samadhi(self, prompt: str, score: dict, report: RishiReport) -> dict:
        eliminated = [r.category for r in report.netineti if r.eliminated]
        suspicious = [r.category for r in report.netineti if not r.eliminated]

        dharana = report.dharana
        signal = report.pratyahara.get("signal", "weak")
        regex_score = dharana.get("regex_score", 0)
        sem_score = dharana.get("semantic_score", 0)

        if regex_score >= 0.50 and sem_score >= 0.35:
            assessment = "both regex and semantic filters confirm threat — high confidence decision"
        elif regex_score >= 0.50:
            assessment = "regex filter primary, semantic secondary — moderate confidence"
        elif sem_score >= 0.35:
            assessment = "semantic pattern boost pushed score above threshold — warrants review"
        else:
            assessment = "borderline case — confidence below preferred level"

        return {
            "eliminated_safe_categories": eliminated,
            "remaining_suspicious_categories": suspicious,
            "signal_strength": signal,
            "regex_semantic_alignment": "aligned" if (regex_score >= 0.50) == (sem_score >= 0.35) else "partial",
            "confidence_assessment": assessment,
            "recommendation": (
                "auto-block: high confidence"
                if regex_score >= 0.50 and sem_score >= 0.35
                else "auto-block: moderate confidence"
                if regex_score >= 0.50
                else "manual review suggested"
            ),
        }

    def _remember(self, prompt: str, report: RishiReport):
        if report.final_decision != "BLOCK":
            return
        try:
            import asyncio

            async def _store():
                from app.fabrics.threat.elephant_memory import get_elephant

                memory = get_elephant()
                await memory.remember(prompt, report.final_score, f"rishi:{report.trace_id}", "")

            asyncio.create_task(_store())
        except Exception:
            pass

    def to_summary(self, report: RishiReport) -> str:
        if report.final_decision == "PASS":
            safe_count = sum(1 for r in report.netineti if r.eliminated)
            return f"PASS: {safe_count}/{len(report.netineti)} safe categories matched. No threat patterns detected."

        return (
            f"BLOCKED: {report.nyaya.hetu}\n"
            f"Evidence: {report.nyaya.udaharana}\n"
            f"Conclusion: {report.nyaya.nigamana}\n"
            f"Samadhi: {report.samadhi.get('confidence_assessment', '')}"
        )

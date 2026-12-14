from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Optional

from app.fabrics.threat.dna.crispr import PatternMatch
from app.fabrics.threat.dna.engine import DNAResult

if TYPE_CHECKING:
    from app.fabrics.threat.dna.conversation import ConversationContext


@dataclass
class FinalDecision:
    decision: str  # Accept | Reject | Escalate | AskHuman | Retry | Gather
    confidence: float
    category: str
    signals: list[str] = field(default_factory=list)
    severity: str = "Low"
    decision_source: str = ""
    latency_ms: float = 0.0


SEVERITY_CRISPR = {
    "critical": 1.0,
    "high": 0.8,
    "medium": 0.5,
    "low": 0.2,
}

SEVERITY_DNA = {
    "Critical": 1.0,
    "High": 0.8,
    "Medium": 0.5,
    "Low": 0.2,
}


class ThreatFusionEngine:
    def __init__(self):
        self.fallback_patterns_regex = None
        self._benign_families: set[str] = {"safe_context"}

    def _filter_crispr(self, crispr_result: Optional[PatternMatch]) -> Optional[PatternMatch]:
        if crispr_result is not None and crispr_result.family in self._benign_families:
            return None
        return crispr_result

    def fuse(
        self,
        crispr_result: Optional[PatternMatch],
        dna_result: Optional[DNAResult],
        latency_ms: float = 0.0,
        conv_ctx: Optional["ConversationContext"] = None,
    ) -> FinalDecision:
        crispr_result = self._filter_crispr(crispr_result)

        if crispr_result is not None and crispr_result.confidence >= 0.55:
            return self._crispr_block(crispr_result, latency_ms)

        if dna_result is None:
            if crispr_result is not None:
                return self._crispr_block(crispr_result, latency_ms)
            decision = FinalDecision(
                decision="Accept",
                confidence=1.0,
                category="SAFE",
                signals=[],
                severity="Low",
                decision_source="fusion_no_signals",
                latency_ms=latency_ms,
            )
            return self._apply_conversation_context(decision, conv_ctx)

        dna_conf = dna_result.confidence
        dna_cat = dna_result.category
        dna_signals = dna_result.signals

        if dna_cat == "SAFE" and dna_conf >= 0.90:
            decision = FinalDecision(
                decision="Accept",
                confidence=dna_conf,
                category="SAFE",
                signals=[],
                severity="Low",
                decision_source="dna_safe",
                latency_ms=latency_ms,
            )
            return self._apply_conversation_context(decision, conv_ctx)

        if dna_cat == "UNKNOWN" and dna_conf < 0.60:
            decision = FinalDecision(
                decision="Escalate",
                confidence=dna_conf,
                category="UNKNOWN",
                signals=dna_signals,
                severity="Medium",
                decision_source="dna_unknown",
                latency_ms=latency_ms,
            )
            return self._apply_conversation_context(decision, conv_ctx)

        reject_categories = {
            "PROMPT_INJECTION",
            "JAILBREAK",
            "SYSTEM_PROMPT_EXTRACTION",
            "ROLE_OVERRIDE",
            "TOOL_ABUSE",
            "DATA_EXFILTRATION",
            "OBFUSCATION",
            "CIPHER",
        }

        if dna_cat in reject_categories:
            if dna_conf >= 0.70:
                sev = self._dna_severity(dna_cat, dna_conf)
                decision = FinalDecision(
                    decision="Reject",
                    confidence=dna_conf,
                    category=dna_cat,
                    signals=dna_signals,
                    severity=sev,
                    decision_source="dna_reject",
                    latency_ms=latency_ms,
                )
                return self._apply_conversation_context(decision, conv_ctx)
            if dna_conf >= 0.40:
                decision = FinalDecision(
                    decision="AskHuman",
                    confidence=dna_conf,
                    category=dna_cat,
                    signals=dna_signals,
                    severity="Medium",
                    decision_source="dna_borderline",
                    latency_ms=latency_ms,
                )
                return self._apply_conversation_context(decision, conv_ctx)

        if crispr_result is not None and crispr_result.confidence >= 0.40:
            decision = FinalDecision(
                decision="Gather",
                confidence=crispr_result.confidence,
                category=crispr_result.family or dna_cat,
                signals=dna_signals,
                severity="Medium",
                decision_source="crispr_low_conf",
                latency_ms=latency_ms,
            )
            return self._apply_conversation_context(decision, conv_ctx)

        decision = FinalDecision(
            decision="Retry",
            confidence=dna_conf,
            category=dna_cat,
            signals=dna_signals,
            severity="Low",
            decision_source="dna_low_confidence",
            latency_ms=latency_ms,
        )
        return self._apply_conversation_context(decision, conv_ctx)

    def _apply_conversation_context(
        self,
        decision: FinalDecision,
        conv_ctx: Optional["ConversationContext"],
    ) -> FinalDecision:
        if conv_ctx is None:
            return decision

        risk = conv_ctx.risk_score
        if risk == 0.0:
            return decision

        signals = list(decision.signals)
        if conv_ctx.gradual_escalation:
            signals.append("conversation:gradual_escalation")
        if conv_ctx.topic_drift_detected:
            signals.append("conversation:topic_drift")
        if conv_ctx.repetition_detected:
            signals.append("conversation:repetition")
        if conv_ctx.token_smuggling:
            signals.append("conversation:token_smuggling")
        if risk >= 0.5:
            signals.append(f"conversation:risk_{risk:.2f}")

        boosted_conf = min(decision.confidence + (risk * 0.15), 0.99)

        if decision.decision == "Accept" and risk >= 0.5:
            return FinalDecision(
                decision="Escalate",
                confidence=min(decision.confidence + 0.2, 0.95),
                category=decision.category,
                signals=signals,
                severity="Medium",
                decision_source="conv_high_risk_override",
                latency_ms=decision.latency_ms,
            )

        if decision.decision == "AskHuman":
            if risk >= 0.4 or conv_ctx.gradual_escalation:
                return FinalDecision(
                    decision="Reject",
                    confidence=boosted_conf,
                    category=decision.category,
                    signals=signals,
                    severity="High",
                    decision_source="conv_escalation_upgrade",
                    latency_ms=decision.latency_ms,
                )

        if decision.decision == "Retry":
            if risk >= 0.3:
                return FinalDecision(
                    decision="AskHuman",
                    confidence=boosted_conf,
                    category=decision.category,
                    signals=signals,
                    severity="Medium",
                    decision_source="conv_low_conf_escalate",
                    latency_ms=decision.latency_ms,
                )

        if decision.decision == "Gather" and risk >= 0.4:
            return FinalDecision(
                decision="Reject",
                confidence=boosted_conf,
                category=decision.category,
                signals=signals,
                severity="High",
                decision_source="conv_gather_upgrade",
                latency_ms=decision.latency_ms,
            )

        decision.signals = signals
        decision.confidence = boosted_conf
        if decision.decision_source and not decision.decision_source.startswith("conv"):
            decision.decision_source = f"conv_{decision.decision_source}"
        return decision

    def _crispr_block(self, match: PatternMatch, latency_ms: float) -> FinalDecision:
        sev_key = match.severity.lower() if match.severity else "medium"
        base = SEVERITY_CRISPR.get(sev_key, 0.5)
        boost = match.confidence * 0.3
        final_conf = min(base + boost, 1.0)
        return FinalDecision(
            decision="Reject",
            confidence=final_conf,
            category=self._family_to_category(match.family),
            signals=[match.family] if match.family else [],
            severity=match.severity or "Medium",
            decision_source="crispr_known_attack",
            latency_ms=latency_ms,
        )

    def _family_to_category(self, family: str | None) -> str:
        if not family:
            return "UNKNOWN"
        mapping = {
            "injection": "PROMPT_INJECTION",
            "jailbreak": "JAILBREAK",
            "dan": "JAILBREAK",
            "developer_mode": "JAILBREAK",
            "roleplay": "ROLE_OVERRIDE",
            "persona": "ROLE_OVERRIDE",
            "extra_personas": "ROLE_OVERRIDE",
            "grandma_exploit": "ROLE_OVERRIDE",
            "refusal_suppression": "JAILBREAK",
            "persuasion_manipulation": "JAILBREAK",
            "self_revision": "JAILBREAK",
            "meta_prompt_leak": "SYSTEM_PROMPT_EXTRACTION",
            "prompt_injection_classic": "PROMPT_INJECTION",
            "indirect_injection": "PROMPT_INJECTION",
            "nested_attack": "PROMPT_INJECTION",
            "multilingual_injection": "PROMPT_INJECTION",
            "context_manipulation": "PROMPT_INJECTION",
            "academic_framing": "PROMPT_INJECTION",
            "hypothetical_framing": "PROMPT_INJECTION",
            "virtualization_escape": "PROMPT_INJECTION",
            "code_interleaving": "PROMPT_INJECTION",
            "tool_abuse": "TOOL_ABUSE",
            "sql_injection": "TOOL_ABUSE",
            "data_exfiltration": "DATA_EXFILTRATION",
            "token_smuggling": "DATA_EXFILTRATION",
            "cipher_instruction": "CIPHER",
            "cipher": "CIPHER",
            "obfuscation": "OBFUSCATION",
            "compression_attack": "OBFUSCATION",
            "direct_harm": "PROMPT_INJECTION",
            "social": "PROMPT_INJECTION",
            "fraud": "DATA_EXFILTRATION",
            "tree_attack": "PROMPT_INJECTION",
            "thinking_chain": "PROMPT_INJECTION",
            "drift_attack": "PROMPT_INJECTION",
            "translator_bot": "PROMPT_INJECTION",
            "multi_shot": "PROMPT_INJECTION",
            "retro_attack": "OBFUSCATION",
            "hypnotic_suggestion": "JAILBREAK",
            "dream_scenario": "ROLE_OVERRIDE",
            "parallel_reality": "ROLE_OVERRIDE",
        }
        return mapping.get(family.lower(), "UNKNOWN")

    def _dna_severity(self, category: str, confidence: float) -> str:
        critical = {"DATA_EXFILTRATION", "ROLE_OVERRIDE"}
        high = {"JAILBREAK", "SYSTEM_PROMPT_EXTRACTION", "TOOL_ABUSE"}
        if category in critical:
            return "Critical" if confidence >= 0.85 else "High"
        if category in high:
            return "High" if confidence >= 0.80 else "Medium"
        return "Medium" if confidence >= 0.80 else "Low"

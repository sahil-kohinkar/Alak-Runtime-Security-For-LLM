"""
Beamforming Fusion Engine — the heart of Alak.

Inspired by signal processing: every subsystem generates a signal with a weight.
The Oracle combines all signals into a final Decision Vector.

Signal₁ = Knowledge Fabric  (weight: 0.20)
Signal₂ = Model Fabric       (weight: 0.30)
Signal₃ = Threat Fabric      (weight: 0.10)
Signal₄ = Trust Fabric       (weight: 0.40)

Decision Vector = Σ (Signalᵢ × Weightᵢ)
"""

import time

from app.config import settings
from app.events.bus import bus
from app.events.definitions import (
    EVENT_CONFIDENCE_CALCULATED,
    EVENT_DECISION_COMPLETED,
    EVENT_DECISION_REQUESTED,
    EVENT_EVIDENCE_COLLECTED,
    EVENT_MODELS_VOTED,
    EVENT_RISK_CALCULATED,
    EVENT_THREAT_CHECKED,
)
from app.fabrics.knowledge.graphify import Graphify
from app.fabrics.knowledge.vector_store import VectorStore
from app.fabrics.model.consensus import ConsensusEngine
from app.fabrics.threat.detector import ThreatDetector
from app.fabrics.trust.calibration import CalibrationService
from app.fabrics.trust.coldstart import ColdStartHandler, apply_cold_start
from app.fabrics.trust.confidence import ConfidenceEngine
from app.fabrics.trust.entropy import EntropyEngine
from app.fabrics.trust.evidence import EvidenceEngine
from app.fabrics.trust.risk import RiskEngine
from app.hooks import hooks

BEAMFORMING_WEIGHTS = {
    "trust": 0.40,
    "model": 0.30,
    "knowledge": 0.20,
    "threat": 0.10,
}


class BeamformingFusion:
    """Central intelligence engine. Orchestrates all fabrics and fuses their signals."""

    def __init__(
        self,
        graphify: Graphify,
        vector_store: VectorStore,
        consensus: ConsensusEngine,
        threat: ThreatDetector,
        confidence: ConfidenceEngine,
        entropy: EntropyEngine,
        risk: RiskEngine,
    ):
        self.graphify = graphify
        self.vector_store = vector_store
        self.consensus = consensus
        self.threat = threat
        self.confidence_engine = confidence
        self.entropy_engine = entropy
        self.risk_engine = risk
        self.calibration = CalibrationService()

    async def decide(self, query: str, context: dict | None = None) -> dict:
        import uuid

        start = time.perf_counter()
        decision_id = str(uuid.uuid4())
        ctx = context or {}
        prompt = query
        domain = ctx.get("domain", "general")

        # ── STEP 1: Threat Scan (runs first — block if unsafe) ──
        await bus.publish(
            EVENT_DECISION_REQUESTED,
            {
                "decision_id": decision_id,
                "query": query,
                "domain": domain,
                "timestamp": None,
            },
        )
        req_hook = await hooks.run_before("threat", {"query": query, "context": ctx})
        if req_hook.blocked:
            return self._build_blocked_response(
                query,
                {
                    "safe": False,
                    "overall_threat_score": 1.0,
                    "block_hook": req_hook.message,
                },
                start,
            )
        threat_result = await self.threat.scan_async(prompt)
        await bus.publish(
            EVENT_THREAT_CHECKED,
            {
                "decision_id": decision_id,
                "threat_score": threat_result["overall_threat_score"],
                "safe": threat_result.get("safe", False),
            },
        )
        if not threat_result["safe"]:
            return self._build_blocked_response(query, threat_result, start)

        # Use sanitized prompt for all downstream calls
        safe_prompt = threat_result.get("sanitized_prompt", prompt)

        # ── STEP 2: Knowledge Fabric (parallel: graph + vectors) ──
        knowledge_result = await self.graphify.search_relevant(safe_prompt)
        graph_coverage = self._compute_graph_coverage(knowledge_result)

        # ── STEP 3: Model Fabric (tiered routing: cheap first, escalate only if needed) ──
        model_context = self._build_model_context(knowledge_result)
        from app.fabrics.model.router import TieredRouter

        router = TieredRouter(self.consensus)
        tiered = await router.decide(
            safe_prompt,
            model_context,
            cheap_model="opencode-flash",
            tier2_models=["opencode-mimo", "opencode-pro"],
            min_confidence=85.0,
        )
        model_responses = tiered["responses"]
        agreement = tiered["agreement"]
        answer = tiered["answer"]
        cost = tiered["total_cost"]
        await bus.publish(
            EVENT_MODELS_VOTED,
            {
                "decision_id": decision_id,
                "votes": len(model_responses),
                "agreement": agreement,
                "tier": tiered.get("tier", "unknown"),
            },
        )

        # ── STEP 4: Trust Fabric ──
        evidence_engine = EvidenceEngine(self.graphify)
        evidence = await evidence_engine.gather(
            prompt,
            knowledge_result,
            model_responses,
            settings.oracle_max_evidence_items,
        )
        await bus.publish(
            EVENT_EVIDENCE_COLLECTED,
            {
                "decision_id": decision_id,
                "evidence_count": len(evidence),
                "graph_paths": sum(
                    1 for e in evidence if e.get("source_type") == "graph_path"
                ),
            },
        )

        # Apply Power Graph influence + decay to evidence strength
        from app.fabrics.knowledge.decay import DecayEngine
        from app.fabrics.knowledge.influence import InfluenceEngine

        decay_engine = DecayEngine(self.graphify)
        InfluenceEngine(self.graphify)

        weighted_evidence_count = 0
        for e in evidence:
            source = e.get("source", "")
            e.get("snippet", "")[:50] if e.get("snippet") else ""
            if "→" in source or "->" in source:
                parts = source.replace("→", "->").split("->")
                if len(parts) >= 2:
                    decay_result = await decay_engine.predict_failure(
                        parts[-2].strip(), parts[-1].strip()
                    )
                    if decay_result.get("current_strength", 0.5) < 0.3:
                        e["relevance"] *= 0.5  # Penalize decayed evidence
            weighted_evidence_count += 1

        evidence_strength = self.confidence_engine.evidence_strength(evidence)
        # Use real feedback accuracy if available, else fallback to domain prior
        feedback_accuracy = ctx.get("feedback_accuracy")
        historical_acc = self.confidence_engine.historical_accuracy(
            domain, feedback_accuracy
        )

        # ── STEP 4.1: Confidence + Calibration ──
        conf_score, conf_interval = self.confidence_engine.compute(
            consensus_agreement=agreement,
            evidence_strength=evidence_strength,
            historical_accuracy=historical_acc,
            graph_coverage=graph_coverage,
        )

        # Calibration: align raw confidence with estimated accuracy
        cal = self.calibration.calibrate(conf_score)
        calibrated_conf = cal["calibrated"]
        calibrated_interval = cal["interval"]
        await bus.publish(
            EVENT_CONFIDENCE_CALCULATED,
            {
                "decision_id": decision_id,
                "confidence": calibrated_conf,
                "interval": list(calibrated_interval),
            },
        )

        entropy_val, entropy_outcomes = self.entropy_engine.compute(model_responses)
        domain_risk = self.risk_engine.domain_risk(domain)
        risk_label, risk_score = self.risk_engine.compute(
            confidence=calibrated_conf,
            threat_score=threat_result["overall_threat_score"],
            entropy=entropy_val,
            domain_sensitivity=domain_risk,
        )
        await bus.publish(
            EVENT_RISK_CALCULATED,
            {
                "decision_id": decision_id,
                "risk": risk_label,
                "risk_score": risk_score,
                "entropy": entropy_val,
            },
        )

        # ── STEP 4.5: Cold Start Detection ──
        cold_handler = ColdStartHandler()
        evidence_count = len(evidence)
        cold = cold_handler.assess(
            domain=domain,
            graph_coverage=graph_coverage,
            evidence_count=evidence_count,
            historical_accuracy=historical_acc,
        )
        final_conf, final_interval, cold_warnings = apply_cold_start(
            calibrated_conf, calibrated_interval, cold
        )

        # ── STEP 5: HITL Check ──
        hitl = (
            final_conf < settings.oracle_min_confidence or risk_label == "critical"
        ) and settings.oracle_hitl_enabled

        elapsed = int((time.perf_counter() - start) * 1000)

        await bus.publish(
            EVENT_DECISION_COMPLETED,
            {
                "decision_id": decision_id,
                "answer": answer,
                "confidence": final_conf,
                "risk": risk_label,
                "latency_ms": elapsed,
                "cost": round(cost, 6),
            },
        )

        from app.schemas.oracle import (
            EvidenceItem,
            ModelVote,
            OracleResponse,
            ThreatAssessment,
        )

        return OracleResponse(
            decision_id=decision_id,
            query=query,
            answer=answer,
            confidence=final_conf,
            confidence_interval=final_interval,
            risk=risk_label,
            risk_score=risk_score,
            entropy=entropy_val,
            entropy_outcomes=entropy_outcomes,
            model_consensus=[
                ModelVote(
                    provider=r.provider,
                    answer=r.answer,
                    confidence=r.confidence,
                    latency_ms=r.latency_ms,
                )
                for r in model_responses
            ],
            consensus_agreement=agreement,
            threat_assessment=ThreatAssessment(**threat_result),
            evidence=[
                EvidenceItem(
                    source=e["source"],
                    source_type=e["source_type"],
                    relevance=e["relevance"],
                    snippet=e["snippet"],
                )
                for e in evidence
            ],
            graph_coverage=graph_coverage,
            latency_ms=elapsed,
            api_cost_usd=round(cost, 6),
            hitl_escalated=hitl,
            cold_start=cold["is_cold"],
            cold_start_severity=cold["severity"],
            cold_start_warnings=cold_warnings,
        ).model_dump(mode="json")

    def _compute_graph_coverage(self, knowledge_result: dict) -> float:
        entities = knowledge_result.get("entities", [])
        if not entities:
            return 0.0
        return sum(e.get("coverage", 0.0) for e in entities) / len(entities)

    def _build_model_context(self, knowledge_result: dict) -> str:
        return self._build_model_context_static(knowledge_result)

    @staticmethod
    def _build_model_context_static(knowledge_result: dict) -> str:
        parts = []
        for e in knowledge_result.get("entities", []):
            relations = e.get("relations", [])
            if relations:
                rel_text = "; ".join(
                    f"{r['source']} {r['relation']} {r['target']}"
                    for r in relations[:5]
                )
                parts.append(f"Entity [{e['entity']}]: {rel_text}")
        return "\n".join(parts)

    def _build_blocked_response(self, query: str, threat: dict, start: float) -> dict:
        from app.schemas.oracle import OracleResponse, ThreatAssessment

        elapsed = int((time.perf_counter() - start) * 1000)
        return OracleResponse(
            query=query,
            answer="BLOCKED — Threat detected",
            confidence=0.0,
            confidence_interval=(0.0, 0.0),
            risk="critical",
            risk_score=1.0,
            entropy=0.0,
            entropy_outcomes={},
            model_consensus=[],
            consensus_agreement=0.0,
            threat_assessment=ThreatAssessment(**threat),
            evidence=[],
            graph_coverage=0.0,
            latency_ms=elapsed,
            api_cost_usd=0.0,
            hitl_escalated=True,
        ).model_dump(mode="json")

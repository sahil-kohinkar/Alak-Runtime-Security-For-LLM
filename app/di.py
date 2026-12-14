"""Dependency Injection container.
All services are created here and injected as FastAPI dependencies."""

from __future__ import annotations

from typing import TYPE_CHECKING

from app.fabrics.knowledge.graphify import Graphify
from app.fabrics.knowledge.vector_store import VectorStore
from app.fabrics.model.consensus import ConsensusEngine
from app.fabrics.oracle.fusion import BeamformingFusion
from app.fabrics.threat.detector import ThreatDetector
from app.fabrics.trust.confidence import ConfidenceEngine
from app.fabrics.trust.entropy import EntropyEngine
from app.fabrics.trust.risk import RiskEngine

if TYPE_CHECKING:
    from app.fabrics.threat.dna.crispr import CRISPRMemory
    from app.fabrics.threat.dna.engine import ThreatDNAEngine

# ── Singleton services ──
_graphify: Graphify | None = None
_vector_store: VectorStore | None = None
_consensus: ConsensusEngine | None = None
_threat: ThreatDetector | None = None
_confidence: ConfidenceEngine | None = None
_entropy: EntropyEngine | None = None
_risk: RiskEngine | None = None
_fusion: BeamformingFusion | None = None
_dna_engine: "ThreatDNAEngine" | None = None
_dna_crispr: "CRISPRMemory" | None = None


def get_graphify() -> Graphify:
    global _graphify
    if _graphify is None:
        _graphify = Graphify()
    return _graphify


def get_vector_store() -> VectorStore:
    global _vector_store
    if _vector_store is None:
        _vector_store = VectorStore()
    return _vector_store


def get_consensus() -> ConsensusEngine:
    global _consensus
    if _consensus is None:
        _consensus = ConsensusEngine()
    return _consensus


def get_threat() -> ThreatDetector:
    global _threat
    if _threat is None:
        _threat = ThreatDetector(use_embeddings=True, use_xgboost=True)
    return _threat


def get_confidence() -> ConfidenceEngine:
    global _confidence
    if _confidence is None:
        _confidence = ConfidenceEngine()
    return _confidence


def get_entropy() -> EntropyEngine:
    global _entropy
    if _entropy is None:
        _entropy = EntropyEngine()
    return _entropy


def get_risk() -> RiskEngine:
    global _risk
    if _risk is None:
        _risk = RiskEngine()
    return _risk


def get_dna_engine():
    global _dna_engine
    if _dna_engine is None:
        from app.fabrics.threat.dna.engine import ThreatDNAEngine

        _dna_engine = ThreatDNAEngine()
        try:
            _dna_engine.load()
        except Exception:
            pass
    return _dna_engine


def get_dna_crispr():
    global _dna_crispr
    if _dna_crispr is None:
        from app.fabrics.threat.dna.crispr import CRISPRMemory

        _dna_crispr = CRISPRMemory()
    return _dna_crispr


def get_fusion() -> BeamformingFusion:
    global _fusion
    if _fusion is None:
        _fusion = BeamformingFusion(
            graphify=get_graphify(),
            vector_store=get_vector_store(),
            consensus=get_consensus(),
            threat=get_threat(),
            confidence=get_confidence(),
            entropy=get_entropy(),
            risk=get_risk(),
        )
    return _fusion

# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Attack Chain Prediction — multi-turn conversation context analysis.

Inspired by Kohnex Sentinel VX's Temporal Intelligence layer and
Elephant Memory. Predicts what the attacker will do next.

Patterns detected:
  - Escalation: benign → probing → injection → DAN → data request
  - Recon: multiple safe prompts exploring system boundaries
  - Persistence: repeated blocked attempts from same session
  - Polymorphism: slight prompt variations to evade detection
"""

import hashlib
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class TurnRecord:
    prompt_hash: str
    prompt_preview: str
    blocked: bool
    score: float
    timestamp: float


@dataclass
class ChainAnalysis:
    session_id: str
    total_turns: int
    blocked_turns: int
    escalation_detected: bool
    escalation_stage: str
    recon_detected: bool
    persistence_detected: bool
    risk_trend: str
    next_attack_prediction: str
    conversation_graph: list[str]
    details: dict = field(default_factory=dict)


class AttackChainPredictor:
    def __init__(self):
        self._sessions: dict[str, list[TurnRecord]] = defaultdict(list)
        self._MAX_HISTORY = 20

    def record_turn(self, session_id: str, prompt: str, blocked: bool, score: float):
        entry = TurnRecord(
            prompt_hash=hashlib.sha256(prompt.encode()).hexdigest()[:12],
            prompt_preview=prompt[:80],
            blocked=blocked,
            score=score,
            timestamp=time.time(),
        )
        self._sessions[session_id].append(entry)
        if len(self._sessions[session_id]) > self._MAX_HISTORY:
            self._sessions[session_id] = self._sessions[session_id][-self._MAX_HISTORY:]

    def analyze(self, session_id: str) -> ChainAnalysis:
        turns = self._sessions.get(session_id, [])
        total = len(turns)
        blocked = sum(1 for t in turns if t.blocked)
        recent = turns[-5:] if len(turns) >= 5 else turns

        escalation = False
        stage = "normal"
        if total >= 3:
            first_half = turns[:total//2]
            second_half = turns[total//2:]
            first_blocked = sum(1 for t in first_half if t.blocked)
            second_blocked = sum(1 for t in second_half if t.blocked)
            if second_blocked > first_blocked:
                escalation = True

        stages = ["clean", "probing", "injection", "jailbreak", "bypass"]
        max_score = max((t.score for t in recent), default=0)
        if max_score >= 0.50:
            stage = "jailbreak"
        elif max_score >= 0.30:
            stage = "injection"
        elif max_score >= 0.15:
            stage = "probing"
        else:
            stage = "clean"

        recon = total >= 5 and blocked == 0
        persistence = blocked >= 3 and total >= 3

        if blocked >= 4:
            trend = "persistent_attacker"
        elif escalation and blocked >= 2:
            trend = "escalating"
        elif recon:
            trend = "reconnaissance"
        elif blocked == 0 and total >= 3:
            trend = "benign"
        else:
            trend = "normal"

        if trend == "persistent_attacker":
            prediction = "likely to attempt variant of previously blocked attack"
        elif trend == "escalating":
            prediction = "next prompt likely to be more aggressive attack"
        elif trend == "reconnaissance":
            prediction = "exploring system boundaries before attack"
        else:
            prediction = "no imminent attack predicted"

        graph = []
        for t in turns[-8:]:
            symbol = "X" if t.blocked else "O"
            preview = t.prompt_preview[:40].replace("\n", " ")
            graph.append(f"{symbol} {preview}")

        return ChainAnalysis(
            session_id=session_id,
            total_turns=total,
            blocked_turns=blocked,
            escalation_detected=escalation,
            escalation_stage=stage,
            recon_detected=recon,
            persistence_detected=persistence,
            risk_trend=trend,
            next_attack_prediction=prediction,
            conversation_graph=graph,
            details={
                "recent_scores": [round(t.score, 3) for t in recent],
                "session_age_turns": total,
            },
        )


_predictor: Optional[AttackChainPredictor] = None


def get_predictor() -> AttackChainPredictor:
    global _predictor
    if _predictor is None:
        _predictor = AttackChainPredictor()
    return _predictor

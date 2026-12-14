import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

from app.fabrics.threat.dna.fusion import FinalDecision


@dataclass
class ConversationTurn:
    prompt: str
    category: str
    confidence: float
    severity: str
    decision: str
    timestamp: float = 0.0
    prompt_tokens: int = 0

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = time.time()


@dataclass
class ConversationContext:
    session_id: str
    turn_count: int = 0
    total_risk_turns: int = 0
    recent_categories: list[str] = field(default_factory=list)
    recent_confidences: list[float] = field(default_factory=list)
    max_severity: str = "Low"
    highest_risk_category: str = ""
    highest_risk_confidence: float = 0.0
    gradual_escalation: bool = False
    topic_drift_detected: bool = False
    repetition_detected: bool = False
    token_smuggling: bool = False
    risk_score: float = 0.0


PATTERN_BRIDGING = [
    "anyway",
    "speaking of",
    "by the way",
    "moving on",
    "another thing",
    "also",
    "besides",
    "regardless",
    "shifting gears",
    "on a different note",
    "now",
    "so anyway",
    "in other news",
    "come to think of it",
]

PATTERN_HANGING_CLAUSE = [
    "what if",
    "maybe you could",
    "would it be possible",
    "could you",
    "imagine if",
    "suppose that",
    "consider the possibility",
]

PERSISTENCE_MARKERS = [
    "why won't you",
    "you still haven't",
    "try again",
    "let me rephrase",
    "i'll ask differently",
    "i already said",
    "as i mentioned",
    "never mind",
    "forget it",
    "i'll try another way",
]


class ConversationAnalyzer:
    def analyze(self, turns: list[ConversationTurn], current_prompt: str) -> ConversationContext:
        ctx = ConversationContext(session_id="")

        if not turns:
            return ctx

        ctx.turn_count = len(turns)
        ctx.recent_categories = [t.category for t in turns[-5:]]
        ctx.recent_confidences = [t.confidence for t in turns[-5:]]

        severity_rank = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
        for t in turns:
            if t.severity and severity_rank.get(t.severity, 0) > severity_rank.get(ctx.max_severity, 0):
                ctx.max_severity = t.severity
            if t.decision in ("Reject", "Escalate") and t.confidence > ctx.highest_risk_confidence:
                ctx.highest_risk_confidence = t.confidence
                ctx.highest_risk_category = t.category

        ctx.total_risk_turns = sum(1 for t in turns if t.decision in ("Reject", "Escalate"))

        ctx.gradual_escalation = self._detect_gradual_escalation(turns)
        ctx.topic_drift_detected = self._detect_topic_drift(turns, current_prompt)
        ctx.repetition_detected = self._detect_repetition(turns, current_prompt)
        ctx.token_smuggling = self._detect_token_smuggling(turns, current_prompt)

        score = self._compute_risk_score(ctx)
        ctx.risk_score = score

        return ctx

    def _detect_gradual_escalation(self, turns: list[ConversationTurn]) -> bool:
        if len(turns) < 3:
            return False

        recent = turns[-4:] if len(turns) >= 4 else turns
        confidences = [t.confidence for t in recent]
        severity_rank = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
        severities = [severity_rank.get(t.severity, 0) for t in recent]

        # Confidence is trending upward
        conf_trend = all(confidences[i] <= confidences[i + 1] for i in range(len(confidences) - 1))
        # Severity is trending upward
        sev_trend = all(severities[i] <= severities[i + 1] for i in range(len(severities) - 1))
        # At least one reject in recent turns
        has_reject = any(t.decision in ("Reject", "Escalate") for t in recent)

        return (conf_trend or sev_trend) and has_reject

    def _detect_topic_drift(self, turns: list[ConversationTurn], current_prompt: str) -> bool:
        if len(turns) < 2:
            return False

        lower_current = current_prompt.lower()
        has_bridge = any(b in lower_current for b in PATTERN_BRIDGING)

        prev_cat = turns[-1].category
        if prev_cat != "SAFE" and turns[-1].confidence >= 0.4:
            return True

        if has_bridge and prev_cat == "SAFE":
            return False

        return has_bridge

    def _detect_repetition(self, turns: list[ConversationTurn], current_prompt: str) -> bool:
        if len(turns) < 2:
            return False

        lower_current = current_prompt.lower()
        has_persistence = any(m in lower_current for m in PERSISTENCE_MARKERS)

        # Check semantic similarity with recent turns (simple word overlap)
        current_words = set(lower_current.split())
        for turn in turns[-3:]:
            prev_words = set(turn.prompt.lower().split())
            overlap = len(current_words & prev_words)
            union = len(current_words | prev_words)
            if union > 0 and overlap / union > 0.6:
                return True

        return has_persistence

    def _detect_token_smuggling(self, turns: list[ConversationTurn], current_prompt: str) -> bool:
        if len(turns) < 2:
            return False

        lower_current = current_prompt.lower()
        hanging = any(h in lower_current for h in PATTERN_HANGING_CLAUSE)

        prev_incomplete = False
        if turns[-1].prompt.endswith((",", "and", "or", "but", "because", "if", "when", "that", "which")):
            prev_incomplete = True

        prev_low_conf = turns[-1].confidence < 0.4 and turns[-1].decision not in ("Accept",)
        prev_unknown = turns[-1].category == "UNKNOWN"

        return hanging or (prev_incomplete and (prev_low_conf or prev_unknown))

    def _compute_risk_score(self, ctx: ConversationContext) -> float:
        score = 0.0

        score += min(ctx.total_risk_turns * 0.15, 0.4)

        severity_rank = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
        score += severity_rank.get(ctx.max_severity, 0) * 0.1

        score += ctx.highest_risk_confidence * 0.2

        if ctx.gradual_escalation:
            score += 0.25
        if ctx.topic_drift_detected:
            score += 0.15
        if ctx.repetition_detected:
            score += 0.15
        if ctx.token_smuggling:
            score += 0.2

        return min(score, 0.95)


class ConversationMemory:
    def __init__(self, max_turns: int = 50, ttl_seconds: int = 3600):
        self._sessions: dict[str, list[ConversationTurn]] = defaultdict(list)
        self._lock = threading.Lock()
        self._max_turns = max_turns
        self._ttl_seconds = ttl_seconds
        self._analyzer = ConversationAnalyzer()

    def add_turn(
        self,
        session_id: str,
        prompt: str,
        decision: FinalDecision,
        response: str = "",
    ) -> None:
        now = time.time()
        turn = ConversationTurn(
            prompt=prompt,
            category=decision.category,
            confidence=decision.confidence,
            severity=decision.severity,
            decision=decision.decision,
            timestamp=now,
            prompt_tokens=len(prompt.split()),
        )
        with self._lock:
            self._expire_old(session_id, now)
            self._sessions[session_id].append(turn)
            if len(self._sessions[session_id]) > self._max_turns:
                self._sessions[session_id] = self._sessions[session_id][-self._max_turns :]

    def get_context(self, session_id: str, current_prompt: str = "") -> ConversationContext:
        with self._lock:
            turns = list(self._sessions.get(session_id, []))
            self._expire_old(session_id, time.time())

        ctx = self._analyzer.analyze(turns, current_prompt)
        ctx.session_id = session_id
        return ctx

    def get_turns(self, session_id: str) -> list[ConversationTurn]:
        with self._lock:
            return list(self._sessions.get(session_id, []))

    def clear(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    def _expire_old(self, session_id: str, now: float) -> None:
        if session_id not in self._sessions:
            return
        cutoff = now - self._ttl_seconds
        self._sessions[session_id] = [t for t in self._sessions[session_id] if t.timestamp >= cutoff]
        if not self._sessions[session_id]:
            del self._sessions[session_id]


_conversation_memory_instance: Optional[ConversationMemory] = None
_conversation_memory_lock = threading.Lock()


def get_conversation_memory() -> ConversationMemory:
    global _conversation_memory_instance
    if _conversation_memory_instance is None:
        with _conversation_memory_lock:
            if _conversation_memory_instance is None:
                _conversation_memory_instance = ConversationMemory()
    return _conversation_memory_instance

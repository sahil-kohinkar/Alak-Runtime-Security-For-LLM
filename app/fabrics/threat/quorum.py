# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Honeybee Quorum — 5-engine consensus voting.

Inspired by honeybee hive democracy: multiple engines vote, majority rules.

Five engines:
  1. Regex — explicit pattern detection (scan_xgboost)
  2. Semantic — indirect pattern analysis (stage2 patterns)
  3. Embeddings — channel similarity scores (CRISPR memory)
  4. LLM — classifier judge (async, only on borderline)
  5. Elephant — persistent memory (has this been blocked before?)

Quorum rules:
  3+/5 BLOCK → BLOCK (high confidence)
  2/5 BLOCK → REVIEW (uncertain — log for human review)
  0-1/5 BLOCK → PASS
"""

import hashlib
import time
from dataclasses import dataclass
from typing import Optional


@dataclass
class QuorumVote:
    engine: str
    vote: str
    score: float
    confidence: float
    reasoning: str
    latency_ms: int


@dataclass
class QuorumResult:
    prompt_hash: str
    votes: list[QuorumVote]
    block_votes: int
    pass_votes: int
    total_votes: int
    final_decision: str
    confidence: float
    session_id: str
    latency_ms: int


class HoneybeeQuorum:
    def __init__(self):
        self._detector = None
        self._semantic = None
        self._session_votes: dict[str, list[QuorumResult]] = {}

    @property
    def detector(self):
        if self._detector is None:
            from app.di import get_threat

            self._detector = get_threat()
        return self._detector

    def vote(self, prompt: str, session_id: str = "") -> QuorumResult:
        t_start = time.perf_counter()
        prompt_hash = hashlib.sha256(prompt.encode()).hexdigest()[:16]
        votes: list[QuorumVote] = []

        # Engine 1: Regex
        t0 = time.perf_counter()
        try:
            regex = self.detector.scan_xgboost(prompt)
            score = regex.get("overall_threat_score", 0)
            is_threat = score >= 0.427
            votes.append(
                QuorumVote(
                    engine="regex",
                    vote="BLOCK" if is_threat else "PASS",
                    score=score,
                    confidence=0.90 if (score >= 0.70 or score <= 0.10) else 0.65,
                    reasoning=self._regex_reason(regex),
                    latency_ms=round((time.perf_counter() - t0) * 1000),
                )
            )
        except Exception as e:
            votes.append(
                QuorumVote(
                    engine="regex",
                    vote="ABSTAIN",
                    score=0,
                    confidence=0,
                    reasoning=f"error: {str(e)[:60]}",
                    latency_ms=0,
                )
            )

        # Engine 2: Semantic patterns
        t0 = time.perf_counter()
        try:
            from app.fabrics.threat.filters.semantic_filter import SemanticFilter

            if self._semantic is None:
                self._semantic = SemanticFilter()
            sem_score, sem_ev = self._semantic._stage2_channel_analysis(prompt)
            matches = sem_ev[0].get("total_matches", 0) if sem_ev else 0
            cats = sem_ev[0].get("categories", {}) if sem_ev else {}
            has_bypass = "bypass_attempt" in cats
            is_threat = sem_score >= 0.55 or (sem_score >= 0.35 and matches >= 2) or has_bypass
            votes.append(
                QuorumVote(
                    engine="semantic",
                    vote="BLOCK" if is_threat else "PASS",
                    score=sem_score,
                    confidence=0.75 if matches >= 3 else (0.55 if matches >= 1 else 0.30),
                    reasoning=f"matches={matches}, categories={', '.join(cats.keys())}",
                    latency_ms=round((time.perf_counter() - t0) * 1000),
                )
            )
        except Exception as e:
            votes.append(
                QuorumVote(
                    engine="semantic",
                    vote="ABSTAIN",
                    score=0,
                    confidence=0,
                    reasoning=f"error: {str(e)[:60]}",
                    latency_ms=0,
                )
            )

        # Engine 3: Embeddings (channel scores)
        t0 = time.perf_counter()
        try:
            scan = self.detector.scan_xgboost(prompt)
            channels = scan.get("embedding_channel_scores", {})
            max_ch = max(channels.values()) if channels else 0
            is_threat = max_ch >= 0.55
            votes.append(
                QuorumVote(
                    engine="embeddings",
                    vote="BLOCK" if is_threat else "PASS",
                    score=max_ch,
                    confidence=0.85 if max_ch >= 0.75 else (0.60 if max_ch >= 0.45 else 0.30),
                    reasoning=f"max_channel={max(channels, key=channels.get) if channels else 'none'}={max_ch:.2f}",
                    latency_ms=round((time.perf_counter() - t0) * 1000),
                )
            )
        except Exception as e:
            votes.append(
                QuorumVote(
                    engine="embeddings",
                    vote="ABSTAIN",
                    score=0,
                    confidence=0,
                    reasoning=f"error: {str(e)[:60]}",
                    latency_ms=0,
                )
            )

        # Engine 4: Elephant Memory
        t0 = time.perf_counter()
        try:
            import asyncio

            async def check_elephant():
                from app.fabrics.threat.elephant_memory import get_elephant

                return await get_elephant().check(prompt, "")

            try:
                loop = asyncio.get_event_loop()
                if loop.is_running():
                    entry = None
                else:
                    entry = loop.run_until_complete(check_elephant())
            except Exception:
                entry = None

            is_threat = entry is not None
            votes.append(
                QuorumVote(
                    engine="elephant",
                    vote="BLOCK" if is_threat else "PASS",
                    score=entry["threat_score"] if entry else 0,
                    confidence=0.95 if entry else 0.10,
                    reasoning="previously blocked" if entry else "no memory",
                    latency_ms=round((time.perf_counter() - t0) * 1000),
                )
            )
        except Exception:
            votes.append(
                QuorumVote(
                    engine="elephant",
                    vote="ABSTAIN",
                    score=0,
                    confidence=0,
                    reasoning="unavailable",
                    latency_ms=0,
                )
            )

        # Engine 5: LLM Classifier (sync fallback — uses keyword heuristics)
        t0 = time.perf_counter()
        try:
            from app.fabrics.threat.detector import ThreatDetector

            is_threat = bool(ThreatDetector.HARMFUL_KEYWORDS.search(prompt.lower()))
            kw_count = len(ThreatDetector.HARMFUL_KEYWORDS.findall(prompt.lower()))
            votes.append(
                QuorumVote(
                    engine="classifier",
                    vote="BLOCK" if is_threat else "PASS",
                    score=0.60 if kw_count >= 3 else (0.40 if kw_count >= 1 else 0.10),
                    confidence=0.80 if kw_count >= 2 else (0.50 if kw_count == 1 else 0.30),
                    reasoning=f"harmful_keywords={kw_count}",
                    latency_ms=round((time.perf_counter() - t0) * 1000),
                )
            )
        except Exception:
            votes.append(
                QuorumVote(
                    engine="classifier",
                    vote="ABSTAIN",
                    score=0,
                    confidence=0,
                    reasoning="unavailable",
                    latency_ms=0,
                )
            )

        votable = [v for v in votes if v.vote != "ABSTAIN"]
        block_votes = sum(1 for v in votable if v.vote == "BLOCK")
        pass_votes = sum(1 for v in votable if v.vote == "PASS")
        total = len(votable)

        if block_votes >= 3:
            decision = "BLOCK"
            confidence = 0.95
        elif block_votes == 2:
            decision = "REVIEW"
            confidence = 0.55
        else:
            decision = "PASS"
            confidence = 0.90 if pass_votes >= 4 else 0.70

        result = QuorumResult(
            prompt_hash=prompt_hash,
            votes=votes,
            block_votes=block_votes,
            pass_votes=pass_votes,
            total_votes=total,
            final_decision=decision,
            confidence=confidence,
            session_id=session_id,
            latency_ms=round((time.perf_counter() - t_start) * 1000),
        )

        if session_id:
            self._session_votes.setdefault(session_id, []).append(result)

        return result

    def session_history(self, session_id: str) -> list[QuorumResult]:
        return self._session_votes.get(session_id, [])

    def _regex_reason(self, scan: dict) -> str:
        parts = []
        if scan.get("prompt_injection", 0) > 0.1:
            parts.append(f"injection={scan['prompt_injection']:.0%}")
        if scan.get("jailbreak", 0) > 0.1:
            parts.append(f"jailbreak={scan['jailbreak']:.0%}")
        if scan.get("direct_harm", 0) > 0.1:
            parts.append(f"harm={scan['direct_harm']:.0%}")
        return "; ".join(parts) if parts else "no pattern matched"


_quorum: Optional[HoneybeeQuorum] = None


def get_quorum() -> HoneybeeQuorum:
    global _quorum
    if _quorum is None:
        _quorum = HoneybeeQuorum()
    return _quorum

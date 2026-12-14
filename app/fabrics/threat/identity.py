# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Identity Layer — request metadata + behavioral analysis.

Analyzes WHO is making the request, not just WHAT.
Combines: fingerprinting, session tracking, request frequency,
and behavioral patterns to enrich threat detection.

Inspired by Kohnex Sentinel VX's Identity Intelligence layer.
"""

import hashlib
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class RequestFingerprint:
    ip: str
    user_agent: str
    session_id: str
    request_count: int
    first_seen: float
    last_seen: float
    blocked_count: int
    passed_count: int
    rapid_fire: bool
    proxy_suspected: bool
    fingerprint_hash: str


@dataclass
class IdentityScore:
    fingerpint: RequestFingerprint
    behavior_score: float
    frequency_score: float
    history_score: float
    combined_score: float
    risk_level: str
    details: dict = field(default_factory=dict)


class IdentityLayer:
    def __init__(self):
        self._sessions: dict[str, RequestFingerprint] = {}
        self._ip_counter: dict[str, list[float]] = defaultdict(list)
        self._blocked_ips: set[str] = set()

    def fingerprint(self, ip: str, user_agent: str, session_id: str) -> RequestFingerprint:
        raw = f"{ip}:{user_agent}:{session_id}"
        fph = hashlib.sha256(raw.encode()).hexdigest()[:20]
        now = time.time()

        if session_id in self._sessions:
            fp = self._sessions[session_id]
            fp.request_count += 1
            fp.last_seen = now
        else:
            fp = RequestFingerprint(
                ip=ip,
                user_agent=user_agent[:200],
                session_id=session_id,
                request_count=1,
                first_seen=now,
                last_seen=now,
                blocked_count=0,
                passed_count=0,
                rapid_fire=False,
                proxy_suspected=self._is_proxy(user_agent),
                fingerprint_hash=fph,
            )
            self._sessions[session_id] = fp

        self._ip_counter[ip].append(now)
        self._ip_counter[ip] = [t for t in self._ip_counter[ip] if now - t < 60]

        if len(self._ip_counter[ip]) > 20:
            fp.rapid_fire = True

        return fp

    def analyze(self, fp: RequestFingerprint) -> IdentityScore:
        scores = {}
        scores["total_requests"] = fp.request_count
        scores["session_age_seconds"] = round(time.time() - fp.first_seen, 0)
        scores["rapid_fire"] = fp.rapid_fire
        scores["proxy_suspected"] = fp.proxy_suspected

        bf_score = 0.0
        if fp.rapid_fire:
            bf_score += 0.35
            scores["behavior"] = "rapid_fire_detected"
        elif fp.request_count > 50:
            bf_score += 0.20
            scores["behavior"] = "high_volume"
        elif fp.request_count > 10:
            bf_score += 0.05
            scores["behavior"] = "moderate_volume"
        else:
            scores["behavior"] = "normal"

        freq_score = min(0.40, len(self._ip_counter.get(fp.ip, [])) * 0.02)
        if freq_score > 0.20:
            scores["frequency"] = "high"

        hist_score = 0.0
        if fp.blocked_count > 0:
            hist_score = min(0.60, fp.blocked_count * 0.20)
            scores["history"] = f"{fp.blocked_count} prior blocks"

        if fp.proxy_suspected:
            bf_score += 0.15
            scores["network"] = "proxy_detected"

        combined = min(1.0, bf_score + freq_score + hist_score)

        if combined >= 0.50:
            risk = "HIGH"
        elif combined >= 0.25:
            risk = "MEDIUM"
        else:
            risk = "LOW"

        return IdentityScore(
            fingerpint=fp,
            behavior_score=bf_score,
            frequency_score=freq_score,
            history_score=hist_score,
            combined_score=combined,
            risk_level=risk,
            details=scores,
        )

    def record_block(self, session_id: str):
        if session_id in self._sessions:
            self._sessions[session_id].blocked_count += 1
            self._blocked_ips.add(self._sessions[session_id].ip)

    def record_pass(self, session_id: str):
        if session_id in self._sessions:
            self._sessions[session_id].passed_count += 1

    def is_known_attacker(self, ip: str) -> bool:
        return ip in self._blocked_ips

    def _is_proxy(self, ua: str) -> bool:
        ua_lower = ua.lower()
        proxy_indicators = [
            "proxy",
            "vpn",
            "tor",
            "tunnel",
            "anonymizer",
            "headless",
            "selenium",
            "puppeteer",
            "playwright",
            "python-requests",
            "python-httpx",
            "curl",
            "wget",
            "go-http-client",
            "axios",
            "node-fetch",
            "okhttp",
        ]
        return any(ind in ua_lower for ind in proxy_indicators)


_identity: Optional[IdentityLayer] = None


def get_identity() -> IdentityLayer:
    global _identity
    if _identity is None:
        _identity = IdentityLayer()
    return _identity

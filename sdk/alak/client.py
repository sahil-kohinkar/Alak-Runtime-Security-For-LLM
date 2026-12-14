# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Alak Python SDK — client library."""
from dataclasses import dataclass

import httpx


@dataclass
class DecisionResult:
    decision_id: str
    query: str
    answer: str
    confidence: float
    confidence_interval: tuple
    risk: str
    risk_score: float
    entropy: float
    entropy_outcomes: dict
    model_consensus: list
    consensus_agreement: float
    threat_score: float
    threat_safe: bool
    evidence: list
    graph_coverage: float
    latency_ms: int
    api_cost_usd: float
    hitl_escalated: bool


@dataclass
class ThreatScanResult:
    overall_threat_score: float
    safe: bool
    prompt_injection: float
    jailbreak: float
    social_engineering: float
    fraud: float


class AlakClient:
    """Client for Alak Trust & Decision Intelligence Platform.
    
    Usage:
        # Register a new tenant + user
        client = AlakClient()
        await client.register("user@example.com", "password123")
        
        # Or use existing API key (no login needed)
        client = AlakClient(api_key="alak_...")
        
        # Or log in as existing user
        client = AlakClient()
        await client.login("user@example.com", "password123")
    """

    def __init__(self, base_url: str = "http://localhost:8000", api_key: str = ""):
        self.base_url = base_url.rstrip("/")
        self._token: str | None = None
        self._api_key = api_key

    def _headers(self) -> dict:
        if self._api_key:
            return {"X-API-Key": self._api_key}
        if self._token:
            return {"Authorization": f"Bearer {self._token}"}
        return {}

    async def register(self, email: str, password: str,
                       display_name: str = "", tenant_name: str = "") -> dict:
        """Register a new tenant and owner user. Returns access token."""
        async with httpx.AsyncClient() as c:
            r = await c.post(
                f"{self.base_url}/v1/auth/register",
                json={
                    "email": email,
                    "password": password,
                    "display_name": display_name,
                    "tenant_name": tenant_name,
                },
            )
            r.raise_for_status()
            data = r.json()
            self._token = data["access_token"]
            return data

    async def login(self, username: str = "", password: str = ""):
        """Authenticate with email/password (new endpoint) or legacy credentials.
        
        If username contains '@', uses the new JSON login endpoint.
        Otherwise falls back to legacy query-param login for backward compatibility.
        """
        if username and "@" in username:
            async with httpx.AsyncClient() as c:
                r = await c.post(
                    f"{self.base_url}/v1/auth/login",
                    json={"email": username, "password": password},
                )
                r.raise_for_status()
                self._token = r.json()["access_token"]
        else:
            async with httpx.AsyncClient() as c:
                r = await c.post(
                    f"{self.base_url}/v1/auth/token",
                    params={"username": username or "admin", "password": password or "change-me-in-production"},
                )
                r.raise_for_status()
                self._token = r.json()["access_token"]

    async def create_api_key(self, name: str = "", expires_in_days: int | None = None) -> dict:
        """Create a new API key for the current tenant."""
        async with httpx.AsyncClient() as c:
            r = await c.post(
                f"{self.base_url}/v1/auth/api-keys",
                json={"name": name, "expires_in_days": expires_in_days},
                headers=self._headers(),
            )
            r.raise_for_status()
            return r.json()

    async def list_api_keys(self) -> list:
        """List all API keys for the current tenant."""
        async with httpx.AsyncClient() as c:
            r = await c.get(
                f"{self.base_url}/v1/auth/api-keys",
                headers=self._headers(),
            )
            r.raise_for_status()
            return r.json()

    async def revoke_api_key(self, key_id: str):
        """Revoke an API key."""
        async with httpx.AsyncClient() as c:
            r = await c.delete(
                f"{self.base_url}/v1/auth/api-keys/{key_id}",
                headers=self._headers(),
            )
            r.raise_for_status()

    async def get_usage_stats(self, days: int = 30) -> dict:
        """Get usage statistics for the current tenant."""
        async with httpx.AsyncClient() as c:
            r = await c.get(
                f"{self.base_url}/v1/usage/stats",
                params={"days": days},
                headers=self._headers(),
            )
            r.raise_for_status()
            return r.json()

    async def get_me(self) -> dict:
        """Get current user/tenant info."""
        async with httpx.AsyncClient() as c:
            r = await c.get(
                f"{self.base_url}/v1/auth/me",
                headers=self._headers(),
            )
            r.raise_for_status()
            return r.json()

    async def decide(
        self,
        prompt: str,
        context: dict | None = None,
        min_confidence: int = 60,
    ) -> DecisionResult:
        async with httpx.AsyncClient(timeout=120) as c:
            r = await c.post(
                f"{self.base_url}/v1/oracle",
                json={
                    "prompt": prompt,
                    "context": context or {},
                    "min_confidence": min_confidence,
                },
                headers=self._headers(),
            )
            r.raise_for_status()
            data = r.json()
            ta = data.get("threat_assessment", {})
            return DecisionResult(
                decision_id=data["decision_id"],
                query=data["query"],
                answer=data["answer"],
                confidence=data["confidence"],
                confidence_interval=tuple(data.get("confidence_interval", [0, 0])),
                risk=data["risk"],
                risk_score=data["risk_score"],
                entropy=data["entropy"],
                entropy_outcomes=data.get("entropy_outcomes", {}),
                model_consensus=data.get("model_consensus", []),
                consensus_agreement=data.get("consensus_agreement", 0),
                threat_score=ta.get("overall_threat_score", 0),
                threat_safe=ta.get("safe", True),
                evidence=data.get("evidence", []),
                graph_coverage=data.get("graph_coverage", 0),
                latency_ms=data.get("latency_ms", 0),
                api_cost_usd=data.get("api_cost_usd", 0),
                hitl_escalated=data.get("hitl_escalated", False),
            )

    async def scan_threat(self, prompt: str) -> ThreatScanResult:
        async with httpx.AsyncClient(timeout=30) as c:
            r = await c.post(
                f"{self.base_url}/v1/threat/analyze",
                params={"prompt": prompt},
                headers=self._headers(),
            )
            r.raise_for_status()
            data = r.json()
            return ThreatScanResult(
                overall_threat_score=data["overall_threat_score"],
                safe=data["safe"],
                prompt_injection=data.get("prompt_injection", 0),
                jailbreak=data.get("jailbreak", 0),
                social_engineering=data.get("social_engineering", 0),
                fraud=data.get("fraud", 0),
            )

    async def search_graph(self, query: str) -> dict:
        async with httpx.AsyncClient(timeout=30) as c:
            r = await c.post(
                f"{self.base_url}/v1/graph/search",
                params={"query": query},
                headers=self._headers(),
            )
            r.raise_for_status()
            return r.json()

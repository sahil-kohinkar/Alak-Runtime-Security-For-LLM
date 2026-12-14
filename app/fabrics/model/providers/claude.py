import time

import httpx

from app.config import settings
from app.fabrics.model.providers.base import BaseProvider, ModelResponse


class ClaudeProvider(BaseProvider):
    def __init__(self, model: str = "claude-3-5-haiku-20241022"):
        self.model = model
        self.api_key = settings.anthropic_api_key

    @property
    def cost_per_1k_input(self) -> float:
        return 0.00025

    @property
    def cost_per_1k_output(self) -> float:
        return 0.00125

    async def generate(self, prompt: str, context: str = "") -> ModelResponse:
        start = time.perf_counter()
        system = (
            "You are Alak, a Trust & Decision Intelligence system. "
            "Provide a clear, reasoned DECISION with a confidence percentage (0-100). "
            "Format: DECISION: <your answer>\nCONFIDENCE: <number>\nREASONING: <brief>"
        )
        user_msg = f"Context:\n{context}\n\nQuestion:\n{prompt}" if context else prompt

        async with httpx.AsyncClient(timeout=60) as client:
            resp = await client.post(
                "https://api.anthropic.com/v1/messages",
                headers={
                    "x-api-key": self.api_key,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
                json={
                    "model": self.model,
                    "system": system,
                    "messages": [{"role": "user", "content": user_msg}],
                    "max_tokens": 1024,
                    "temperature": 0.3,
                },
            )
            data = resp.json()

        elapsed = int((time.perf_counter() - start) * 1000)
        content = data["content"][0]["text"]
        input_tokens = data.get("usage", {}).get("input_tokens", 0)
        output_tokens = data.get("usage", {}).get("output_tokens", 0)

        answer, confidence = self._parse(content)
        return ModelResponse(
            provider="claude",
            answer=answer,
            confidence=confidence,
            latency_ms=elapsed,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
        )

    def _parse(self, content: str) -> tuple[str, float]:
        lines = content.strip().split("\n")
        answer = ""
        confidence = 70.0
        for line in lines:
            if line.upper().startswith("DECISION:"):
                answer = line.split(":", 1)[1].strip()
            elif line.upper().startswith("CONFIDENCE:"):
                try:
                    confidence = float(line.split(":", 1)[1].strip().replace("%", ""))
                except ValueError:
                    pass
        if not answer:
            answer = content.strip()
        return answer, min(confidence, 100.0)

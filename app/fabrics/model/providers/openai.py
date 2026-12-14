import time

import httpx

from app.config import settings
from app.fabrics.model.providers.base import BaseProvider, ModelResponse


class OpenAIProvider(BaseProvider):
    def __init__(self, model: str = "gpt-4o-mini"):
        self.model = model
        self.api_key = settings.openai_api_key
        self.base_url = "https://api.openai.com/v1"

    @property
    def cost_per_1k_input(self) -> float:
        return 0.00015

    @property
    def cost_per_1k_output(self) -> float:
        return 0.00060

    async def generate(self, prompt: str, context: str = "") -> ModelResponse:
        start = time.perf_counter()
        system_msg = (
            "You are Alak, a Trust & Decision Intelligence system. "
            "Provide a clear, reasoned DECISION with a confidence percentage (0-100). "
            "Format: DECISION: <your answer>\nCONFIDENCE: <number>\nREASONING: <brief>"
        )
        messages = [
            {"role": "system", "content": system_msg},
            {"role": "user", "content": f"Context:\n{context}\n\nQuestion:\n{prompt}"}
            if context
            else {"role": "user", "content": prompt},
        ]

        async with httpx.AsyncClient(timeout=60) as client:
            resp = await client.post(
                f"{self.base_url}/chat/completions",
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": self.model,
                    "messages": messages,
                    "temperature": 0.3,
                    "max_tokens": 1024,
                },
            )
            data = resp.json()

        elapsed = int((time.perf_counter() - start) * 1000)
        content = data["choices"][0]["message"]["content"]
        input_tokens = data.get("usage", {}).get("prompt_tokens", 0)
        output_tokens = data.get("usage", {}).get("completion_tokens", 0)

        answer, confidence = self._parse(content)
        return ModelResponse(
            provider="openai",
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

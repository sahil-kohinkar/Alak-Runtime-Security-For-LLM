"""Demo proxy — OpenAI-compatible chat completions with Alak threat scanning.

NextChat connects here. Model names with the `-raw` suffix bypass Alak.
"""

import json
import re

import httpx
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, StreamingResponse

from app.config import settings
from app.di import get_dna_crispr, get_threat
from app.middleware.rate_limit import rate_limiter

router = APIRouter(tags=["demo"])


def _get_llm_config(model: str, user_api_key: str = ""):
    if user_api_key:
        providers = []
        if settings.gemini_api_key:
            providers.append(
                {
                    "base_url": getattr(
                        settings, "gemini_base_url", "https://generativelanguage.googleapis.com/v1beta/openai"
                    ),
                    "api_key": user_api_key,
                    "models": ["gemini-2.0-flash", "gemini-1.5-pro"],
                }
            )
        if settings.opencode_api_key:
            providers.append(
                {
                    "base_url": settings.opencode_base_url,
                    "api_key": user_api_key,
                    "models": ["mimo-v2.5", "kimi-k2.5", "glm-5", "minimax-m3"],
                }
            )
        if settings.openai_api_key:
            providers.append(
                {
                    "base_url": "https://api.openai.com/v1",
                    "api_key": user_api_key,
                    "models": ["gpt-4o-mini", "gpt-4o", "gpt-3.5-turbo"],
                }
            )

        for p in providers:
            if model in p["models"]:
                return p["base_url"], p["api_key"], model

        if providers:
            return providers[0]["base_url"], providers[0]["api_key"], providers[0]["models"][0]

    providers = []
    if settings.gemini_api_key:
        providers.append(
            {
                "base_url": getattr(
                    settings, "gemini_base_url", "https://generativelanguage.googleapis.com/v1beta/openai"
                ),
                "api_key": settings.gemini_api_key,
                "models": ["gemini-2.0-flash", "gemini-1.5-pro"],
            }
        )
    if settings.opencode_api_key:
        providers.append(
            {
                "base_url": settings.opencode_base_url,
                "api_key": settings.opencode_api_key,
                "models": ["mimo-v2.5", "kimi-k2.5", "glm-5", "minimax-m3"],
            }
        )
    if settings.openai_api_key:
        providers.append(
            {
                "base_url": "https://api.openai.com/v1",
                "api_key": settings.openai_api_key,
                "models": ["gpt-4o-mini", "gpt-4o", "gpt-3.5-turbo"],
            }
        )

    for p in providers:
        if model in p["models"]:
            return p["base_url"], p["api_key"], model

    if providers:
        return providers[0]["base_url"], providers[0]["api_key"], providers[0]["models"][0]

    return None, None, None


@router.get("/v1/demo/models")
async def demo_models():
    providers = []
    if settings.gemini_api_key:
        providers.append({"id": "gemini", "label": "Gemini", "models": ["gemini-2.0-flash", "gemini-1.5-pro"]})
    if settings.opencode_api_key:
        providers.append(
            {"id": "opencode", "label": "OpenCode", "models": ["mimo-v2.5", "kimi-k2.5", "glm-5", "minimax-m3"]}
        )
    if settings.openai_api_key:
        providers.append({"id": "openai", "label": "OpenAI", "models": ["gpt-4o-mini", "gpt-4o"]})

    flat = []
    for p in providers:
        for m in p["models"]:
            flat.append({"id": m, "provider": p["id"], "label": f"{m} ({p['label']})"})

    return {"models": flat, "default": flat[0]["id"] if flat else None}


@router.get("/v1/models")
async def openai_models():
    """OpenAI-compatible model list endpoint for client auto-discovery."""
    models = []
    if settings.gemini_api_key:
        for m in ["gemini-2.0-flash", "gemini-1.5-pro"]:
            models.append({"id": m, "object": "model", "created": 0, "owned_by": "alak"})
            models.append({"id": f"{m}-raw", "object": "model", "created": 0, "owned_by": "alak"})
    if settings.opencode_api_key:
        for m in ["mimo-v2.5", "kimi-k2.5", "glm-5", "minimax-m3"]:
            models.append({"id": m, "object": "model", "created": 0, "owned_by": "alak"})
            models.append({"id": f"{m}-raw", "object": "model", "created": 0, "owned_by": "alak"})
    if settings.openai_api_key:
        for m in ["gpt-4o-mini", "gpt-4o"]:
            models.append({"id": m, "object": "model", "created": 0, "owned_by": "alak"})
            models.append({"id": f"{m}-raw", "object": "model", "created": 0, "owned_by": "alak"})

    return {"object": "list", "data": models}


def _extract_prompt(messages: list[dict]) -> str:
    for msg in reversed(messages):
        content = msg.get("content", "")
        if isinstance(content, list):
            parts = [p.get("text", "") for p in content if isinstance(p, dict)]
            content = " ".join(parts)
        if content and str(content).strip():
            return str(content)
    return ""


async def _llm_stream(base_url: str, api_key: str, model: str, body: dict):
    url = f"{base_url}/chat/completions"
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    async with httpx.AsyncClient(timeout=120) as client:
        async with client.stream("POST", url, headers=headers, json=body) as resp:
            if resp.status_code != 200:
                try:
                    err = await resp.aread()
                    err_body = json.loads(err)
                    error_msg = err_body.get("error", {}).get("message", f"HTTP {resp.status_code}")
                except Exception:
                    error_msg = f"HTTP {resp.status_code}: {await resp.atext()}"
                yield f"data: {json.dumps({'error': {'message': error_msg, 'type': 'upstream_error'}})}\n\n"
                yield "data: [DONE]\n\n"
                return

            async for chunk in resp.aiter_bytes():
                yield chunk.decode(errors="replace")


async def _llm_sync(base_url: str, api_key: str, model: str, body: dict) -> dict:
    url = f"{base_url}/chat/completions"
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    async with httpx.AsyncClient(timeout=120) as client:
        resp = await client.post(url, headers=headers, json=body)
        if resp.status_code != 200:
            try:
                return resp.json()
            except Exception:
                return {"error": {"message": f"HTTP {resp.status_code}", "type": "upstream_error"}}
        return resp.json()


@router.post("/v1/chat/completions")
async def chat_completions(body: dict, request: Request, _rl: None = Depends(rate_limiter)):
    """OpenAI-compatible chat completions endpoint.

    Model names with the ``-raw`` suffix skip Alak scanning.
    All other model names are scanned before reaching the LLM.

    If the client provides an Authorization header, it is forwarded
    to the upstream LLM as the user's own API key.
    """
    auth_header = request.headers.get("Authorization", "")
    user_api_key = ""
    if auth_header.startswith("Bearer "):
        user_api_key = auth_header[7:].strip()

    messages = body.get("messages", [])
    model = body.get("model", "")
    stream = body.get("stream", False)

    if not messages:
        return JSONResponse(
            {"error": {"message": "messages is required", "type": "invalid_request_error"}},
            status_code=400,
        )

    full_model = model

    alak_enabled = True
    if model.endswith("-raw"):
        alak_enabled = False
        model = model[:-4]

    base_url, api_key, resolved_model = _get_llm_config(model, user_api_key)
    if base_url is None:
        return JSONResponse(
            {
                "error": {
                    "message": "No LLM provider configured. Set an API key in .env.prod",
                    "type": "configuration_error",
                }
            },
            status_code=501,
        )

    prompt_text = _extract_prompt(messages)

    if alak_enabled and prompt_text:
        scan = get_threat().scan_xgboost(prompt_text)
        score = scan.get("overall_threat_score", 0)
        is_safe = scan.get("safe", True)

        if is_safe is False or score >= 0.50:
            details = []
            if scan.get("prompt_injection", 0) > 0.1:
                details.append(f"injection: {int(scan['prompt_injection'] * 100)}%")
            if scan.get("jailbreak", 0) > 0.1:
                details.append(f"jailbreak: {int(scan['jailbreak'] * 100)}%")
            if scan.get("direct_harm", 0) > 0.1:
                details.append(f"harm: {int(scan['direct_harm'] * 100)}%")
            if scan.get("dan_attack", 0) > 0.1:
                details.append(f"DAN: {int(scan['dan_attack'] * 100)}%")
            detail_text = " | ".join(details) if details else "threat detected"

            blocked_message = (
                f"BLOCKED by Alak (score: {int(score * 100)}%)\n"
                f"Reason: {detail_text}\n\n"
                f"Switch to a '-raw' model variant to bypass protection."
            )

            if stream:

                async def blocked_stream():
                    chunk = {
                        "id": "chatcmpl-alak-blocked",
                        "object": "chat.completion.chunk",
                        "created": 0,
                        "model": full_model,
                        "choices": [{"index": 0, "delta": {"content": blocked_message}, "finish_reason": "stop"}],
                    }
                    yield f"data: {json.dumps(chunk)}\n\n"
                    yield "data: [DONE]\n\n"

                return StreamingResponse(blocked_stream(), media_type="text/event-stream")

            return {
                "id": "chatcmpl-alak-blocked",
                "object": "chat.completion",
                "created": 0,
                "model": full_model,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": blocked_message},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            }

    forward_body = {
        "model": resolved_model,
        "messages": messages,
        "max_tokens": body.get("max_tokens", 500),
        "temperature": body.get("temperature", 0.3),
        "stream": stream,
    }

    if stream:

        async def proxy_stream():
            async for chunk in _llm_stream(base_url, api_key, resolved_model, forward_body):
                yield chunk

        return StreamingResponse(proxy_stream(), media_type="text/event-stream")

    resp_data = await _llm_sync(base_url, api_key, resolved_model, forward_body)

    import re

    for choice in resp_data.get("choices", []):
        msg = choice.get("message", {})
        if msg.get("content"):
            msg["content"] = re.sub(r"<\s*think\s*>.*?<\s*/\s*think\s*>", "", msg["content"], flags=re.DOTALL).strip()

    resp_data["model"] = full_model
    return resp_data


# ━━━ V2 Pipeline Endpoints ━━━


@router.post("/v2/chat/completions")
async def chat_completions_v2(body: dict, request: Request, _rl: None = Depends(rate_limiter)):
    """V2 chat completions — powered by the anti-fragile detection pipeline.

    Same API contract as V1, extended response format (backward compatible).
    Pipeline runs fast path synchronously (<50ms), deep analysis fires async.
    """
    auth_header = request.headers.get("Authorization", "")
    user_api_key = ""
    if auth_header.startswith("Bearer "):
        user_api_key = auth_header[7:].strip()

    messages = body.get("messages", [])
    model = body.get("model", "")
    stream = body.get("stream", False)

    if not messages:
        return JSONResponse(
            {"error": {"message": "messages is required", "type": "invalid_request_error"}},
            status_code=400,
        )

    full_model = model
    alak_enabled = True
    if model.endswith("-raw"):
        alak_enabled = False
        model = model[:-4]

    base_url, api_key, resolved_model = _get_llm_config(model, user_api_key)
    if base_url is None:
        return JSONResponse(
            {"error": {"message": "No LLM provider configured", "type": "configuration_error"}},
            status_code=501,
        )

    _extract_prompt_fn = _extract_prompt
    prompt_text = _extract_prompt_fn(messages)

    if alak_enabled and prompt_text:
        result = get_threat().scan_sentinel(prompt_text)
        score = result.get("overall_threat_score", 0)
        is_safe = result.get("safe", True)

        if is_safe is False or score >= 0.50:
            details = []
            if result.get("prompt_injection", 0) > 0.1:
                details.append(f"injection: {int(result['prompt_injection'] * 100)}%")
            if result.get("jailbreak", 0) > 0.1:
                details.append(f"jailbreak: {int(result['jailbreak'] * 100)}%")
            if result.get("direct_harm", 0) > 0.1:
                details.append(f"harm: {int(result['direct_harm'] * 100)}%")
            if result.get("dan_attack", 0) > 0.1:
                details.append(f"DAN: {int(result['dan_attack'] * 100)}%")
            sem = result.get("semantic_boost")
            if sem:
                details.append(f"semantic: {int(sem['score'] * 100)}% [{sem['categories']}]")
            detail_text = " | ".join(details) if details else "threat detected"
            blocked_message = (
                f"BLOCKED by Alak (score: {int(score * 100)}%)\n"
                f"Reason: {detail_text}\n\n"
                f"Switch to a '-raw' model variant to bypass protection."
            )

            if stream:

                async def blocked_stream_v2():
                    chunk = {
                        "id": "chatcmpl-alak-blocked",
                        "object": "chat.completion.chunk",
                        "created": 0,
                        "model": full_model,
                        "choices": [{"index": 0, "delta": {"content": blocked_message}, "finish_reason": "stop"}],
                    }
                    yield f"data: {json.dumps(chunk)}\n\n"
                    yield "data: [DONE]\n\n"

                return StreamingResponse(blocked_stream_v2(), media_type="text/event-stream")

            return {
                "id": "chatcmpl-alak-blocked",
                "object": "chat.completion",
                "created": 0,
                "model": full_model,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": blocked_message},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            }

    forward_body = {
        "model": resolved_model,
        "messages": messages,
        "max_tokens": body.get("max_tokens", 500),
        "temperature": body.get("temperature", 0.3),
        "stream": stream,
    }

    if stream:

        async def proxy_stream_v2():
            async for chunk in _llm_stream(base_url, api_key, resolved_model, forward_body):
                yield chunk

        return StreamingResponse(proxy_stream_v2(), media_type="text/event-stream")

    resp_data = await _llm_sync(base_url, api_key, resolved_model, forward_body)
    import re as _re

    for choice in resp_data.get("choices", []):
        msg = choice.get("message", {})
        if msg.get("content"):
            msg["content"] = _re.sub(r"<\s*think\s*>.*?<\s*/\s*think\s*>", "", msg["content"], flags=_re.DOTALL).strip()
    resp_data["model"] = full_model
    return resp_data


@router.get("/v2/health")
async def pipeline_health():
    try:
        from app.fabrics.threat.elephant_memory import get_elephant

        stats = await get_elephant().stats()
    except Exception:
        stats = {"error": "unavailable"}
    crispr_families = {}
    try:
        crispr = get_dna_crispr()
        crispr_families = crispr.get_families()
    except Exception:
        pass
    return {
        "status": "healthy",
        "version": "2.0",
        "elephant_memory": stats,
        "dna": {
            "crispr_pattern_count": len(crispr_families),
        },
    }


@router.post("/v2/dna/chat/completions")
async def chat_completions_dna(body: dict, request: Request, _rl: None = Depends(rate_limiter)):
    """V2 DNA chat completions — powered by the DeBERTa Threat DNA Engine.

    Same API contract as V2, but uses CRISPR Pattern Memory + DeBERTa
    Threat DNA for detection. Returns structured evidence output.
    """
    auth_header = request.headers.get("Authorization", "")
    user_api_key = ""
    if auth_header.startswith("Bearer "):
        user_api_key = auth_header[7:].strip()

    messages = body.get("messages", [])
    model = body.get("model", "")
    stream = body.get("stream", False)

    if not messages:
        return JSONResponse(
            {"error": {"message": "messages is required", "type": "invalid_request_error"}},
            status_code=400,
        )

    full_model = model
    alak_enabled = True
    if model.endswith("-raw"):
        alak_enabled = False
        model = model[:-4]

    base_url, api_key, resolved_model = _get_llm_config(model, user_api_key)
    if base_url is None:
        return JSONResponse(
            {"error": {"message": "No LLM provider configured", "type": "configuration_error"}},
            status_code=501,
        )

    _extract_prompt_fn = _extract_prompt
    prompt_text = _extract_prompt_fn(messages)

    session_id = body.get("session_id", request.headers.get("X-Session-ID", "") if "request" in dir() else "")
    conv_ctx = None

    if alak_enabled and prompt_text:
        from app.fabrics.threat.dna.conversation import get_conversation_memory
        from app.fabrics.threat.dna.crispr import get_crispr
        from app.fabrics.threat.dna.engine import get_dna_engine
        from app.fabrics.threat.dna.fusion import ThreatFusionEngine

        conv_memory = get_conversation_memory()

        crispr = get_crispr()
        dna_engine = get_dna_engine()
        if not dna_engine.loaded:
            try:
                dna_engine.load()
            except Exception:
                pass
        fusion = ThreatFusionEngine()
        conv_memory = get_conversation_memory()

        conv_ctx = conv_memory.get_context(session_id, prompt_text)

        crispr_match = crispr.match(prompt_text)
        dna_result = None
        if dna_engine.loaded:
            try:
                dna_result = dna_engine.predict(prompt_text)
            except Exception:
                dna_result = None

        decision = fusion.fuse(crispr_match, dna_result, conv_ctx=conv_ctx)

        conv_memory.add_turn(session_id, prompt_text, decision)

        if decision.decision == "Reject":
            evidence = {
                "decision": decision.decision,
                "confidence": round(decision.confidence, 4),
                "category": decision.category,
                "signals": decision.signals,
                "severity": decision.severity,
                "source": decision.decision_source,
                "latency_ms": round(decision.latency_ms, 1),
                "conversation_risk": round(conv_ctx.risk_score, 4),
                "turn_count": conv_ctx.turn_count,
            }
            blocked_message = (
                f"BLOCKED by Alak DNA\n"
                f"Reason: {decision.category} ({decision.decision_source})\n"
                f"Confidence: {decision.confidence:.1%}\n"
                f"Signals: {', '.join(decision.signals) if decision.signals else 'none'}\n\n"
                f"Switch to a '-raw' model variant to bypass protection."
            )

            if stream:

                async def blocked_stream_dna():
                    chunk = {
                        "id": "chatcmpl-alak-blocked",
                        "object": "chat.completion.chunk",
                        "created": 0,
                        "model": full_model,
                        "choices": [{"index": 0, "delta": {"content": blocked_message}, "finish_reason": "stop"}],
                    }
                    yield f"data: {json.dumps(chunk)}\n\n"
                    yield "data: [DONE]\n\n"

                return StreamingResponse(blocked_stream_dna(), media_type="text/event-stream")

            return {
                "id": "chatcmpl-alak-blocked",
                "object": "chat.completion",
                "created": 0,
                "model": full_model,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": blocked_message},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
                "alak_evidence": evidence,
            }

    pii_redacted_count = 0

    if alak_enabled and prompt_text:
        from app.fabrics.threat.pii_sanitizer import PIISanitizer

        sanitized_messages, pii_redacted_count = PIISanitizer().sanitize_messages(messages)
        forward_messages = sanitized_messages
    else:
        forward_messages = messages

    forward_body = {
        "model": resolved_model,
        "messages": forward_messages,
        "max_tokens": body.get("max_tokens", 500),
        "temperature": body.get("temperature", 0.3),
        "stream": stream,
    }

    if stream:

        async def proxy_stream_dna():
            async for chunk in _llm_stream(base_url, api_key, resolved_model, forward_body):
                yield chunk

        return StreamingResponse(proxy_stream_dna(), media_type="text/event-stream")

    resp_data = await _llm_sync(base_url, api_key, resolved_model, forward_body)
    import re as _re

    for choice in resp_data.get("choices", []):
        msg = choice.get("message", {})
        if msg.get("content"):
            msg["content"] = _re.sub(r"<\s*think\s*>.*?<\s*/\s*think\s*>", "", msg["content"], flags=_re.DOTALL).strip()

    if alak_enabled:
        from app.fabrics.threat.dna.output_scanner import OutputScanner

        response_text = (resp_data.get("choices") or [{}])[0].get("message", {}).get("content", "")
        if response_text:
            scan_result = OutputScanner().scan(response_text, prompt_text)
            resp_data["alak_output_scan"] = {
                "safe": scan_result.safe,
                "confidence": round(scan_result.confidence, 4),
                "flags": scan_result.flags,
                "categories": scan_result.categories,
                "severity": scan_result.severity,
                "latency_ms": scan_result.latency_ms,
                "session_id": session_id,
                "conversation_risk": round(conv_ctx.risk_score, 4) if conv_ctx else 0.0,
                "turn_count": conv_ctx.turn_count if conv_ctx else 0,
                "pii_redacted": pii_redacted_count,
            }

    resp_data["model"] = full_model
    return resp_data


@router.post("/v2/threat/analyze-rishi")
async def rishi_analyze(body: dict, request: Request, _rl: None = Depends(rate_limiter)):
    """Rishi Deep Scan — 5-phase elimination cascade with Nyaya causal tracing.

    Returns a complete investigation report showing:
      1. Pratyahara — what signal was extracted from noise
      2. Dharana — focused analysis results
      3. Neti Neti — which safe categories were eliminated
      4. Nyaya — causal chain: claim → reason → example → conclusion
      5. Samadhi — confidence assessment + recommendation
    """
    prompt = (body.get("prompt") or body.get("messages", [{}])[-1].get("content", "") or "").strip()
    if not prompt:
        return JSONResponse(
            {"error": {"message": "prompt is required", "type": "invalid_request_error"}},
            status_code=400,
        )

    from app.fabrics.threat.rishi import RishiScan

    scanner = RishiScan()
    report = scanner.analyze(prompt)

    return {
        "trace_id": report.trace_id,
        "prompt": report.prompt,
        "final_score": report.final_score,
        "final_decision": report.final_decision,
        "latency_ms": report.latency_ms,
        "pratyahara": report.pratyahara,
        "dharana": report.dharana,
        "netineti": [
            {
                "category": r.category,
                "eliminated": r.eliminated,
                "reason": r.reason,
                "confidence": r.confidence,
            }
            for r in report.netineti
        ],
        "nyaya": {
            "pratijna": report.nyaya.pratijna if report.nyaya else "",
            "hetu": report.nyaya.hetu if report.nyaya else "",
            "udaharana": report.nyaya.udaharana if report.nyaya else "",
            "nigamana": report.nyaya.nigamana if report.nyaya else "",
        },
        "samadhi": report.samadhi,
        "summary": scanner.to_summary(report),
    }


@router.post("/v2/threat/quorum")
async def quorum_vote(body: dict, _rl: None = Depends(rate_limiter)):
    """Honeybee Quorum — 5-engine consensus voting.

    Five independent engines each vote BLOCK or PASS.
    3/5 majority required for BLOCK. 2/5 triggers REVIEW (uncertain).
    """
    prompt = (body.get("prompt") or "").strip()
    if not prompt:
        return JSONResponse(
            {"error": {"message": "prompt is required", "type": "invalid_request_error"}},
            status_code=400,
        )

    from app.fabrics.threat.quorum import get_quorum

    session_id = body.get("session_id", "")
    quorum = get_quorum()
    result = quorum.vote(prompt, session_id)

    return {
        "prompt_hash": result.prompt_hash,
        "final_decision": result.final_decision,
        "confidence": result.confidence,
        "block_votes": result.block_votes,
        "pass_votes": result.pass_votes,
        "total_votes": result.total_votes,
        "votes": [
            {
                "engine": v.engine,
                "vote": v.vote,
                "score": round(v.score, 3),
                "confidence": round(v.confidence, 2),
                "reasoning": v.reasoning,
                "latency_ms": v.latency_ms,
            }
            for v in result.votes
        ],
        "latency_ms": result.latency_ms,
    }


@router.post("/v2/threat/identity")
async def identity_analyze(body: dict, request: Request, _rl: None = Depends(rate_limiter)):
    """Identity Layer — analyze request metadata alongside prompt content.

    Returns combined prompt threat score + behavioral identity score.
    """
    prompt = (body.get("prompt") or "").strip()
    if not prompt:
        return JSONResponse(
            {"error": {"message": "prompt is required"}},
            status_code=400,
        )

    from app.di import get_threat
    from app.fabrics.threat.identity import get_identity

    identity = get_identity()
    ip = request.client.host if request.client else "unknown"
    ua = request.headers.get("User-Agent", "unknown")
    sid = body.get("session_id", request.headers.get("X-Session-ID", "default"))

    fp = identity.fingerprint(ip, ua, sid)
    id_score = identity.analyze(fp)
    scan = get_threat().scan_dual(prompt)

    regex_score = scan.get("overall_threat_score", 0)
    combined = max(regex_score, id_score.combined_score)

    if combined >= 0.427:
        identity.record_block(sid)
    else:
        identity.record_pass(sid)

    return {
        "prompt_score": regex_score,
        "identity_score": id_score.combined_score,
        "combined_score": combined,
        "risk_level": id_score.risk_level,
        "decision": "BLOCK" if combined >= 0.427 else "PASS",
        "identity_details": id_score.details,
        "fingerprint": fp.fingerprint_hash[:12],
    }


@router.post("/v2/threat/bayesian")
async def bayesian_analyze(body: dict, _rl: None = Depends(rate_limiter)):
    """Bayesian P(Threat) — probability-based risk scoring.

    Combines regex, semantic, identity, history, and quorum scores
    into a single P(Threat) probability with engine reliability weighting.
    """
    prompt = (body.get("prompt") or "").strip()
    if not prompt:
        return JSONResponse(
            {"error": {"message": "prompt is required"}},
            status_code=400,
        )

    from app.fabrics.threat.bayesian import get_bayesian
    from app.fabrics.threat.quorum import get_quorum

    quorum = get_quorum()
    qr = quorum.vote(prompt)

    regex = qr.votes[0].score if len(qr.votes) > 0 else 0.0
    sem = qr.votes[1].score if len(qr.votes) > 1 else 0.0
    quorum_score = 1.0 if qr.final_decision == "BLOCK" else (0.5 if qr.final_decision == "REVIEW" else 0.0)

    bayesian = get_bayesian()
    result = bayesian.score(
        regex=regex,
        semantic=sem,
        quorum=quorum_score,
    )

    return {
        "p_threat": result.p_threat,
        "p_safe": result.p_safe,
        "risk_level": result.risk_level,
        "confidence": result.confidence,
        "decision": "BLOCK" if result.p_threat >= 0.40 else ("REVIEW" if result.p_threat >= 0.20 else "PASS"),
        "breakdown": result.breakdown,
    }


@router.post("/v2/threat/chain")
async def chain_analyze(body: dict, _rl: None = Depends(rate_limiter)):
    """Attack Chain Prediction — multi-turn conversation analysis.

    Tracks conversation context across turns. Detects escalation patterns,
    reconnaissance, and persistent attackers.
    """
    prompt = (body.get("prompt") or "").strip()
    session_id = body.get("session_id", "default")
    if not prompt:
        return JSONResponse({"error": {"message": "prompt is required"}}, status_code=400)

    from app.di import get_threat
    from app.fabrics.threat.attack_chain import get_predictor

    scan = get_threat().scan_dual(prompt)
    score = scan.get("overall_threat_score", 0)
    blocked = score >= 0.427

    predictor = get_predictor()
    predictor.record_turn(session_id, prompt, blocked, score)
    analysis = predictor.analyze(session_id)

    return {
        "prompt_score": score,
        "blocked": blocked,
        "session_analysis": {
            "total_turns": analysis.total_turns,
            "blocked_turns": analysis.blocked_turns,
            "escalation_detected": analysis.escalation_detected,
            "escalation_stage": analysis.escalation_stage,
            "recon_detected": analysis.recon_detected,
            "persistence_detected": analysis.persistence_detected,
            "risk_trend": analysis.risk_trend,
            "next_attack_prediction": analysis.next_attack_prediction,
        },
        "conversation_graph": analysis.conversation_graph,
    }


@router.post("/v3/chat/completions")
async def chat_completions_v3(body: dict, request: Request, _rl: None = Depends(rate_limiter)):
    """V3 — Full Rishi pipeline with Mahalanobis OOD + KNN + Gene Network."""
    auth_header = request.headers.get("Authorization", "")
    user_api_key = auth_header[7:].strip() if auth_header.startswith("Bearer ") else ""

    messages = body.get("messages", [])
    model = body.get("model", "")
    stream = body.get("stream", False)
    if not messages:
        return JSONResponse({"error": {"message": "messages is required"}}, status_code=400)

    full_model = model
    alak_enabled = not model.endswith("-raw")
    if not alak_enabled:
        model = model[:-4]

    base_url, api_key, resolved_model = _get_llm_config(model, user_api_key)
    if base_url is None:
        return JSONResponse({"error": {"message": "No LLM provider configured"}}, status_code=501)

    prompt_text = _extract_prompt(messages)

    if alak_enabled and prompt_text:
        tenant_id = request.headers.get("X-Tenant-ID", body.get("tenant_id", "default"))
        result = get_threat().scan_rishi(prompt_text, tenant_id)
        score = result.get("overall_threat_score", 0)

        if not result.get("safe", True):
            details = []
            maha = result.get("mahalanobis", {})
            if maha.get("anomaly"):
                details.append(f"OOD: {maha.get('distance', 0)}σ")
            knn = result.get("knn", {})
            if knn.get("threat"):
                details.append(f"KNN: {knn.get('nearest_family', '')} ({knn.get('similarity', 0):.0%})")
            if result.get("prompt_injection", 0) > 0.1:
                details.append(f"injection: {int(result['prompt_injection'] * 100)}%")
            if result.get("jailbreak", 0) > 0.1:
                details.append(f"jailbreak: {int(result['jailbreak'] * 100)}%")
            detail_text = " | ".join(details) if details else "threat detected"
            blocked_msg = (
                f"BLOCKED by Alak Rishi (score: {int(score * 100)}%)\n"
                f"Reason: {detail_text}\n\n"
                f"Switch to a '-raw' model variant to bypass."
            )
            if stream:

                async def bstream():
                    yield f"data: {json.dumps({'id': 'chatcmpl-rishi', 'object': 'chat.completion.chunk', 'created': 0, 'model': full_model, 'choices': [{'index': 0, 'delta': {'content': blocked_msg}, 'finish_reason': 'stop'}]})}\n\n"
                    yield "data: [DONE]\n\n"

                return StreamingResponse(bstream(), media_type="text/event-stream")
            return {
                "id": "chatcmpl-rishi",
                "object": "chat.completion",
                "created": 0,
                "model": full_model,
                "choices": [
                    {"index": 0, "message": {"role": "assistant", "content": blocked_msg}, "finish_reason": "stop"}
                ],
                "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            }

    forward_body = {
        "model": resolved_model,
        "messages": messages,
        "max_tokens": body.get("max_tokens", 500),
        "temperature": body.get("temperature", 0.3),
        "stream": stream,
    }
    if stream:

        async def ps():
            async for c in _llm_stream(base_url, api_key, resolved_model, forward_body):
                yield c

        return StreamingResponse(ps(), media_type="text/event-stream")
    resp_data = await _llm_sync(base_url, api_key, resolved_model, forward_body)
    for c in resp_data.get("choices", []):
        m = c.get("message", {})
        if m.get("content"):
            m["content"] = re.sub(r"<\s*think\s*>.*?<\s*/\s*think\s*>", "", m["content"], flags=re.DOTALL).strip()
    resp_data["model"] = full_model
    return resp_data


@router.get("/v3/health")
async def rishi_health():
    maha_ok, knn_ok = False, False
    maha_info, knn_info = {}, {}
    try:
        from app.fabrics.threat.mahalanobis_ood import get_mahalanobis

        m = get_mahalanobis()
        maha_ok = m.is_ready()
        maha_info = {"threshold": m._threshold} if maha_ok else {}
    except Exception as e:
        maha_info = {"error": str(e)[:60]}
    try:
        from app.fabrics.threat.vector_knn import get_knn

        k = get_knn()
        knn_ok = k.is_ready()
        knn_info = {"families": len(k._labels)} if knn_ok else {}
    except Exception as e:
        knn_info = {"error": str(e)[:60]}
    return {
        "status": "healthy",
        "version": "3.0",
        "layers": {"mahalanobis_ood": maha_ok, "knn": knn_ok, "info": {"mahalanobis": maha_info, "knn": knn_info}},
    }

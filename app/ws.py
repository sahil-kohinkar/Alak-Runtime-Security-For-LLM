"""
WebSocket streaming for real-time decision progress.

Instead of waiting 20 seconds for the full pipeline, clients see:
  1. "Threat scan: SAFE"  (instant)
  2. "Knowledge gathered: 4 entities" (instant)
  3. "DeepSeek Flash voting..." → "DeepSeek Flash: 92% confidence" (3s)
  4. (If escalated) "MiMo V2.5 voting..." → "MiMo V2.5: 88% confidence" (3s)
  5. "Consensus: 2/3 agree. Computing trust metrics..."
  6. Final decision vector with all metrics
"""

import json

from fastapi import WebSocket, WebSocketDisconnect

from app.middleware.auth import verify_token_ws


async def oracle_websocket(websocket: WebSocket):
    await websocket.accept()

    try:
        raw = await websocket.receive_text()
        msg = json.loads(raw)

        # Auth
        token = msg.get("token", "")
        try:
            await verify_token_ws(token)
        except Exception as e:
            await websocket.send_json(
                {"type": "error", "message": f"Auth failed: {str(e)}"}
            )
            await websocket.close()
            return

        prompt = msg.get("prompt", "")
        context = msg.get("context", {})

        if not prompt:
            await websocket.send_json(
                {"type": "error", "message": "No prompt provided"}
            )
            await websocket.close()
            return

        from app.di import get_fusion, get_graphify, get_threat

        get_fusion()

        # Step 1: Threat scan
        await websocket.send_json(
            {"type": "progress", "step": "threat_scan", "data": {"status": "scanning"}}
        )
        from app.di import get_fusion

        threat = get_threat()
        threat_result = await threat.scan_async(prompt)
        await websocket.send_json(
            {
                "type": "progress",
                "step": "threat_scan",
                "data": {
                    "safe": threat_result["safe"],
                    "score": threat_result["overall_threat_score"],
                },
            }
        )

        if not threat_result["safe"]:
            await websocket.send_json(
                {"type": "error", "message": "Prompt blocked by threat detection"}
            )
            await websocket.close()
            return

        # Step 2: Knowledge
        await websocket.send_json(
            {"type": "progress", "step": "knowledge", "data": {"status": "gathering"}}
        )
        graphify = get_graphify()
        knowledge_result = graphify.search_relevant(prompt)
        await websocket.send_json(
            {
                "type": "progress",
                "step": "knowledge",
                "data": {"entities": knowledge_result.get("total_relevant", 0)},
            }
        )

        # Step 3: Model voting — stream each vote
        from app.fabrics.model.consensus import ConsensusEngine
        from app.fabrics.model.router import TieredRouter
        from app.fabrics.oracle.fusion import BeamformingFusion
        from app.fabrics.trust.calibration import CalibrationService
        from app.fabrics.trust.confidence import ConfidenceEngine
        from app.fabrics.trust.entropy import EntropyEngine
        from app.fabrics.trust.evidence import EvidenceEngine
        from app.fabrics.trust.risk import RiskEngine

        consensus = ConsensusEngine()
        TieredRouter(consensus)
        model_context = BeamformingFusion._build_model_context_static(knowledge_result)

        await websocket.send_json(
            {
                "type": "progress",
                "step": "model_voting",
                "data": {"status": "tier1_starting", "model": "deepseek-v4-flash"},
            }
        )

        # Tier 1
        t1_results = await consensus.query_all(
            prompt, model_context, providers=["opencode-flash"]
        )
        if t1_results:
            r = t1_results[0]
            await websocket.send_json(
                {
                    "type": "progress",
                    "step": "model_vote",
                    "data": {
                        "provider": r.provider,
                        "answer": r.answer[:200],
                        "confidence": r.confidence,
                        "latency_ms": r.latency_ms,
                    },
                }
            )

        t1_confidence = t1_results[0].confidence if t1_results else 0

        if t1_confidence >= 85.0:
            all_responses = t1_results
            await websocket.send_json(
                {
                    "type": "progress",
                    "step": "model_voting",
                    "data": {"status": "tier1_sufficient", "confidence": t1_confidence},
                }
            )
        else:
            await websocket.send_json(
                {
                    "type": "progress",
                    "step": "model_voting",
                    "data": {
                        "status": "escalating",
                        "reason": f"confidence {t1_confidence}% < 85%",
                    },
                }
            )

            t2_results = await consensus.query_all(
                prompt, model_context, providers=["opencode-mimo", "opencode-pro"]
            )
            for r in t2_results:
                await websocket.send_json(
                    {
                        "type": "progress",
                        "step": "model_vote",
                        "data": {
                            "provider": r.provider,
                            "answer": r.answer[:200],
                            "confidence": r.confidence,
                            "latency_ms": r.latency_ms,
                        },
                    }
                )
            all_responses = t1_results + t2_results

        agreement = consensus.compute_agreement(all_responses)
        answer = consensus.resolve_answer(all_responses)

        await websocket.send_json(
            {
                "type": "progress",
                "step": "consensus",
                "data": {
                    "agreement": agreement,
                    "answer": answer[:200],
                    "total_votes": len(all_responses),
                },
            }
        )

        # Step 4: Trust + Evidence
        await websocket.send_json(
            {
                "type": "progress",
                "step": "trust_metrics",
                "data": {"status": "computing"},
            }
        )

        confidence_engine = ConfidenceEngine()
        evidence_engine = EvidenceEngine(graphify)
        evidence = evidence_engine.gather(prompt, knowledge_result, all_responses, 10)
        evidence_strength = confidence_engine.evidence_strength(evidence)

        cal = CalibrationService()
        conf_raw = confidence_engine.compute(agreement, evidence_strength, 0.85, 0.5)
        cal_result = cal.calibrate(conf_raw[0])

        entropy_engine = EntropyEngine()
        entropy_val, entropy_outcomes = entropy_engine.compute(all_responses)

        risk_engine = RiskEngine()
        domain_risk = risk_engine.domain_risk(context.get("domain", "general"))
        risk_label, risk_score = risk_engine.compute(
            cal_result["calibrated"],
            threat_result["overall_threat_score"],
            entropy_val,
            domain_risk,
        )

        # Final result
        result = {
            "query": prompt,
            "answer": answer,
            "confidence": cal_result["calibrated"],
            "confidence_interval": cal_result["interval"],
            "risk": risk_label,
            "risk_score": risk_score,
            "entropy": entropy_val,
            "entropy_outcomes": entropy_outcomes,
            "model_consensus": [
                {
                    "provider": r.provider,
                    "answer": r.answer,
                    "confidence": r.confidence,
                    "latency_ms": r.latency_ms,
                }
                for r in all_responses
            ],
            "consensus_agreement": agreement,
            "threat_assessment": threat_result,
            "evidence": [
                {
                    "source": e["source"],
                    "source_type": e["source_type"],
                    "relevance": e["relevance"],
                    "snippet": e.get("snippet", ""),
                }
                for e in evidence
            ],
            "graph_coverage": 0.5,
            "hitl_escalated": cal_result["calibrated"] < 60 or risk_label == "critical",
        }

        await websocket.send_json({"type": "result", "data": result})

    except WebSocketDisconnect:
        pass
    except Exception as e:
        try:
            await websocket.send_json({"type": "error", "message": str(e)})
        except Exception:
            pass
    finally:
        try:
            await websocket.close()
        except Exception:
            pass

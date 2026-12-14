"""
Trust Ledger — cryptographic chain linking decisions, evidence, model outputs,
confidence inputs, and final verdicts into an immutable, verifiable sequence.

This creates a tamper-evident chain: any modification to any link in the chain
produces a different hash, making the entire chain invalid.
"""

import hashlib
import json
from datetime import datetime, timezone


class TrustLedger:
    """Creates and verifies cryptographic chains of decision artifacts."""

    @staticmethod
    def create_chain(decision_result: dict) -> dict:
        """Create a trust ledger entry linking all decision artifacts.
        Returns a chain object that can be stored alongside the decision."""

        chain = []
        prev_hash = "0" * 16  # Genesis hash

        # Link 1: The query
        query_hash = hashlib.sha256(
            json.dumps(
                {"query": decision_result.get("query", "")}, sort_keys=True
            ).encode()
        ).hexdigest()[:16]
        block1 = TrustLedger._make_block("query", query_hash, prev_hash)
        chain.append(block1)
        prev_hash = block1["block_hash"]

        # Link 2: Threat assessment
        threat = decision_result.get("threat_assessment", {})
        threat_hash = hashlib.sha256(
            json.dumps(
                {
                    "threat_score": threat.get("overall_threat_score", 0),
                    "safe": threat.get("safe", True),
                },
                sort_keys=True,
            ).encode()
        ).hexdigest()[:16]
        block2 = TrustLedger._make_block("threat_assessment", threat_hash, prev_hash)
        chain.append(block2)
        prev_hash = block2["block_hash"]

        # Link 3: Model consensus votes
        votes = decision_result.get("model_consensus", [])
        votes_hash = hashlib.sha256(
            json.dumps(
                [
                    {"p": v.get("provider", ""), "c": v.get("confidence", 0)}
                    for v in votes
                ],
                sort_keys=True,
            ).encode()
        ).hexdigest()[:16]
        block3 = TrustLedger._make_block("model_consensus", votes_hash, prev_hash)
        chain.append(block3)
        prev_hash = block3["block_hash"]

        # Link 4: Evidence chain
        evidence = decision_result.get("evidence", [])
        evidence_hash = hashlib.sha256(
            json.dumps(
                [
                    {
                        "id": e.get("evidence_id", ""),
                        "hash": e.get("content_hash", ""),
                        "source": e.get("source", "")[:50],
                        "relevance": e.get("relevance", 0),
                    }
                    for e in evidence
                ],
                sort_keys=True,
            ).encode()
        ).hexdigest()[:16]
        block4 = TrustLedger._make_block("evidence", evidence_hash, prev_hash)
        chain.append(block4)
        prev_hash = block4["block_hash"]

        # Link 5: Confidence inputs + final verdict
        verdict_hash = hashlib.sha256(
            json.dumps(
                {
                    "answer": decision_result.get("answer", ""),
                    "confidence": decision_result.get("confidence", 0),
                    "risk": decision_result.get("risk", ""),
                    "risk_score": decision_result.get("risk_score", 0),
                    "consensus_agreement": decision_result.get(
                        "consensus_agreement", 0
                    ),
                    "hitl_escalated": decision_result.get("hitl_escalated", False),
                },
                sort_keys=True,
            ).encode()
        ).hexdigest()[:16]
        block5 = TrustLedger._make_block("final_verdict", verdict_hash, prev_hash)
        chain.append(block5)

        root_hash = block5["block_hash"]

        return {
            "decision_id": decision_result.get("decision_id", ""),
            "root_hash": root_hash,
            "chain_length": len(chain),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "chain": chain,
        }

    @staticmethod
    def verify_chain(chain_data: dict) -> dict:
        """Verify a trust ledger chain. Re-computes every block hash and the chain links."""
        if not chain_data.get("chain"):
            return {"status": "empty_chain", "valid": False}

        blocks = chain_data["chain"]
        prev_hash = "0" * 16
        results = []

        for block in blocks:
            recomputed = hashlib.sha256(
                json.dumps(
                    {
                        "type": block.get("block_type", block.get("type", "")),
                        "content_hash": block.get("content_hash", ""),
                        "prev_hash": block.get("prev_hash", ""),
                        "timestamp": block.get("timestamp", ""),
                    },
                    sort_keys=True,
                ).encode()
            ).hexdigest()[:16]

            link_valid = block.get("prev_hash", "") == prev_hash
            hash_valid = recomputed == block.get("block_hash", "")

            results.append(
                {
                    "block_type": block.get("block_type", "unknown"),
                    "hash_valid": hash_valid,
                    "link_valid": link_valid,
                }
            )

            if not hash_valid or not link_valid:
                return {
                    "status": "tampered",
                    "valid": False,
                    "failed_at": block.get("type", "unknown"),
                    "details": results,
                }

            prev_hash = block["block_hash"]

        return {
            "status": "verified",
            "valid": True,
            "root_hash": chain_data.get("root_hash", ""),
            "blocks_verified": len(results),
        }

    @staticmethod
    def _make_block(block_type: str, content_hash: str, prev_hash: str) -> dict:
        ts = datetime.now(timezone.utc).isoformat()
        payload = json.dumps(
            {
                "type": block_type,
                "content_hash": content_hash,
                "prev_hash": prev_hash,
                "timestamp": ts,
            },
            sort_keys=True,
        )
        block_hash = hashlib.sha256(payload.encode()).hexdigest()[:16]
        return {
            "block_type": block_type,
            "content_hash": content_hash,
            "prev_hash": prev_hash,
            "timestamp": ts,
            "block_hash": block_hash,
        }

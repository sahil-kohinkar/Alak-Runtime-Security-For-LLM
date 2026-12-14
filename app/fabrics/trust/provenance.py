"""
Evidence Provenance — tracks who, when, and with what confidence every evidence item was collected.
Provides SHA256 hashing for chain-of-custody verification.
"""

import hashlib
import json
import uuid
from datetime import datetime, timezone


class EvidenceProvenance:
    """Attaches provenance metadata to evidence items."""

    @staticmethod
    def stamp(
        evidence_item: dict,
        added_by: str = "oracle",
        source_confidence: float | None = None,
    ) -> dict:
        """Add provenance fields to an evidence item. Returns the enriched item."""
        item = evidence_item.copy()
        item["evidence_id"] = str(uuid.uuid4())
        item["created_at"] = datetime.now(timezone.utc).isoformat()
        item["added_by"] = added_by
        item["source_confidence"] = source_confidence or item.get("relevance", 0.5)

        # SHA256 hash of the evidence content (immutable fingerprint)
        content_to_hash = json.dumps(
            {
                "source": item.get("source", ""),
                "source_type": item.get("source_type", ""),
                "snippet": item.get("snippet", ""),
                "relevance": item.get("relevance", 0),
            },
            sort_keys=True,
        )
        item["content_hash"] = hashlib.sha256(content_to_hash.encode()).hexdigest()[:16]

        return item

    @staticmethod
    def verify_chain(evidence_items: list[dict]) -> dict:
        """Verify the integrity of an evidence chain. Re-computes hashes and checks for tampering."""
        results = []
        for item in evidence_items:
            expected = item.get("content_hash", "")
            if not expected:
                results.append(
                    {
                        "evidence_id": item.get("evidence_id", "unknown"),
                        "status": "no_hash",
                    }
                )
                continue

            recomputed = hashlib.sha256(
                json.dumps(
                    {
                        "source": item.get("source", ""),
                        "source_type": item.get("source_type", ""),
                        "snippet": item.get("snippet", ""),
                        "relevance": item.get("relevance", 0),
                    },
                    sort_keys=True,
                ).encode()
            ).hexdigest()[:16]

            results.append(
                {
                    "evidence_id": item.get("evidence_id", "unknown"),
                    "status": "verified" if recomputed == expected else "TAMPERED",
                    "hash_match": recomputed == expected,
                }
            )

        tampered = [r for r in results if r["status"] == "TAMPERED"]
        return {
            "total_items": len(results),
            "verified": len(results) - len(tampered),
            "tampered": len(tampered),
            "chain_intact": len(tampered) == 0,
            "details": results,
        }

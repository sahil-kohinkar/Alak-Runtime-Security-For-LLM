from app.fabrics.knowledge.graphify import Graphify
from app.fabrics.trust.provenance import EvidenceProvenance


class EvidenceEngine:
    """Explains WHY a decision was made.
    Tracks sources, graph paths, documents, and historical decisions."""

    def __init__(self, graphify: Graphify):
        self.graph = graphify

    async def gather(
        self,
        query: str,
        knowledge_results: dict,
        model_responses: list,
        max_items: int = 10,
    ) -> list[dict]:
        evidence = []

        # 1. Graph-based evidence: entity relations
        for entity_result in knowledge_results.get("entities", []):
            for rel in entity_result.get("relations", []):
                evidence.append(
                    {
                        "source": f"graph://{rel['source']}->{rel['target']}",
                        "source_type": "knowledge_graph",
                        "relevance": entity_result.get("coverage", 0.5) * 0.8,
                        "snippet": f"{rel['source']} —[{rel['relation']}]→ {rel['target']}",
                    }
                )

        # 2. Model confidence as evidence
        for resp in model_responses:
            evidence.append(
                {
                    "source": f"model://{resp.provider}",
                    "source_type": "model_vote",
                    "relevance": resp.confidence / 100.0,
                    "snippet": f"{resp.provider}: {resp.answer[:200]} (confidence: {resp.confidence}%)",
                }
            )

        # 3. Find graph paths between query entities
        keywords = [
            w.lower()
            for w in query.split()
            if len(w) > 3
            and w.lower()
            not in {
                "what",
                "should",
                "would",
                "could",
                "which",
                "where",
                "when",
                "about",
                "there",
                "their",
                "they",
                "this",
                "that",
                "with",
                "from",
                "have",
                "been",
            }
        ]
        for i in range(len(keywords)):
            for j in range(i + 1, len(keywords)):
                paths = await self.graph.find_paths(keywords[i], keywords[j])
                for path in paths:
                    evidence.append(
                        {
                            "source": f"graph_path://{'->'.join(path)}",
                            "source_type": "graph_path",
                            "relevance": 0.85,
                            "snippet": " → ".join(path),
                        }
                    )

        # Sort by relevance, limit
        evidence.sort(key=lambda e: e["relevance"], reverse=True)
        evidence = evidence[:max_items]

        # Attach provenance to every evidence item
        return [EvidenceProvenance.stamp(e) for e in evidence]

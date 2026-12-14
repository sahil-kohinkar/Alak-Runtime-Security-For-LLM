"""
Graph Ingestion Engine — auto-extracts entities and relations from text.
Uses the model fabric to parse knowledge and add it to the graph.
Keeps the knowledge graph fresh — silent failure mode if graph goes stale.
"""

from app.fabrics.knowledge.graphify import Graphify


class GraphIngestionEngine:
    """Auto-ingests knowledge from text into Graphify via LLM extraction."""

    SYSTEM_PROMPT = """You are a knowledge graph builder. Extract entities and relationships from the text.

Output ONLY a JSON object with this exact format:
{
  "entities": ["entity1", "entity2", ...],
  "relations": [
    {"source": "entity1", "target": "entity2", "relation": "verb phrase describing relationship"}
  ]
}

Rules:
- Entity names should be lowercase, use underscores for spaces
- Extract 2-8 entities and 1-6 relations
- Focus on factual relationships only
- Do not invent entities not mentioned in the text"""

    def __init__(self, graphify: Graphify):
        self.graph = graphify

    async def ingest_text(self, text: str) -> dict:
        """Simple keyword-based extraction for MVP.
        Production: Replace with LLM-based extraction using model fabric."""
        entities = self._extract_entities(text)
        relations = self._extract_relations(text, entities)

        added = 0
        for rel in relations:
            await self.graph.add_fact(rel["source"], rel["target"], rel["relation"])
            added += 1

        health = await self.graph.health()
        return {
            "entities_found": entities,
            "relations_added": added,
            "graph_nodes": health["nodes"],
            "graph_edges": health["edges"],
        }

    async def ingest_with_llm(self, text: str, provider) -> dict:
        """Production path: use an LLM to extract structured knowledge."""
        prompt = f"Extract entities and relations from this text:\n\n{text}"
        response = await provider.generate(prompt, "")
        # Parse JSON from response
        import json
        import re

        json_match = re.search(r"\{[\s\S]*\}", response.answer)
        if not json_match:
            return self.ingest_text(text)  # Fallback to keyword

        try:
            data = json.loads(json_match.group())
            added = 0
            for rel in data.get("relations", []):
                if "source" in rel and "target" in rel and "relation" in rel:
                    self.graph.add_fact(rel["source"], rel["target"], rel["relation"])
                    added += 1
            return {
                "entities_found": data.get("entities", []),
                "relations_added": added,
                "method": "llm",
            }
        except json.JSONDecodeError:
            return self.ingest_text(text)

    def _extract_entities(self, text: str) -> list[str]:
        """Simple keyword entity extraction."""
        # Extract capitalized phrases, proper nouns
        import re

        words = text.lower().split()
        # Filter to significant nouns (3+ chars, not common words)
        stop_words = {
            "the",
            "and",
            "for",
            "that",
            "this",
            "with",
            "from",
            "have",
            "been",
            "are",
            "was",
            "were",
            "will",
            "would",
            "could",
            "should",
            "what",
            "when",
            "where",
            "which",
            "who",
            "how",
            "why",
            "not",
            "but",
            "all",
        }
        entities = []
        for word in words:
            clean = re.sub(r"[^a-z0-9_]", "", word.lower())
            if len(clean) >= 3 and clean not in stop_words and clean not in entities:
                entities.append(clean)
        return entities[:8]

    def _extract_relations(self, text: str, entities: list[str]) -> list[dict]:
        """Simple co-occurrence-based relation extraction."""
        relations = []
        seen = set()
        for i, e1 in enumerate(entities):
            for e2 in entities[i + 1 :]:
                pair = tuple(sorted([e1, e2]))
                if pair in seen:
                    continue
                seen.add(pair)
                # Check if they appear near each other in text
                pos1 = text.lower().find(e1)
                pos2 = text.lower().find(e2)
                if pos1 >= 0 and pos2 >= 0 and abs(pos2 - pos1) < 150:
                    relations.append(
                        {
                            "source": e1,
                            "target": e2,
                            "relation": "related_to",
                        }
                    )
        return relations[:6]

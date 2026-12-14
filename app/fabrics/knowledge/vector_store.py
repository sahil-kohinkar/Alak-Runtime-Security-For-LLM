from typing import Optional

from qdrant_client import QdrantClient
from qdrant_client.models import Distance, PointStruct, VectorParams

from app.config import settings


class VectorStore:
    """Vector intelligence layer backed by Qdrant.
    Stores document embeddings and retrieves relevant context for decisions."""

    COLLECTION = "alak_knowledge"

    def __init__(self, client: Optional[QdrantClient] = None):
        self.client = client or QdrantClient(url=settings.qdrant_url)

    def ensure_collection(self, vector_size: int = 1536):
        collections = [c.name for c in self.client.get_collections().collections]
        if self.COLLECTION not in collections:
            self.client.create_collection(
                collection_name=self.COLLECTION,
                vectors_config=VectorParams(size=vector_size, distance=Distance.COSINE),
            )

    def upsert(self, doc_id: str, vector: list[float], payload: dict):
        self.client.upsert(
            collection_name=self.COLLECTION,
            points=[PointStruct(id=doc_id, vector=vector, payload=payload)],
        )

    def search(self, query_vector: list[float], limit: int = 10) -> list[dict]:
        results = self.client.search(
            collection_name=self.COLLECTION,
            query_vector=query_vector,
            limit=limit,
        )
        return [
            {
                "id": hit.id,
                "score": hit.score,
                "payload": hit.payload,
            }
            for hit in results
        ]

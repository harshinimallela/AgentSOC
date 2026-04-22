"""
RAG Engine — Session memory + optional ChromaDB.
Embeddings: HuggingFace (free, local) with Groq as no-embed fallback.
"""

import os, asyncio, logging, json
from typing import List

logger = logging.getLogger(__name__)

CHROMA_HOST = os.getenv("CHROMA_HOST", "localhost")
CHROMA_PORT = int(os.getenv("CHROMA_PORT", "8000"))


class RAGEngine:
    def __init__(self):
        self._client     = None
        self._collection = None
        self._embeddings = None
        self.memory: list = []   # fast in-process session memory

    def _get_embeddings(self):
        """
        Use HuggingFace sentence-transformers (free, local, no API key).
        Falls back to None (session-memory-only mode) if not installed.
        """
        if self._embeddings is None:
            try:
                from langchain_community.embeddings import HuggingFaceEmbeddings
                self._embeddings = HuggingFaceEmbeddings(
                    model_name="all-MiniLM-L6-v2",
                    model_kwargs={"device": "cpu"},
                )
                logger.info("[RAG] Using HuggingFace embeddings (free, local)")
            except Exception as e:
                logger.warning(f"[RAG] HuggingFace embeddings unavailable: {e} — using session memory only")
        return self._embeddings

    def _get_collection(self):
        if self._collection is None:
            try:
                import chromadb
                from chromadb.config import Settings
                cli = chromadb.HttpClient(
                    host=CHROMA_HOST, port=CHROMA_PORT,
                    settings=Settings(anonymized_telemetry=False),
                )
                self._collection = cli.get_or_create_collection(
                    "cyberagent_incidents",
                    metadata={"hnsw:space": "cosine"},
                )
                logger.info(f"[RAG] Connected to ChromaDB @ {CHROMA_HOST}:{CHROMA_PORT}")
            except Exception as e:
                logger.warning(f"[RAG] ChromaDB unavailable: {e} — session memory only")
        return self._collection

    def _build_text(self, target, red, blue, report) -> str:
        return (
            f"Target: {target}\n"
            f"Risk: {blue.get('overall_risk','unknown')}\n"
            f"Score: {blue.get('risk_score',0)}/100\n"
            f"Techniques: {', '.join(t.get('technique_id','') for t in blue.get('detected_threats',[]))}\n"
            f"CVEs: {', '.join(v.get('cve','') for v in red.get('vulnerabilities',[]))}\n"
            f"Summary: {report.get('executive_summary','')[:200]}"
        )

    async def store_incident(self, scan_id: str, target: str, red: dict, blue: dict, report: dict):
        # Always store in fast session memory
        self.memory.append({
            "scan_id": scan_id,
            "target":  target,
            "risk":    blue.get("overall_risk", "unknown"),
            "score":   blue.get("risk_score", 0),
            "summary": report.get("executive_summary", "")[:200],
        })
        self.memory = self.memory[-50:]

        # Try ChromaDB
        col = self._get_collection()
        emb = self._get_embeddings()
        if not col or not emb:
            return
        try:
            text = self._build_text(target, red, blue, report)
            loop = asyncio.get_event_loop()
            e    = await loop.run_in_executor(None, lambda: emb.embed_query(text))
            col.add(
                ids=[scan_id], embeddings=[e], documents=[text],
                metadatas=[{
                    "target":  target,
                    "risk":    blue.get("overall_risk", ""),
                    "summary": report.get("executive_summary", "")[:200],
                }],
            )
            logger.info(f"[RAG] Stored incident: {scan_id}")
        except Exception as ex:
            logger.warning(f"[RAG] Store error: {ex}")

    async def retrieve_similar(self, target: str, k: int = 3) -> List[dict]:
        if self.memory:
            return self.memory[-k:]

        col = self._get_collection()
        emb = self._get_embeddings()
        if not col or not emb:
            return []
        try:
            loop = asyncio.get_event_loop()
            e    = await loop.run_in_executor(None, lambda: emb.embed_query(f"security assessment {target}"))
            res  = col.query(query_embeddings=[e], n_results=k, include=["metadatas", "distances"])
            return [
                {**m, "similarity": round(1 - d, 3)}
                for m, d in zip(res["metadatas"][0], res["distances"][0])
                if d < 0.75
            ]
        except Exception as ex:
            logger.warning(f"[RAG] Retrieve error: {ex}")
            return []

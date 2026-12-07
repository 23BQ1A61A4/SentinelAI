"""
SentinelAI — Standalone Retrieval-Augmented Generation (RAG) Utility

Reuses the shared repository TF-IDF VectorStore & Knowledge Base
(`backend.app.rag.rag_engine` and `backend.app.rag.knowledge_base`) to expose
a lightweight CLI and Python API alongside the main AI Security Copilot.
"""

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

# Ensure repository root is importable when invoked as a direct script
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from backend.app.rag.knowledge_base import KNOWLEDGE_BASE
from backend.app.rag.rag_engine import (
    citations_of,
    format_context,
    knowledge_base_stats,
    retrieve,
)


class MiniRAGApp:
    """Standalone Retrieval-Augmented Generation utility for SentinelAI security guidance."""

    def __init__(self, default_top_k: int = 4):
        self.default_top_k = max(1, int(default_top_k))

    def get_stats(self) -> Dict[str, Any]:
        stats = knowledge_base_stats()
        return {
            "module": "Retrieval-Augmented Generation (RAG) System",
            "documents": stats.get("documents", len(KNOWLEDGE_BASE)),
            "chunks": stats.get("chunks", 0),
            "tfidf_dimensions": stats.get("dimensions", 0),
        }

    def query(
        self,
        question: str,
        top_k: Optional[int] = None,
        api_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        clean_q = (question or "").strip()
        if not clean_q:
            raise ValueError("Query must not be empty.")

        k = max(1, int(top_k if top_k is not None else self.default_top_k))
        results = retrieve(clean_q, k=k)
        context = format_context(results)
        citations = citations_of(results)

        effective_key = (api_key or os.getenv("GEMINI_API_KEY", "")).strip()
        answer_text = None
        engine_used = "deterministic_tfidf_mini_rag"

        if effective_key:
            try:
                from google import genai
                from backend.app.config import GEMINI_MODEL

                prompt = (
                    "Answer the security question concisely using ONLY the retrieved knowledge base chunks below. "
                    "Cite source titles explicitly.\n\n"
                    f"Context:\n{context}\n\nQuestion: {clean_q}"
                )
                client = genai.Client(api_key=effective_key)
                resp = client.models.generate_content(
                    model=GEMINI_MODEL or "gemini-2.5-flash",
                    contents=prompt,
                )
                if getattr(resp, "text", None) and resp.text.strip():
                    answer_text = resp.text.strip()
                    engine_used = "tfidf_mini_rag_plus_gemini"
            except Exception:
                answer_text = None

        if not answer_text:
            if not results:
                answer_text = (
                    "No matching security guidance chunks exceeded the TF-IDF similarity threshold. "
                    "Try keywords such as SQL injection, access control, authentication, cryptography, or rate limit."
                )
            else:
                snippets: List[str] = []
                for idx, item in enumerate(results[:3], 1):
                    chunk = item["chunk"]
                    snippets.append(
                        f"[{idx}] {chunk['title']} ({chunk['source']}, score={item['score']:.3f}): "
                        f"{chunk['text'][:280].strip()}..."
                    )
                answer_text = "\n\n".join(snippets)

        return {
            "module": "Retrieval-Augmented Generation (RAG) System",
            "query": clean_q,
            "engine": engine_used,
            "top_k_requested": k,
            "retrieved_count": len(results),
            "answer": answer_text,
            "citations": citations,
            "context": context,
            "matches": [
                {
                    "chunk_id": r["chunk"]["id"],
                    "title": r["chunk"]["title"],
                    "source": r["chunk"]["source"],
                    "score": round(float(r["score"]), 4),
                    "text": r["chunk"]["text"],
                }
                for r in results
            ],
        }


def run_mini_rag_query(
    question: str,
    top_k: int = 4,
    api_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Convenience wrapper executing a standalone Retrieval-Augmented Generation query."""
    return MiniRAGApp(default_top_k=top_k).query(question=question, top_k=top_k, api_key=api_key)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="SentinelAI Standalone RAG CLI (reuses backend.app.rag.rag_engine)"
    )
    parser.add_argument("--query", "-q", type=str, default="", help="Single question to query against the knowledge base.")
    parser.add_argument("--top-k", "-k", type=int, default=4, help="Maximum chunks to retrieve (default: 4).")
    parser.add_argument("--interactive", "-i", action="store_true", help="Launch interactive REPL prompt loop.")
    parser.add_argument("--json", action="store_true", help="Print structured JSON output.")
    parser.add_argument("--stats", action="store_true", help="Print knowledge base index statistics and exit.")
    args = parser.parse_args(argv)

    app = MiniRAGApp(default_top_k=args.top_k)

    if args.stats:
        print(json.dumps(app.get_stats(), indent=2))
        return 0

    def _display(res: Dict[str, Any]) -> None:
        if args.json:
            print(json.dumps(res, indent=2))
            return
        print("=" * 72)
        print(f"SentinelAI RAG Retrieval ({res['engine']})")
        print(f"Query: {res['query']}")
        print("-" * 72)
        print(res["answer"])
        print("-" * 72)
        print("Citations:")
        if res["citations"]:
            for c in res["citations"]:
                print(f"  - {c}")
        else:
            print("  - None")
        print("=" * 72)

    if args.query.strip():
        _display(app.query(args.query, top_k=args.top_k))
        return 0

    if args.interactive:
        print("SentinelAI RAG Interactive CLI (type 'exit' or 'quit' to stop)")
        print(f"Index Stats: {app.get_stats()}")
        while True:
            try:
                user_q = input("\nmini-rag> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if not user_q or user_q.lower() in {"exit", "quit"}:
                break
            _display(app.query(user_q, top_k=args.top_k))
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

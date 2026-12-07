# SentinelAI — Standalone Retrieval-Augmented Generation (RAG) Utility

## Overview
`modules/m0_foundation/mini_rag.py` provides a lightweight, standalone RAG CLI and Python utility built directly on SentinelAI's core security knowledge base and TF-IDF retriever:
- `backend/app/rag/knowledge_base.py` (`KNOWLEDGE_BASE`)
- `backend/app/rag/rag_engine.py` (`VectorStore`, `chunk_document`, `retrieve`, `format_context`, `citations_of`, `knowledge_base_stats`)

It reuses the shared vector store cleanly without duplicating indexing logic or replacing the interactive **AI Security Copilot** (`RAGPipelineService` / `ConversationalCodeAssistant` in `frontend/app.py`).

## Features
- Deterministic offline TF-IDF cosine similarity retrieval and citation extraction.
- Optional Google Gemini synthesis when `GEMINI_API_KEY` is configured in the environment (falls back cleanly to retrieved knowledge-base snippets offline).
- Supports single-shot CLI queries, JSON output mode, knowledge-base index stats, and interactive REPL mode.

## Usage

### 1. Print Knowledge-Base Index Statistics
```powershell
python -m modules.m0_foundation.mini_rag --stats
```

### 2. Run a Single Query (Offline or With `GEMINI_API_KEY`)
```powershell
python -m modules.m0_foundation.mini_rag --query "How do we prevent SQL injection and broken access control?" --top-k 4
```

### 3. Machine-Readable JSON Output
```powershell
python -m modules.m0_foundation.mini_rag --query "API key encryption and secrets management" --json
```

### 4. Interactive REPL Mode
```powershell
python -m modules.m0_foundation.mini_rag --interactive
```

### 5. Python Import Usage
```python
from modules.m0_foundation import MiniRAGApp, run_mini_rag_query

res = run_mini_rag_query("How to prevent XSS and improper output handling?", top_k=3)
print(res["citations"])
print(res["answer"])
```

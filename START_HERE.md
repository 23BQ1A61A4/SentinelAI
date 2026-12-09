# SentinelAI — Unified Quickstart Guide

**Project Title:** *Agentic AI-Based Smart Compliance Auditor & AI Security Validation Platform for Enterprise LLM Systems*

## Option 1: Unified Website (Recommended — Single Server)

### Quick Start (Windows)
1. Double-click **`START_WEBSITE.bat`** inside `E:\3-2AllSub\4-1majorProject\sentinelaiMajorProject`.
2. On first run, it automatically creates `.venv` and installs dependencies from `requirements-web.txt` (internet required on first setup only).
3. Wait for `http://127.0.0.1:8000` to open in your browser (refresh once if opened before server startup finishes).
4. Keep the terminal window open while using the platform; press `Ctrl+C` to stop.

### Manual Command Prompt Startup
```bat
py -3 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements-web.txt
.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

### Website Endpoints
- Primary SentinelAI Web Platform: `http://127.0.0.1:8000/`
- Legacy Code Inspection Portal: `http://127.0.0.1:8000/legacy`
- Interactive OpenAPI Docs: `http://127.0.0.1:8000/docs`

---

## Option 2: Optional Streamlit Dashboard

If you prefer the original multi-page Streamlit Command Center:
1. Ensure dependencies from `requirements.txt` are installed in your Python environment (`pip install -r requirements.txt`).
2. Double-click **`start_app.bat`** (or run `python -m streamlit run frontend/app.py`).
3. Open `http://localhost:8501`.

Both interfaces share the same FastAPI backend, SQLite database (`backend/app/data/analyses.db`), JWT/RBAC rules, 13 agent subsystems, SPEP security framework, and RAG pipeline.

---

## Optional Google Gemini API Key
- Deterministic offline rule-based and TF-IDF modes work without any API key.
- To enable optional Gemini reasoning, either:
  - Click **Gemini** in the top navigation bar of the website to enter an ephemeral session-memory key (transmitted solely via `X-Gemini-Api-Key` header; never written to browser storage, logs, or SQLite), **or**
  - Copy `.env.example` to `.env`, set `GEMINI_API_KEY` and `GEMINI_MODEL=gemini-2.5-flash`, and restart the server.

---

## Automated Verification Commands
```bat
run_tests.bat
```
Or manually:
```bat
.venv\Scripts\python.exe modules\security_control_catalogue\validator.py
.venv\Scripts\python.exe -m pytest backend\tests -v
```

---

## Scope & Research Disclaimers
- SentinelAI is an academic research prototype — compliance scores, risk tiers, forecasts, and financial exposure ranges are research estimates, not certified audits or production penetration tests.
- Localhost quick-demo persona switching (`POST /auth/demo-login`) is automatically restricted to localhost unless explicitly enabled/disabled via `SENTINEL_ENABLE_DEMO_LOGIN` or `SENTINEL_ENV=production`. Disable demo mode and enforce HTTPS before any non-local deployment.

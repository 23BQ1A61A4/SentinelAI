# SentinelAI — Automated Test Suite Inventory & Verification Guide

**Project**: *SentinelAI — Agentic AI-Based Smart Compliance Auditor & AI Security Validation Platform for Enterprise LLM Systems*  
**Test Harness**: Pytest (`backend/tests/`) & Control Catalogue Validator (`modules/security_control_catalogue/validator.py`)  
**Batch**: `AIML-B05` · Major Project · 2026–2027  

---

## 1. Current Verification Status

> [!IMPORTANT]
> **Runtime Verification Status:** This document describes the test suite modules currently present in the repository. Previously recorded test counts from earlier iterations were removed because the codebase has since received database migration updates, RBAC hardening, RAG TF-IDF upgrades, agent updates, and feature-package restructuring. Run the commands in Section 3 in your local Python environment to obtain an authoritative current pass/fail report.

---

## 2. Automated Test Suite Inventory

| Test Module / Tool | Scope Covered | Status |
| :--- | :--- | :--- |
| `modules/security_control_catalogue/validator.py` | 14 NIST SP 800-53 controls, CSF 2.0 subcategories, 24 ISO OLIR rows, 32 M:N CSV edges, 100% questionnaire coverage. | Pending local execution |
| `backend/tests/test_security_control_catalogue.py` | Schema and referential integrity checks for `controls.json`, `threats.json`, `threat_control_mapping.json`, `iso_nist_mapping.csv`, and `questionnaire.json`. | Pending local execution |
| `backend/tests/test_rag_catalogue_corpus.py` | Standalone RAG CLI/API, catalogue integrity, compliance policy sources, synthetic `[SYNTHETIC]` labeling, verbatim evidence-span checks, independent dual-annotator rules, 3×3 Cohen's Kappa, and `/compliance/*` RBAC endpoints. | Pending local execution |
| `backend/tests/test_compliance_orchestrator.py` | `ComplianceOrchestrator` initialization, offline audit pipelines, timings, and multi-agent outputs. | Pending local execution |
| `backend/tests/test_compliance_agents.py` | Unit tests for Policy, Compliance, Red Team, Blue Team, Judge, Debate Engine (including Gemini callback + fallback), Decision, Risk, Forecast, Roadmap, and Memory agents. | Pending local execution |
| `backend/tests/test_compliance_database.py` | Pre-seeded authentication hashes, registration/role updates, SIEM logging, audit persistence, and child-first transactional `delete_compliance_audit()` cleanup. | Pending local execution |
| `backend/tests/test_compliance_api.py` | FastAPI `/health`, `/organizations`, `/audit/*`, longitudinal memory comparison, and PDF/JSON/Markdown report downloads. | Pending local execution |
| `backend/tests/test_phase1_security_and_bugs.py` | PBKDF2 password hashing, JWT signing/expiry, External Auditor RBAC enforcement (including read-only `/query`), DLP & Verhoeff Aadhaar validation, and report checksums. | Pending local execution |
| `backend/tests/test_phase2_integration_fixes.py` | Query-scoped `audit_id` isolation, non-mutating GET routes, login brute-force rate limiting (`HTTP 429`), active-audit RAG grounding, Unified Evidence Chain, Judge Reliability Lab, and Adaptive Red-Team Lab. | Pending local execution |
| `backend/tests/test_reports_and_hashes.py` | SHA-256 certificate hashing and ReportLab PDF, OpenPyXL Excel, Markdown, and JSON generation. | Pending local execution |
| `backend/tests/test_rag.py` | Tokenization, chunking, vector retrieval over `KNOWLEDGE_BASE`, and `RAGPipelineService` TF-IDF retrieval tests. | Pending local execution |
| `backend/tests/test_api_e2e.py` | Code-inspection `/api/validate`, `/api/analyze`, `/api/chat`, `/api/stats`, and `/api/reports/*` authentication and RBAC contracts. | Pending local execution |

---

## 3. How to Execute Tests Locally

### 1-Click Windows Batch Runner:
In the project root folder, run `run_tests.bat`.

### Command-Line Execution:
```bash
# Run Security Control Catalogue integrity validator
py modules/security_control_catalogue/validator.py

# Run all pytest test suites
py -m pytest backend/tests -v --tb=short
```

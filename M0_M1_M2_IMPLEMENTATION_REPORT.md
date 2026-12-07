# SentinelAI — Modules M0, M1 & M2 Implementation Report

**Project:** *Agentic AI-Based Smart Compliance Auditor & AI Security Validation Platform for Enterprise LLM Systems*  
**Workspace:** `E:\3-2AllSub\4-1majorProject\sentinelaiMajorProject`  
**Baseline Preserved:** Existing 12-agent pipeline, RAG engine, SQLite `analyses.db` user/audit/research rows, RBAC/JWT security, Innovation 1/3/5 modules, and dark-glass UI navigation remain intact.

---

## 1. Core Modules Covered

- **M0 – Standalone Mini RAG** (`modules/m0_foundation/`)
- **M1 – Control Catalogue & Threat Taxonomy** (`modules/m1_control_catalogue/`)
- **M2 – Compliance Corpus & Gold Labels** (`modules/m2_compliance_corpus/`, integrated with SQLite, FastAPI, and Streamlit)

---

## 2. Files Created & Modified

### Module Files & Documentation
1. `modules/m0_foundation/__init__.py` — Exports `MiniRAGApp` and `run_mini_rag_query`.
2. `modules/m0_foundation/mini_rag.py` — Standalone M0 Mini RAG CLI & Python API reusing `backend.app.rag.rag_engine` and `backend.app.rag.knowledge_base`.
3. `modules/m0_foundation/README.md` — Standalone M0 Mini RAG setup and CLI usage documentation.
4. `modules/m1_control_catalogue/controls.json` — Added `"nist_csf_2_0_subcategory"` across all 14 controls while preserving all legacy fields.
5. `modules/m1_control_catalogue/controls.csv` — Added `nist_csf_2_0_subcategory` column across all 14 controls.
6. `modules/m1_control_catalogue/questionnaire.json` — Added `Q-IR-03` for `IR-5` (`Incident Monitoring`), completing 14/14 (`100.0%`) control coverage (`total_possible_score = 145`).
7. `modules/m1_control_catalogue/threat_control_many_to_many.csv` — Normalized 32-edge (`M2M-01`..`M2M-32`) OWASP LLM Threat ↔ NIST Control relational CSV.
8. `modules/m1_control_catalogue/validator.py` — Added programmatic `validate_m1_catalogue()` checking CSF 2.0 fields, M2M CSV edge parity, and 100% questionnaire coverage.
9. `modules/m2_compliance_corpus/__init__.py` — Package exports for M2 service functions.
10. `modules/m2_compliance_corpus/source_registry.json` — Honest external metadata registry of 5 SANS/University/Company security policy references (`collection_status: external_reference_only_not_fetched`).
11. `modules/m2_compliance_corpus/synthetic_policies.json` — 3 `[SYNTHETIC]` fictional policy charters (`SYNTH-POL-01`, `SYNTH-POL-02`, `SYNTH-POL-03`) with deliberately planted control gaps.
12. `modules/m2_compliance_corpus/service.py` — Policy ingestion validation, M1 control mapping, 3-class coverage validation + evidence-span substring verification, dual-annotator pairing, exact 3×3 multi-class Cohen's Kappa, clearly labeled illustrative sample workflow, CSV template export, and JSON gold export.
13. `modules/m2_compliance_corpus/DATA_CARD.md` — Dataset card detailing synthetic boundaries, M1 control scope, and annotation protocol.

### Backend, UI, Documentation & Tests
14. `backend/app/database.py` — Added `m2_policy_documents`, `m2_annotations`, `m2_adjudications` tables, non-destructive `INSERT OR IGNORE` seeding of `synthetic_policies.json`, M2 CRUD helpers, and included M2 counts in `get_system_health_status()`.
15. `backend/app/main.py` — Added 10 JWT-protected `/m2/*` endpoints enforcing `require_write_access` (`External Auditor` blocked with HTTP `403` on writes).
16. `frontend/app.py` — Added `_api_get_or_fallback` and integrated `"📚 M2 Compliance Corpus & Gold Labels"` as a second tab alongside `"📋 Standards Control Audit"` inside Page 4 (`Compliance (ISO & NIST)` / `GRC Compliance Dashboard` / `Standards Evidence Inspection`) without disturbing existing navigation or theme.
17. `backend/tests/test_week1_week2_m0_m1_m2.py` — Automated tests for M0 Mini RAG, M1 14/14 catalogue integrity, M2 dual-annotator constraints, 3×3 Cohen's Kappa math, exports, and FastAPI `/m2/*` RBAC.
18. `README.md`, `docs/MODULE_DOCUMENTATION.md`, `docs/API_DOCUMENTATION.md`, `M0_M1_M2_REQUIREMENTS_AUDIT.md`, and `M0_M1_M2_IMPLEMENTATION_REPORT.md` — Integrated architecture, module, and API documentation.

---

## 3. Key Technical Safeguards Implemented

1. **No Fabricated External Policy Data:** `source_registry.json` documents external SANS, CMU, Stanford, GitLab, and Mozilla URLs with `collection_status = "external_reference_only_not_fetched"`. Real policies enter SQLite only through explicit user upload/paste (`POST /m2/documents/ingest` or UI ingestion form).
2. **Explicit `[SYNTHETIC]` Separation:** Seeded fictional policies (`SYNTH-POL-01`..`03`) carry `[SYNTHETIC]` title prefixes, `source_type = "synthetic_fictional"`, and `is_synthetic = true`.
3. **No Confusion with Innovation 3 Binary Kappa:** Innovation 3 (`backend/app/services/judge_reliability_service.py`) evaluates **binary** (`0/1`) agreement between LLM Judges and Human Reviewers on 32 AI red-team/evidence cases. M2 (`modules/m2_compliance_corpus/service.py`) computes **3-class multi-class Cohen's Kappa** (`FULLY COVERED`, `PARTIALLY COVERED`, `NOT COVERED`) over paired independent human annotations (`annotator_1` vs `annotator_2`) against compliance policies.
4. **No Fabricated Human Annotations:** `m2_annotations` and `m2_adjudications` start empty (`sample_size = 0`, `cohens_kappa = None`). When empty, `get_illustrative_kappa_sample()` explicitly warns: `"SAMPLE ILLUSTRATIVE WORKFLOW DATA ONLY — NOT REAL HUMAN ANNOTATIONS OR PROJECT RESULTS."`
5. **Non-Destructive Database Handling:** `init_db()` only uses `CREATE TABLE IF NOT EXISTS` and `INSERT OR IGNORE` on the 3 synthetic seed IDs; existing `users`, `compliance_audits`, `judge_eval_cases`, and `security_logs` rows are untouched.

---

## 4. Execution & Verification Status

- **Static / Cross-File Inspection:** Completed across all modified/created files (`modules/m0_foundation/`, `modules/m1_control_catalogue/`, `modules/m2_compliance_corpus/`, `backend/app/database.py`, `backend/app/main.py`, `frontend/app.py`, `backend/tests/test_week1_week2_m0_m1_m2.py`, and `docs/`).
- **Automated Test Execution in Sandbox (`NOT EXECUTED`):** In this environment, `run_command` failed with Windows `Access is denied..`, preventing execution of `git`, `validator.py`, `mini_rag.py`, and `pytest`.
- **Required Next Action (Local Verification):** Run the commands below in your local terminal to execute and verify all automated checks:

```powershell
cd E:\3-2AllSub\4-1majorProject\sentinelaiMajorProject
py modules/m1_control_catalogue/validator.py
py modules/m0_foundation/mini_rag.py --stats
py -m pytest backend/tests/test_week1_week2_m0_m1_m2.py -v
py -m pytest backend/tests/ -v
```

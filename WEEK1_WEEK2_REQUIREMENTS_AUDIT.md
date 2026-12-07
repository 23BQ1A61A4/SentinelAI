# SentinelAI — Week 1 & Week 2 Requirements Audit (M0, M1, M2)

**Project:** *Agentic AI-Based Smart Compliance Auditor & AI Security Validation Platform for Enterprise LLM Systems*  
**Workspace:** `E:\3-2AllSub\4-1majorProject\sentinelaiMajorProject`  
**Audit Policy:** Strict evidence-based verification. No policy text, human annotations, or command execution results are fabricated.

> **IMPORTANT SANDBOX EXECUTION NOTICE (`NOT VERIFIED` at runtime here):**  
> Automated terminal execution (`run_command`) in this environment fails with `Access is denied..`. Accordingly, all Week 1 / Week 2 additions described below were inspected and cross-checked statically across source files (`read_file`), and **runtime verification (`validator.py`, `mini_rag.py`, and `pytest`) remains `NOT VERIFIED` until executed locally by the developer**.

---

## Executive Summary of Pre-Existing Baseline vs. Completed Implementation

| Scope | Pre-Change Audit Finding | Action Taken | Current Code Status | Runtime Status |
| :--- | :--- | :--- | :--- | :--- |
| **M0 — Security Concepts, LLM Threats & Architecture** | `IMPLEMENTED` in `backend/app/data/compliance_standards.py`, `modules/m1_control_catalogue/`, `docs/ARCHITECTURE.md`, and `backend/app/agents/compliance_orchestrator.py`. | Preserved untouched. | `IMPLEMENTED` | Prior baseline `135/135` tests passed (historical user/summary context); current post-edit suite `NOT VERIFIED` locally yet. |
| **M0 — Standalone Mini RAG (`modules/m0_foundation/`)** | `MISSING` (RAG existed only inside the full AI Security Copilot / `backend/app/rag/`). | Created `modules/m0_foundation/__init__.py`, `mini_rag.py`, `README.md` reusing `backend.app.rag.rag_engine` and `knowledge_base`. | `IMPLEMENTED` | `NOT VERIFIED` (`run_command` blocked) |
| **M1 — 14 Controls (`controls.json` / `controls.csv`) + CSF 2.0** | `PARTIALLY IMPLEMENTED` (14 NIST SP 800-53 controls existed, lacked explicit `nist_csf_2_0_subcategory` field on catalogue records). | Added `"nist_csf_2_0_subcategory"` across all 14 entries in `controls.json` and `controls.csv` while preserving legacy fields. | `IMPLEMENTED` | `NOT VERIFIED` |
| **M1 — Self-Assessment Questionnaire Coverage (`14/14`)** | `PARTIALLY IMPLEMENTED` (`questionnaire.json` had 13 questions missing `IR-5`; ~92.9% coverage). | Added `Q-IR-03` mapped to `IR-5` (`total_possible_score` = `145`, achieving 14/14 = 100%). | `IMPLEMENTED` | `NOT VERIFIED` |
| **M1 — Normalized M:N CSV Crosswalk & Programmatic Validator** | `PARTIALLY IMPLEMENTED` (M:N existed in `threat_control_mapping.json`; no flat M:N CSV; `validator.py` CLI printed only). | Created `threat_control_many_to_many.csv` (`32` edges `M2M-01`..`M2M-32`) and upgraded `validator.py` with `validate_m1_catalogue()`. | `IMPLEMENTED` | `NOT VERIFIED` |
| **M2 — Real Policy Source Registry & Honest Provenance** | `MISSING` (only simulated enterprise profiles existed for compliance auditing). | Created `modules/m2_compliance_corpus/source_registry.json` (`PUB-SANS-01`, `PUB-UNIV-01/02`, `PUB-COMP-01/02`, all marked `external_reference_only_not_fetched`). | `IMPLEMENTED` | `NOT VERIFIED` |
| **M2 — `[SYNTHETIC]` Policy Corpus (`3` Planted-Gap Docs)** | `MISSING` | Created `modules/m2_compliance_corpus/synthetic_policies.json` (`SYNTH-POL-01`..`03` prefixed with `[SYNTHETIC]`, `is_synthetic: true`), seeded idempotently via `INSERT OR IGNORE`. | `IMPLEMENTED` | `NOT VERIFIED` |
| **M2 — Dual-Annotator Schema, Span Validation, 3x3 Kappa, Adjudication & UI/API** | `MISSING` (existing Innovation 3 `Judge Reliability Lab` uses binary `1/0` Kappa for LLM Judge vs Human and was preserved separately). | Built `modules/m2_compliance_corpus/service.py`, `DATA_CARD.md`, SQLite tables (`m2_policy_documents`, `m2_annotations`, `m2_adjudications`), 10 FastAPI `/m2/*` endpoints, Streamlit M2 tab in `frontend/app.py`, and `backend/tests/test_week1_week2_m0_m1_m2.py`. | `IMPLEMENTED` | `NOT VERIFIED` |

---

## Detailed Requirement-by-Requirement Audit Matrix

### 1. Module 0 (M0) — Week 1 Foundation

| Requirement | Pre-Audit Status | File / Function Evidence | Missing Work / Action Performed | Current Verification Status |
| :--- | :--- | :--- | :--- | :--- |
| Security compliance concepts (NIST CSF 2.0, ISO/IEC 27001:2022, NIST SP 800-53 Rev. 5) | `IMPLEMENTED` | `backend/app/data/compliance_standards.py`, `modules/m1_control_catalogue/controls.json`, `iso_nist_mapping.csv` | Preserved existing code. | Static inspection complete; runtime `NOT VERIFIED`. |
| LLM threats (OWASP Top 10 for LLMs 2025, prompt injection, jailbreak, data leakage, insecure output, excessive agency, DoS) | `IMPLEMENTED` | `modules/m1_control_catalogue/threats.json`, `backend/app/agents/red_team_agent.py`, `backend/app/data/spep_framework.py` | Preserved existing code. | Static inspection complete; runtime `NOT VERIFIED`. |
| Architecture design & agent workflow | `IMPLEMENTED` | `backend/app/agents/compliance_orchestrator.py` (12-agent pipeline), `docs/ARCHITECTURE.md` | Preserved existing code. | Static inspection complete; runtime `NOT VERIFIED`. |
| Separate standalone Mini RAG (`modules/m0_foundation/`) reusing existing KB/retriever without replacing AI Security Copilot | `MISSING` -> `IMPLEMENTED` | `modules/m0_foundation/__init__.py`, `modules/m0_foundation/mini_rag.py` (`MiniRAGApp`, `run_mini_rag_query`, `main`), `modules/m0_foundation/README.md` | Reused `backend.app.rag.rag_engine` (`retrieve`, `format_context`, `citations_of`, `knowledge_base_stats`) & `backend.app.rag.knowledge_base.KNOWLEDGE_BASE`; added deterministic TF-IDF fallback + optional `GEMINI_API_KEY` synthesis. | Code written & statically reviewed; CLI/tests `NOT VERIFIED` locally yet. |

### 2. Module 1 (M1) — Control Catalogue & Threat Taxonomy

| Requirement | Pre-Audit Status | File / Function Evidence | Missing Work / Action Performed | Current Verification Status |
| :--- | :--- | :--- | :--- | :--- |
| Structured 14 controls across AC, IA, SI, SC, AU, IR with backward compatibility | `IMPLEMENTED` | `modules/m1_control_catalogue/controls.json`, `controls.csv` (`AC-2, AC-3, AC-6, IA-2, IA-5, SI-10, SI-11, SC-7, SC-28, AU-2, AU-10, IR-4, IR-5, IR-6`) | Preserved all existing keys/columns (`control_id`, `code`, `title`, etc.). | `NOT VERIFIED` locally yet. |
| Explicit NIST CSF 2.0 subcategory references | `MISSING` -> `IMPLEMENTED` | `modules/m1_control_catalogue/controls.json`, `controls.csv` | Added `"nist_csf_2_0_subcategory"` across all 14 controls; verified via `validate_m1_catalogue()`. | `NOT VERIFIED` locally yet. |
| Threat taxonomy (10 OWASP LLM threats + MITRE ATLAS + M:N mapping) | `PARTIALLY IMPLEMENTED` -> `IMPLEMENTED` | `modules/m1_control_catalogue/threats.json`, `threat_control_mapping.json`, `threat_control_many_to_many.csv` | Created normalized 32-edge M:N CSV (`M2M-01`..`M2M-32`) matching `threat_control_mapping.json` primary/secondary controls. | `NOT VERIFIED` locally yet. |
| 100% control questionnaire coverage (fixing `IR-5` gap) | `PARTIALLY IMPLEMENTED` -> `IMPLEMENTED` | `modules/m1_control_catalogue/questionnaire.json`, `validator.py` | Added `Q-IR-03` for `IR-5` (`Incident Monitoring`), bringing coverage from 13/14 to `14/14` (`100.0%`, max score `145`) and checking CSF 2.0 & M2M CSV in `validate_m1_catalogue()`. | `NOT VERIFIED` locally yet. |

### 3. Module 2 (M2) — Compliance Corpus & Gold Labels (Week 2)

| Requirement | Pre-Audit Status | File / Function Evidence | Missing Work / Action Performed | Current Verification Status |
| :--- | :--- | :--- | :--- | :--- |
| Public policy source metadata registry (SANS / University / Company) without fabricating third-party text | `MISSING` -> `IMPLEMENTED` | `modules/m2_compliance_corpus/source_registry.json`, `GET /m2/sources` | Registered `PUB-SANS-01`, `PUB-UNIV-01/02`, `PUB-COMP-01/02` explicitly marked `external_reference_only_not_fetched`. | `NOT VERIFIED` locally yet. |
| Real organizational policy ingestion (upload / paste / REST) | `MISSING` -> `IMPLEMENTED` | `modules/m2_compliance_corpus/service.py` (`validate_policy_ingestion_input`), `backend/app/database.py` (`save_m2_document`, `m2_policy_documents`), `backend/app/main.py` (`POST /m2/documents/ingest`), `frontend/app.py` (`tab_m2_corpus`) | Added validated ingestion (`title`, `source_type`, `source_origin`, `organization_name`, `content_text`), SQLite persistence, and `.txt`/`.md` UI upload/paste with `External Auditor` `403` guard. | `NOT VERIFIED` locally yet. |
| `[SYNTHETIC]` fictional policy corpus with deliberately planted gaps | `MISSING` -> `IMPLEMENTED` | `modules/m2_compliance_corpus/synthetic_policies.json` (`SYNTH-POL-01`, `SYNTH-POL-02`, `SYNTH-POL-03`), `backend/app/database.py` (`init_db` seeding) | Created 3 domain policies (`FinVault AI Corp`, `MediNova Clinical Health`, `ShopPulse Retail Systems`) clearly labeled `[SYNTHETIC]`, `is_synthetic=true`, idempotently seeded via `INSERT OR IGNORE`. | `NOT VERIFIED` locally yet. |
| Control-wise 3-class labels (`FULLY COVERED`, `PARTIALLY COVERED`, `NOT COVERED`) & exact evidence-span validation | `MISSING` -> `IMPLEMENTED` | `modules/m2_compliance_corpus/service.py` (`VALID_M2_LABELS`, `validate_m2_annotation_input`), `backend/app/main.py` (`POST /m2/annotations`) | Validated control codes against M1 `controls.json`, enforced 3-class labels, and verified normalized substring match of `evidence_span` against `content_text` when `FULLY COVERED` or `PARTIALLY COVERED`. | `NOT VERIFIED` locally yet. |
| Independent 2-annotator workflow & self-pairing rejection | `MISSING` -> `IMPLEMENTED` | `backend/app/database.py` (`save_m2_annotation`, `m2_annotations` UNIQUE `(doc_id, control_code, annotator_slot)`), `service.py` (`pair_dual_annotations`) | Rejected duplicate `annotator_id` occupying both `annotator_1` and `annotator_2` on the same `(doc_id, control_code)` with `ValueError` / HTTP `400`. | `NOT VERIFIED` locally yet. |
| Multi-class 3×3 Cohen's Kappa ($\kappa$), clearly separated from binary Innovation 3 Kappa | `MISSING` -> `IMPLEMENTED` | `modules/m2_compliance_corpus/service.py` (`compute_multiclass_cohens_kappa`, `get_illustrative_kappa_sample`), `GET /m2/kappa` | Implemented exact 3×3 confusion matrix, $p_o$, $p_e$, $\kappa = (p_o - p_e)/(1 - p_e)$ on SQLite pairs (`cohens_kappa: None` when empty). Illustrative workflow sample carries explicit disclaimer (`NOT REAL HUMAN ANNOTATIONS OR PROJECT RESULTS`). | `NOT VERIFIED` locally yet. |
| Disagreement detection, adjudication persistence, CSV template & JSON gold export | `MISSING` -> `IMPLEMENTED` | `GET /m2/disagreements`, `POST /m2/adjudicate`, `GET /m2/export/template/{doc_id}`, `GET /m2/export/gold-labels`, `DATA_CARD.md`, `frontend/app.py` | Implemented adjudication table (`m2_adjudications`), 14-control CSV template download, JSON gold export, and UI workflow. | `NOT VERIFIED` locally yet. |

---

## Local Verification Commands (Run on Developer Workstation)

Because shell command execution in the assistant environment was blocked by Windows `Access is denied..`, run these exact commands locally in PowerShell from `E:\3-2AllSub\4-1majorProject\sentinelaiMajorProject`:

```powershell
# 1. Check git working tree status (existing files preserved)
git status --short

# 2. Verify Module 1 validator (14/14 controls, CSF 2.0, 32 M2M edges, 100% coverage)
py modules/m1_control_catalogue/validator.py

# 3. Verify Module 0 standalone Mini RAG CLI
py modules/m0_foundation/mini_rag.py --stats
py modules/m0_foundation/mini_rag.py --query "What are prompt injection mitigation controls?" --top-k 3

# 4. Run Week 1 & Week 2 unit/API tests + full backend regression suite
py -m pytest backend/tests/test_week1_week2_m0_m1_m2.py -v
py -m pytest backend/tests/ -v
```

# SentinelAI — System Features & Subsystem Documentation

**Project**: *SentinelAI — Agentic AI-Based Smart Compliance Auditor & AI Security Validation Platform for Enterprise LLM Systems*  
**Batch**: `AIML-B05` · Major Project · 2026–2027  
**Supervisor**: Dr. Mahammad Firose Shaik (`firose786-hub`)  

---

## Core Functional Subsystems

```text
1. Retrieval-Augmented Generation (RAG) System (Standalone CLI Utility & 8-Step AI Security Copilot)
2. Security Control Catalogue & Threat Mapping (NIST SP 800-53, NIST CSF 2.0, ISO/IEC 27001, OWASP LLM 2025, MITRE ATLAS)
3. Compliance Policy Management & Evidence Annotation (Policy Corpus Ingestion, Dual-Annotator Labeling & 3×3 Cohen's Kappa)
4. Multi-Agent Compliance Assessment & 12-Agent Debate Pipeline
5. Adversarial AI Security Validation & Red-Team Testbed
6. Remediation Roadmapping, 30/60/90-Day Forecasting & Business Impact Engine
7. Role-Based Command Center & Telemetry Portal
8. Cryptographic Evidence Vault & Multi-Format Reporting
9. Unified Assurance, Testing & Verification Suite
```

---

### 1. Retrieval-Augmented Generation (RAG) System
- **Purpose**: Combines a standalone security guidance CLI/library with an 8-step audit-grounded RAG pipeline (`AI Security Copilot`) using TF-IDF cosine similarity, keyword matching, and optional Google Gemini synthesis.
- **Key Files**:
  - `modules/rag_system/mini_rag.py`: `MiniRAGApp`, `run_mini_rag_query()`, and CLI flags (`--query`, `--top-k`, `--interactive`, `--json`, `--stats`) with deterministic TF-IDF fallback and optional Gemini synthesis.
  - `modules/rag_system/README.md`: Standalone RAG setup and CLI usage guide.
  - `backend/app/rag/knowledge_base.py` & `backend/app/rag/rag_engine.py`: Shared security knowledge base and TF-IDF retriever.
  - `backend/app/services/rag_service.py`: 8-step Copilot RAG pipeline:
    1. Query Normalization & Tokenization
    2. Hybrid Retrieval (Cosine Similarity + BM25 Keywords)
    3. Cross-Score Re-ranking (Top-5 Selection)
    4. Initial Synthesis with Citations
    5. Self-Feedback Gap Evaluation
    6. Secondary Supplemental Retrieval
    7. Refinement & Context Assembly
    8. Exact Citation Span Verification

---

### 2. Security Control Catalogue & Threat Mapping
- **Purpose**: Establishes machine-readable regulatory control catalogues, NIST CSF 2.0 mappings, ISO/IEC 27001 crosswalks, AI threat taxonomies, and 100% control assessment coverage.
- **Key Files**:
  - `modules/security_control_catalogue/controls.json` & `controls.csv`: 14 NIST SP 800-53 Rev. 5 controls across AC, IA, SI, SC, AU, IR with explicit `nist_csf_2_0_subcategory` mappings.
  - `modules/security_control_catalogue/iso_nist_mapping.csv`: Verified NIST OLIR crosswalk relationships to ISO/IEC 27001:2022.
  - `modules/security_control_catalogue/threats.json`: 10 OWASP Top 10 for LLMs (2025) threats linked to MITRE ATLAS techniques.
  - `modules/security_control_catalogue/threat_control_mapping.json` & `threat_control_many_to_many.csv`: Many-to-many threat-to-control crosswalk and 32 normalized relational edges (`M2M-01`..`M2M-32`).
  - `modules/security_control_catalogue/questionnaire.json`: 14 weighted audit self-assessment questions covering all 14 controls (`Q-IR-03` covers `IR-5`; max score `145`).
  - `modules/security_control_catalogue/validator.py`: Programmatic & CLI integrity validator (`validate_control_catalogue()`).

---

### 3. Compliance Policy Management & Evidence Annotation
- **Purpose**: Manages external policy provenance metadata, synthetic evaluation policies, real organizational policy ingestion, independent dual-annotator coverage labeling, and 3×3 inter-annotator Cohen's Kappa agreement.
- **Key Files**:
  - `modules/compliance_policy_management/source_registry.json`: Metadata registry of 5 external SANS/University/Company reference URLs (`external_reference_only_not_fetched` — no fabricated third-party policy text).
  - `modules/compliance_policy_management/synthetic_policies.json`: 3 fictional policies prefixed with `[SYNTHETIC]` (`SYNTH-POL-01`..`03`) containing deliberately planted gaps.
  - `modules/compliance_policy_management/service.py`: Policy ingestion validation, 3-class coverage labeling (`FULLY COVERED`, `PARTIALLY COVERED`, `NOT COVERED`), exact evidence-span verification, independent 2-annotator enforcement, 3×3 multi-class Cohen's Kappa, disagreement adjudication, and CSV/JSON exports.
  - `modules/compliance_policy_management/DATA_CARD.md`: Corpus composition, synthetic disclosures, and annotation protocol specification.

---

### 4. Compliance Assessment Engine
- **Purpose**: Evaluates organizational charters, technical security controls, and evidence against ISO/IEC 27001:2022 and NIST CSF 2.0.
- **Key Files**:
  - `backend/app/agents/compliance_agent.py`: Calculates ISO compliance score, NIST compliance score, and overall compliance posture.
  - `backend/app/data/compliance_standards.py`: Formal control catalogues with evaluation keys, weights, and criteria.
- **Scoring Formulas**:
  $$\text{Score}_{\text{ISO}} = \frac{\sum \text{Points Earned}}{\sum \text{Max Possible Points}} \times 100$$
  $$\text{Score}_{\text{NIST}} = \frac{\sum \text{Points Earned}}{\sum \text{Max Possible Points}} \times 100$$
  $$\text{Overall Compliance} = 0.5 \times \text{Score}_{\text{ISO}} + 0.5 \times \text{Score}_{\text{NIST}}$$

---

### 5. AI Security Validation & Red-Team Testbed
- **Purpose**: Executes safe, deterministic adversarial probing across OWASP Top 10 for LLM vectors and enforces runtime SPEP security controls.
- **Key Files**:
  - `backend/app/agents/red_team_agent.py`: Executes simulated tests across OWASP LLM 2025 attack categories.
  - `backend/app/services/adaptive_red_team_service.py`: Iterative multi-attempt adaptive attacker-moves-second benchmark.
  - `frontend/app.py` (AI Security Lab & Adaptive Research Lab): Interactive testbeds for Direct Prompt Injection, Jailbreak Persona Hijack, Token DLP, and Cloud API Outbound Confinement.
  - `backend/app/data/spep_framework.py`: Mathematical cosine trigger score computation:
    $$\text{Score}_{\text{Trigger}} = \min\left(0.98, 0.65 + 0.12 \times N_{\text{matched tokens}}\right)$$

---

### 6. 12-Agent Multi-Agent Orchestration & Debate Engine
- **Purpose**: Coordinates 12 specialized agents through adversarial consensus (`Red Team Skeptic` vs `Blue Team Advocate` vs `Judge Agent`) and computes composite risk metrics.
- **Key Files**:
  - `backend/app/agents/compliance_orchestrator.py`: Master pipeline coordinator (Policy, Compliance, Risk, Red Team, Blue Team, Judge, Debate, Decision, Forecast, Roadmap, Memory, Report).
  - `backend/app/agents/debate_engine.py`: Multi-turn adversarial debate engine.
  - `backend/app/agents/judge_agent.py`: Impartial arbiter mapping findings to OWASP LLM and assigning security deductions.
  - `backend/app/agents/risk_agent.py`: Composite risk score:
    $$\text{Risk Score} = 100 - \left(0.5 \times \text{Compliance} + 0.5 \times \text{AI Security}\right) + \text{Critical Penalty}$$

---

### 7. Remediation Planning, 30/60/90-Day Forecasting & Business Impact
- **Purpose**: Produces prioritized remediation roadmaps, multi-horizon score trajectories, and executive financial exposure estimates.
- **Key Files**:
  - `backend/app/agents/roadmap_agent.py`: Assigns P1, P2, P3 actions, responsible teams, target completion days, and expected point gains.
  - `backend/app/agents/forecast_agent.py`: Models compliance posture at 30, 60, and 90 days.
  - `backend/app/agents/ceo_agent.py`: Estimates downtime hours and monetary liability ranges based on enterprise revenue.

---

### 8. Full-Stack Command Center & Role-Based Access Control
- **Purpose**: Provides a unified FastAPI + Streamlit security operations and governance portal with JWT + RBAC enforcement.
- **Key Files**:
  - `backend/app/main.py`: FastAPI REST server unifying auditing, compliance corpus annotation, evidence chain, and reporting endpoints.
  - `backend/app/database.py`: Persistent SQLite database (`analyses.db`) across audits, SIEM logs, evidence chains, Judge Reliability cases, Adaptive Red-Team runs, and annotated policy documents.
  - `frontend/app.py`: Multi-page role-based Streamlit Command Center supporting 6 personas (`Super Admin`, `CISO`, `Compliance Officer`, `AI Engineer`, `SOC Analyst`, `External Auditor`).

---

### 9. Tamper-Evident Reporting, Evidence Vault & Verification
- **Purpose**: Generates verifiable multi-format executive reports with SHA-256 clearance metadata and automated regression test coverage.
- **Key Files**:
  - `backend/app/agents/report_agent.py`: ReportLab PDF, Markdown, and JSON generators covering compliance audits, Judge Reliability studies, and Adaptive Red-Team studies.
  - `backend/app/services/excel_generator.py`: Multi-sheet OpenPyXL `.xlsx` workbook generator (including Unified Evidence Chain).
  - `backend/app/services/hasher.py`: Deterministic SHA-256 certificate checksum generator.
  - `backend/tests/` & `run_tests.bat`: Automated Pytest unit, security/RBAC, integration, and catalogue validation suite.

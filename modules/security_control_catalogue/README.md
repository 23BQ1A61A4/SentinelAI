# Security Control Catalogue & AI Threat Taxonomy

**Project**: *SentinelAI — Agentic AI-Based Smart Compliance Auditor & AI Security Validation Platform for Enterprise LLM Systems*  
**Batch**: `AIML-B05` · Major Project · 2026–2027  
**Supervisor / Guide**: Dr. Mahammad Firose Shaik (`firose786-hub`)  
**Target GitHub Repository**: `https://github.com/firose786-hub/SentinelAI`

---

## 🎯 Overview

The **Security Control Catalogue & AI Threat Taxonomy** establishes the cyber-governance and AI threat ontology for the SentinelAI platform. Before autonomous agents audit organizational policies or simulate adversarial attacks, the platform queries this machine-readable repository of international security controls, vulnerability taxonomies, and crosswalk relationships.

Key deliverables:
1. **Machine-Readable Control Catalogue** (`controls.json`, `controls.csv`): Grounded in **NIST SP 800-53 Rev. 5** and **NIST Cybersecurity Framework (CSF) 2.0** across key control families (`AC`, `IA`, `SI`, `SC`, `AU`, `IR`) tailored explicitly for Generative AI/LLM workloads.
2. **Official NIST OLIR Crosswalk** (`iso_nist_mapping.csv`): Cross-referencing between NIST controls and **ISO/IEC 27001:2022 Annex A** controls without fictitious clauses.
3. **AI Threat Taxonomy** (`threats.json`): Classification synthesizing **OWASP Top 10 for LLM Applications (2025)**, **MITRE ATLAS**, and **NIST AI 600-1**.
4. **Unified Threat-to-Control Evidence Chain** (`threat_control_mapping.json`, `threat_control_many_to_many.csv`): Many-to-many bidirectional mapping demonstrating how an AI security exploit cascades into regulatory non-compliance across 32 relational edges.
5. **Self-Assessment Questionnaire** (`questionnaire.json`): 14-question weighted enterprise audit questionnaire covering 100% of catalogued controls (`14/14`).
6. **Automated Crosswalk Validator** (`validator.py`, `run_validator.bat`): Referential integrity engine verifying zero dangling references and computing catalogue coverage metrics.

---

## 📁 Catalogue File Structure

```text
modules/security_control_catalogue/
├── controls.json                     # 14 NIST SP 800-53 Rev. 5 controls with CSF 2.0 & LLM guidance
├── controls.csv                      # Tabular spreadsheet version of NIST controls
├── iso_nist_mapping.csv              # Official NIST OLIR crosswalk to ISO/IEC 27001:2022 Annex A
├── threats.json                      # OWASP LLM 2025 + MITRE ATLAS threat taxonomy
├── threat_control_mapping.json       # Unified Evidence Chain connecting threats to controls
├── threat_control_many_to_many.csv   # Normalized 32-edge many-to-many threat-to-control CSV
├── questionnaire.json                # 14-question enterprise self-assessment questionnaire
├── validator.py                      # Python schema integrity and referential cross-checker
├── run_validator.bat                 # 1-Click double-clickable Windows validation batch script
└── README.md                         # Feature documentation
```

---

## 🔬 Official Standards & Reference Frameworks

| Standard / Framework | Issuing Authority | Scope & Relevance in SentinelAI |
| :--- | :--- | :--- |
| **NIST SP 800-53 Rev. 5** | National Institute of Standards & Technology | Security and Privacy Controls for Information Systems and Organizations. Focuses on AC, IA, SI, SC, AU, IR. |
| **NIST CSF 2.0** | National Institute of Standards & Technology | High-level cybersecurity lifecycle functions: *Govern, Identify, Protect, Detect, Respond, Recover*. |
| **NIST OLIR** | National Institute of Standards & Technology | Online Informative References program providing formal mappings between NIST and ISO standards. |
| **ISO/IEC 27001:2022** | International Organization for Standardization | Annex A organizational, people, physical, and technological information security controls. |
| **OWASP LLM Top 10 (2025)**| Open Web Application Security Project | De-facto industry benchmark for Generative AI risks (LLM01 Prompt Injection through LLM10 Unbounded Consumption). |
| **MITRE ATLAS** | MITRE Corporation | Adversarial Threat Landscape for AI Systems (e.g., AML.T0051 Prompt Injection, AML.T0054 Jailbreak). |
| **NIST AI 600-1** | National Institute of Standards & Technology | Artificial Intelligence Risk Management Framework (AI RMF) Generative AI Profile. |

---

## ⚡ Validation & Verification

### Option 1: 1-Click Double Click
In Windows File Explorer, run `run_validator.bat`.

### Option 2: Terminal Execution
```bash
py modules/security_control_catalogue/validator.py
```

### Expected Output:
```text
===========================================================================
   SENTINELAI: CONTROL CATALOGUE & THREAT MAPPING INTEGRITY VALIDATOR
===========================================================================
[Controls] 14 controls (14 with NIST CSF 2.0 subcategories)
[Threats] 10 OWASP LLM 2025 threats (10 mapped)
[ISO OLIR Crosswalk] 24 ISO/IEC 27001:2022 crosswalk relationships
[Many-to-Many CSV] 32 normalized threat-to-control edges
[Questionnaire] 14 questions | Coverage: 100.0% | Max Score: 145

===========================================================================
                           VALIDATION SUMMARY
===========================================================================
VALIDATION PASSED: 0 errors, 0 warnings, 100.0% control questionnaire coverage.
```

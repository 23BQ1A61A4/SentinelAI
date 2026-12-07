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
modules/m1_control_catalogue/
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

## 💡 Innovation Grounding: Unified Evidence Chain

In traditional enterprises, security scanners (e.g., vulnerability scanners) and compliance auditors (e.g., GRC spreadsheets) work in silos. 

**SentinelAI's Innovation 1** directly integrates them:
```mermaid
flowchart LR
    A["Adversarial Prompt Injection<br>(OWASP LLM01 / MITRE AML.T0051)"] --> B["Security Finding:<br>Input Validation Bypass"]
    B --> C["NIST SI-10:<br>Information Input Validation"]
    B --> D["ISO/IEC 27001:2022<br>Control A.8.28 (Secure Coding)"]
    C --> E["Automated Compliance Status:<br>NON-COMPLIANT"]
    D --> E
    E --> F["Executive CISO Impact:<br>Financial Penalty & Regulatory Gap"]
```

When Red Team agents simulate a prompt injection exploit, the platform automatically flags `NIST SI-10` and `ISO A.8.28` as compromised, providing undeniable proof and cryptographic hash verification for auditors.

---

## ⚡ Validation & Verification

### Option 1: 1-Click Double Click
In Windows File Explorer, run:
`run_validator.bat`

### Option 2: Terminal Execution
```bash
py modules/m1_control_catalogue/validator.py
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

---

## 🎓 Technical Design Rationale & Viva Notes

**Q1: Why ground the platform in a formal Control Catalogue & Threat Taxonomy?**  
*Model Answer*: "Building autonomous AI agents without a structured ontology leads to hallucinations and inconsistent audit results. The Control Catalogue establishes deterministic ground truth: official NIST SP 800-53 Rev. 5 controls with NIST CSF 2.0 subcategories, NIST OLIR ISO 27001 mappings, and OWASP LLM 2025 threat vectors queried by SentinelAI agents during deliberation."

**Q2: What is the NIST OLIR crosswalk and why is it important?**  
*Model Answer*: "NIST OLIR stands for Online Informative References. Rather than inventing arbitrary relationships between NIST and ISO 27001, OLIR provides formally documented crosswalk relationships (`Equivalent`, `Subset-of`, `Intersects`), ensuring compliance scoring remains traceable."

**Q3: How does the Threat Taxonomy bridge classic cybersecurity with Generative AI?**  
*Model Answer*: "Classic standards like ISO 27001 and NIST SP 800-53 address conventional IT infrastructure. Generative AI introduces non-deterministic risks such as Prompt Injection (OWASP LLM01) and System Prompt Leakage (OWASP LLM07). Mapping each AI-specific threat directly to underlying controls like Input Validation (`SI-10`), Boundary Protection (`SC-7`), and Least Privilege (`AC-6`) bridges both domains cleanly."

---

## 👥 Batch AIML-B05 Team Contributions

- **Pattem Dolly Sai Iswarya (23BQ1A61A4)**: NIST SP 800-53 Rev. 5 Control Family Cataloguing & ISO 27001 OLIR Crosswalk Analysis.
- **Palamarthi Shiva Sai Devi Apoorva (23BQ1A6196)**: OWASP Top 10 for LLM Applications 2025 & MITRE ATLAS Threat Taxonomy.
- **Palagani Hari Siva Prasad (24BQ5A6112)**: Unified Evidence Chain Mapping Schema & Referential Integrity Validator Engine.
- **Mallavarapu Pradeep Chandra (23BQ1A6174)**: Enterprise Audit Questionnaire Development, Weight Scoring Logic & Documentation.

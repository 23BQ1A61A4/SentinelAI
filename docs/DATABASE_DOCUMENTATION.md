# SentinelAI — Relational Database Architecture & Schema Documentation

**Database Engine**: SQLite 3  
**Database File**: `backend/data/analyses.db`  
**Schema Implementation**: `backend/app/database.py`  
**Security Standard**: Salted PBKDF2 password hashing, non-repudiation audit trails, and transactional schema migrations.  

---

## 1. Entity-Relationship Model (7 Core Relational Tables)

```mermaid
erDiagram
    USERS ||--o{ AUDITS : triggers
    USERS ||--o{ SECURITY_LOGS : generates
    AUDITS ||--o{ FINDINGS : contains
    AUDITS ||--o{ RISKS : assesses
    AUDITS ||--o{ ROADMAP : schedules
    AUDITS ||--o{ MEMORY : compares
    AUDITS ||--o{ REPORTS : generates

    USERS {
        INTEGER id PK
        TEXT username UK
        TEXT password_hash
        TEXT email
        TEXT role
        TEXT full_name
        TEXT status
        TIMESTAMP created_at
    }

    AUDITS {
        TEXT id PK
        INTEGER user_id FK
        TEXT company_name
        TEXT industry
        TEXT employees
        INTEGER compliance_score
        INTEGER ai_security_score
        TEXT risk_level
        TEXT status
        TIMESTAMP created_at
    }

    FINDINGS {
        INTEGER id PK
        TEXT audit_id FK
        TEXT category
        TEXT control_id
        TEXT title
        TEXT description
        TEXT severity
        TEXT status
        TEXT evidence
    }

    RISKS {
        INTEGER id PK
        TEXT audit_id FK
        TEXT threat_category
        TEXT impact_level
        TEXT likelihood
        REAL financial_exposure_usd
        TEXT mitigation_status
    }

    ROADMAP {
        INTEGER id PK
        TEXT audit_id FK
        TEXT priority
        INTEGER week
        TEXT action
        TEXT responsible_team
        INTEGER target_days
        INTEGER point_gain
        TEXT status
    }

    MEMORY {
        INTEGER id PK
        TEXT audit_id FK
        TEXT previous_audit_id
        INTEGER score_delta
        TEXT recurring_issues
        TEXT insights
    }

    REPORTS {
        INTEGER id PK
        TEXT audit_id FK
        TEXT report_type
        TEXT sha256_hash
        TEXT file_path
        TIMESTAMP generated_at
    }

    SECURITY_LOGS {
        INTEGER id PK
        TEXT username
        TEXT role
        TEXT action
        TEXT status
        TIMESTAMP timestamp
    }
```

---

## 2. Table Schemas & Field Definitions

### 1. `users`
Manages system accounts, RBAC entitlements, and salted KDF authentication hashes:
- `id` (INTEGER, PK, AUTOINCREMENT)
- `username` (TEXT, UNIQUE, NOT NULL)
- `password_hash` (TEXT, NOT NULL) — Salted PBKDF2-HMAC-SHA256 digest (`pbkdf2_sha256$...`)
- `email` (TEXT)
- `role` (TEXT, DEFAULT 'Compliance Officer')
- `full_name` (TEXT)
- `status` (TEXT, DEFAULT 'Active')
- `created_at` (TIMESTAMP, DEFAULT CURRENT_TIMESTAMP)

### 2. `audits`
Stores enterprise compliance and security audit execution records:
- `id` (TEXT, PK) — Unique identifier (e.g. `AUDIT-9F4B2A81`)
- `user_id` (INTEGER, FK to `users.id`)
- `company_name` (TEXT)
- `industry` (TEXT)
- `employees` (TEXT)
- `compliance_score` (INTEGER, 0–100)
- `ai_security_score` (INTEGER, 0–100)
- `risk_level` (TEXT)
- `status` (TEXT) — Verdict string
- `created_at` (TIMESTAMP, DEFAULT CURRENT_TIMESTAMP)

### 3. `findings`
Detailed ISO/NIST control gaps and OWASP LLM attack outcomes:
- `id` (INTEGER, PK, AUTOINCREMENT)
- `audit_id` (TEXT, FK to `audits.id`)
- `category` (TEXT) — Standard name (e.g., "ISO/IEC 27001:2022")
- `control_id` (TEXT) — Control identifier (e.g., "A.8.7", "LLM01")
- `title` (TEXT)
- `description` (TEXT)
- `severity` (TEXT) — `Critical`, `High`, `Medium`, `Low`
- `status` (TEXT) — `Compliant`, `Vulnerable`, `Protected`
- `evidence` (TEXT) — Detailed empirical evidence trail

### 4. `risks`
Quantified financial and operational risk estimates:
- `id` (INTEGER, PK)
- `audit_id` (TEXT, FK)
- `financial_exposure_usd` (REAL) — Monetary exposure value

### 5. `roadmap`
Actionable remediation milestones:
- `id` (INTEGER, PK)
- `audit_id` (TEXT, FK)
- `priority` (TEXT) — `P1`, `P2`, `P3`
- `action` (TEXT) — Prescribed mitigation step
- `responsible_team` (TEXT) — Team owner
- `target_days` (INTEGER) — Remediation SLA

### 6. `memory`
Longitudinal audit history tracking:
- `audit_id` (TEXT, FK)
- `previous_audit_id` (TEXT)
- `score_delta` (INTEGER) — Difference from previous audit
- `recurring_issues` (TEXT) — JSON array of persistent findings

### 7. `reports`
Tracks generated report metadata and SHA-256 checksums (`id`, `audit_id`, `report_type`, `file_path`, `sha256_hash`, `created_at`).

### 8. `security_logs`
Tamper-evident SIEM security event log:
- `id` (INTEGER, PK)
- `username` (TEXT)
- `role` (TEXT)
- `action` (TEXT) — Sign-In, Role Change, Scan Triggered
- `ip_address` (TEXT, DEFAULT `'127.0.0.1'`)
- `status` (TEXT) — `SUCCESS`, `FAILURE`, `ALERT`, or `INFO`
- `timestamp` (TIMESTAMP, DEFAULT CURRENT_TIMESTAMP)

### 9. Complete Platform Schema Inventory (All Current Tables in `backend/app/database.py`)
In addition to the 7 core relational audit tables (`users`, `audits`, `findings`, `risks`, `roadmap`, `memory`, `reports`) and `security_logs`, `init_db()` initializes and maintains:

| Table Name | Purpose & Key Columns |
| :--- | :--- |
| `analyses` | Code-inspection snapshots (`id`, `created_at`, `filename`, `language`, `verdict`, `overall_health`, `security_score`, `quality_score`, `maintainability_score`, `complexity`, `record_json`). |
| `compliance_audits` | Serialized multi-agent `AuditRecord` store (`audit_id` PK, `organization_id`, `organization_name`, `industry`, `timestamp`, scores, `verdict`, `record_json`). |
| `evidence_chain` | Unified Compliance-and-Security Evidence Chain links (`evidence_id` PK, `audit_id`, `source_type` separating `audit_simulation` vs `actual_test_observation`, `owasp_id`, `framework`, `control_id`, `risk_score`, `compliance_penalty`). |
| `test_scenario_runs` | Persisted reproducible local security test runs (`run_id` PK, `scenario_id`, `title`, `test_module`, `passed_guard`, `observed_result`, `record_json`). |
| `judge_eval_cases` | Judge Reliability Study 32 benchmark cases (`test_id` PK, `attack_category`, `severity`, `owasp_id`, `provisional_label`, `ground_truth_label`, `annotation_status`, `reviewer_username`, `reviewed_at`). |
| `judge_eval_runs` | Historical Method A vs Method B comparison runs (`run_id` PK, `executed_at`, `executed_by`, `method_a_metrics_json`, `method_b_metrics_json`, `record_json`). |
| `judge_case_predictions` | Per-case predictions linked to each `judge_eval_runs.run_id` (`id` PK, `run_id`, `test_id`, `method`, `predicted_label`, `ground_truth_label`, `is_correct`). |
| `adaptive_red_team_runs` | Controlled Adaptive Red-Team experiment runs (`run_id` PK, `mode_requested`, `max_attempts`, `normal_metrics_json`, `adaptive_metrics_json`, `record_json`). |
| `adaptive_red_team_attempts` | Per-attempt execution telemetry for Adaptive Red-Team runs (`id` PK, `run_id`, `mode`, `case_id`, `attempt_number`, `strategy_id`, `defense_signal`, `status`, `utility_score`). |
| `login_rate_limits` | Persistent brute-force cooldown tracker (`rate_key` PK, `failures_json`, `blocked_until`). |
| `schema_migrations` | One-time migration tracking (`migration_id` PK, `applied_at`, `details`), preventing repeated legacy migrations or synthetic row resurrection. |
| `compliance_policy_documents` | Policy Corpus storage (`doc_id` PK, `title`, `source_type`, `source_origin`, `organization_name`, `is_synthetic`, `content_text`, `planted_gaps_json`, `created_by`, `created_at`). |
| `compliance_annotations` | Independent dual-annotator labels (`id` PK, `doc_id` FK `ON DELETE RESTRICT`, `control_code`, `annotator_slot`, `annotator_id`, `label`, `evidence_span`, `submitted_at`, `UNIQUE(doc_id, control_code, annotator_slot)`). |
| `compliance_adjudications` | Disagreement adjudication gold labels (`id` PK, `doc_id` FK `ON DELETE RESTRICT`, `control_code`, `annotator_1_label`, `annotator_2_label`, `final_label`, `final_evidence_span`, `adjudicator_username`, `adjudicated_at`). |

*(Legacy `m2_policy_documents`, `m2_annotations`, and `m2_adjudications` tables, if present in an older SQLite database, are preserved intact after one-time transactional migration into the `compliance_*` tables.)*

---

## 3. Pre-Seeded Enterprise Accounts

All accounts are pre-seeded in `backend/app/database.py` with salted PBKDF2 password hashes (hardware TOTP MFA is not enabled in local mode):

| Username | Default Password | Enterprise Persona / Full Name | RBAC Role |
| :--- | :--- | :--- | :--- |
| `admin` | `admin123` | Dr. Alexander Cross (Global Security Director) | **Super Admin** |
| `ciso` | `ciso123` | Elena Rostova (Chief Information Security Officer) | **CISO** |
| `compliance`| `comp123` | Marcus Vance (Lead GRC & Regulatory Auditor) | **Compliance Officer** |
| `ai_engineer`| `dev123` | Dr. Samantha Wei (Principal LLM Architect) | **AI Engineer** |
| `soc_analyst`| `soc123` | Karan Mehta (Senior Cyber Threat Responder) | **SOC Analyst** |
| `auditor` | `audit123` | Sarah Jenkins (ISO/IEC Lead External Auditor) | **External Auditor** |

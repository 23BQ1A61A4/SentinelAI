# SentinelAI — REST API Documentation & Integration Specification

**Project**: *SentinelAI — Agentic AI-Based Smart Compliance Auditor & AI Security Validation Platform for Enterprise LLM Systems*  
**Base URL**: `http://localhost:8000`  
**Swagger UI**: `http://localhost:8000/docs`  
**OpenAPI Specification**: `http://localhost:8000/openapi.json`  

---

## 1. Authentication & Session Endpoints

### `POST /auth/login`
- **Description**: Authenticates user against SQLite database (with brute-force temporary cooldown rate limiting).
- **Request Body**:
  ```json
  {
    "username": "admin",
    "password": "admin123"
  }
  ```
- **Response** (`200 OK`):
  ```json
  {
    "status": "success",
    "user": {
      "id": 1,
      "username": "admin",
      "email": "admin@sentinelai.security",
      "role": "Super Admin",
      "full_name": "Dr. Alexander Cross (Global Security Director)",
      "status": "Active"
    },
    "token": "<signed-hs256-jwt-token>"
  }
  ```
- **Error Codes**: `401 Unauthorized` (Invalid credentials).

### `POST /auth/register`
- **Description**: Publicly registers a new read-only `External Auditor` account in SQLite (write roles require Super Admin provisioning via `/admin/users`).
- **Request Body**:
  ```json
  {
    "username": "new_auditor",
    "password": "secure_password_123",
    "email": "auditor@enterprise.com",
    "role": "External Auditor"
  }
  ```
- **Response** (`200 OK`): `{"status": "success", "message": "User created successfully.", "role": "External Auditor"}`

---

## 2. Health & Telemetry Endpoints

### `GET /health`
- **Description**: Returns live system diagnostics, database connectivity, and agent statuses.
- **Response** (`200 OK`):
  ```json
  {
    "status": "healthy",
    "platform": "SentinelAI - Agentic Smart Compliance Auditor & AI Security Validation Platform",
    "version": "2.0.0",
    "agents_active": 13,
    "database": "SQLite (data/analyses.db)",
    "gemini_api_configured": false
  }
  ```

---

## 3. Organizations & Audit Execution Endpoints

### `GET /organizations`
- **Description**: Retrieves all pre-configured enterprise baseline profiles.
- **Response** (`200 OK`): Returns array of `OrganizationProfile` objects (FinTech, HealthCare, Retail, Defense).

### `POST /audit/custom`
- **Description**: Triggers the audit orchestrator workflow on a custom user-defined enterprise profile.
- **Headers**: `Authorization: Bearer <jwt>`, optional `X-Gemini-Api-Key` (API keys passed via URL query params or request body are rejected).
- **Request Body**: Complete `OrganizationProfile` JSON object.
- **Response** (`200 OK`): Complete `AuditRecord` JSON object with all assessments, findings, debates, and forecasts.

### `POST /audit/{organization_id}`
- **Description**: Triggers audit for an existing registered organization (e.g., `org-fintech-01`).
- **Response** (`200 OK`): Full `AuditRecord` object.

---

## 4. Historical Audits & Retrieval Endpoints

### `GET /history`
- **Description**: Lists all historical audits ordered by recency.
- **Response** (`200 OK`): Array of `AuditRecord` objects.

### `GET /audit/{audit_id}`
- **Description**: Fetches an individual audit record by unique ID (e.g., `AUDIT-B7C94A12`).
- **Response** (`200 OK`): `AuditRecord` object.
- **Error Codes**: `404 Not Found`.

### `DELETE /audit/{audit_id}`
- **Description**: Removes an audit inside a transaction (`Super Admin` / `CISO` only), deleting child rows (`findings`, `risks`, `roadmap`, `memory`, `reports`, `evidence_chain`) before removing parent rows in `audits` and `compliance_audits` while preserving all unrelated records.
- **Response** (`200 OK`): `{"success": true, "message": "Audit AUDIT-... deleted."}`

---

## 5. Report Export Endpoints

### `GET /report/{audit_id}/pdf`
- **Description**: Generates and streams publication-grade ReportLab PDF.
- **Response Content-Type**: `application/pdf`.
- **Headers**: `Content-Disposition: attachment; filename="sentinelai-audit-...pdf"`.

### `GET /report/{audit_id}/excel`
- **Description**: Generates and streams multi-sheet styled Excel workbook (`.xlsx`).
- **Response Content-Type**: `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet`.

### `GET /report/{audit_id}/markdown`
- **Description**: Returns formatted Markdown summary.
- **Response Content-Type**: `text/markdown`.

### `GET /report/{audit_id}/json`
- **Description**: Returns structured machine-readable JSON dataset.
- **Response Content-Type**: `application/json`.

---

## 6. Compliance Policy Management & Evidence Annotation Endpoints (JWT Protected)

- `GET /compliance/policy-sources`: Returns the registered external SANS/university/company policy reference metadata (`external_reference_only_not_fetched`).
- `GET /compliance/policy-documents`: Lists seeded `[SYNTHETIC]` and user-ingested policy documents stored in SQLite (`compliance_policy_documents`).
- `POST /compliance/policy-documents/ingest`: Validates and persists a real or explicitly `[SYNTHETIC]` policy document (write-permitted roles only; `External Auditor` receives `403`).
- `GET /compliance/annotations`: Lists raw dual-annotator submissions and paired comparison items (`doc_id` optional query filter).
- `POST /compliance/annotations`: Validates security control code, 3-class coverage label, exact policy evidence-span substring, and independent 2-annotator rule (`annotator_1 != annotator_2`, returning `400` on duplicate annotator ID).
- `GET /compliance/kappa`: Computes exact 3×3 multi-class Cohen's Kappa (`FULLY COVERED`, `PARTIALLY COVERED`, `NOT COVERED`) over paired SQLite annotations; accepts `include_illustrative_if_empty=true` to return a clearly labeled illustrative sample when DB pairs are empty.
- `GET /compliance/disagreements`: Returns paired control records where `annotator_1` and `annotator_2` labels disagree, alongside persisted adjudications.
- `POST /compliance/adjudicate`: Records a resolved final annotated gold label, evidence span, and rationale into SQLite (write-permitted roles only).
- `GET /compliance/export/template/{doc_id}`: Downloads a 14-control CSV annotation template for offline dual human annotation.
- `GET /compliance/export/gold-labels`: Exports persisted policy documents, paired dual annotations, Cohen's Kappa summary, and adjudications as JSON.

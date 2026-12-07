# Data Card — SentinelAI Compliance Policy Management & Evidence Annotation Corpus

## 1. Dataset Overview
- **Package**: `modules/compliance_policy_management/`
- **Purpose**: Provide a structured policy document corpus and dual-annotator gold-standard coverage labeling workflow aligned with SentinelAI's 14 NIST SP 800-53 Rev. 5 controls (`AC-2` through `IR-6`).
- **Labels**: Three mutually exclusive coverage classes:
  - `FULLY COVERED`
  - `PARTIALLY COVERED`
  - `NOT COVERED`

## 2. Corpus Provenance & Strict Synthetic Separation
| Stream | Identifier / Location | Provenance & Honesty Policy |
| :--- | :--- | :--- |
| **Synthetic Fictional Policies** | `synthetic_policies.json` (`SYNTH-POL-01`, `SYNTH-POL-02`, `SYNTH-POL-03`) | Explicitly labeled **`[SYNTHETIC]`** (`is_synthetic = true`). Authored solely for controlled evaluation with deliberately planted compliance gaps (e.g., missing prompt firewall `SI-10`, overly permissive agent credentials `AC-6`, omitted breach notification `IR-6`). |
| **Public Policy Source Registry** | `source_registry.json` (`PUB-SANS-01`, `PUB-UNIV-01/02`, `PUB-COMP-01/02`) | Lists authoritative reference URLs for SANS templates, university ISOs, and public corporate handbooks (`collection_status = external_reference_only_not_fetched`). External third-party policy texts are **never fabricated** and are only stored in SQLite when an authorized user ingests the real document text via `POST /compliance/policy-documents/ingest` or the UI. |

## 3. Control Annotation Scope (14 NIST SP 800-53 Controls)
Annotations map policy passages to all 14 controls in `modules/security_control_catalogue/controls.json`:
- **Access Control (`AC`)**: `AC-2`, `AC-3`, `AC-6`
- **Identification & Authentication (`IA`)**: `IA-2`, `IA-5`
- **System & Information Integrity (`SI`)**: `SI-10`, `SI-11`
- **System & Communications Protection (`SC`)**: `SC-7`, `SC-28`
- **Audit & Accountability (`AU`)**: `AU-2`, `AU-10`
- **Incident Response (`IR`)**: `IR-4`, `IR-5`, `IR-6`

## 4. Annotation & Quality Protocol
1. **Evidence Span Requirement**: Every `FULLY COVERED` and `PARTIALLY COVERED` submission requires a verbatim quoted substring (`evidence_span`, min 10 chars) verified against the normalized target policy document text.
2. **Two Independent Annotators**: Annotations are stored per `(doc_id, control_code, annotator_slot)` for `annotator_1` and `annotator_2`. The backend rejects identical `annotator_id` values occupying both slots on the same item to preserve independence.
3. **Multi-Class Cohen's Kappa ($\kappa$)**: Computes exact 3×3 inter-annotator agreement ($p_o$, $p_e$, $\kappa = (p_o - p_e)/(1 - p_e)$) strictly from persisted SQLite dual annotations. When zero real paired annotations exist, only an explicitly flagged illustrative sample workflow (`is_illustrative_sample = true`) is shown.
4. **Disagreement Detection & Adjudication**: Pairs where `annotator_1_label != annotator_2_label` are surfaced in the disagreement queue so an authorized adjudicator can resolve and persist the final gold label (`compliance_adjudications`).

## 5. Known Limitations
- Synthetic policies do not reflect real organizations and are strictly for benchmark validation.
- Public SANS, university, and company policies require manual ingestion of real text files/URLs by the research team; initial workspace distribution stores reference metadata only.
- Validated inter-annotator Cohen's Kappa requires genuine independent submissions by two human annotators.

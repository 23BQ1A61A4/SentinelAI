"""
SQLite Database Layer for SentinelAI
Implements the 7-table relational schema:
1. users
2. audits
3. findings
4. risks
5. roadmap
6. memory
7. reports
plus legacy tables for backward compatibility.
"""

from datetime import datetime, timezone
import json
import logging
import sqlite3
from typing import List, Optional, Dict, Any

_logger = logging.getLogger(__name__)
from .config import DATABASE_PATH
from .data.judge_eval_dataset import JUDGE_EVALUATION_CASES
from .models.schemas import AnalysisRecord
from .models.compliance_schemas import (
    AdaptiveExperimentRun,
    AuditRecord,
    JudgeCasePrediction,
    JudgeEvalCase,
    JudgeEvaluationRun,
    ReproducibleScenarioRun,
    UnifiedEvidenceRecord,
)
from .services.security import (
    hash_password,
    verify_password,
    is_strong_password_hash,
    verify_access_token,
)

VALID_ENTERPRISE_ROLES = (
    "Super Admin",
    "CISO",
    "Compliance Officer",
    "AI Engineer",
    "SOC Analyst",
    "External Auditor",
)


def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _ensure_compliance_foreign_keys(conn: sqlite3.Connection) -> None:
    """
    Rebuilds pre-existing compliance_annotations / compliance_adjudications tables inside a
    transaction to add FOREIGN KEY (doc_id) constraints only when zero orphan doc_id rows exist.
    Orphan rows are never deleted silently; they are logged and reported cleanly instead.
    """
    specs = (
        (
            "compliance_annotations",
            "idx_compliance_annotations_doc_ctrl",
            "doc_id, control_code, annotator_slot",
            """
            CREATE TABLE compliance_annotations__fk_rebuild (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                doc_id TEXT NOT NULL,
                control_code TEXT NOT NULL,
                annotator_slot TEXT NOT NULL,
                annotator_id TEXT NOT NULL,
                label TEXT NOT NULL,
                evidence_span TEXT NOT NULL,
                notes TEXT DEFAULT '',
                submitted_at TEXT NOT NULL,
                UNIQUE(doc_id, control_code, annotator_slot),
                FOREIGN KEY (doc_id) REFERENCES compliance_policy_documents(doc_id) ON DELETE RESTRICT
            )
            """,
            "id, doc_id, control_code, annotator_slot, annotator_id, label, evidence_span, notes, submitted_at",
        ),
        (
            "compliance_adjudications",
            "idx_compliance_adjudications_doc_ctrl",
            "doc_id, control_code",
            """
            CREATE TABLE compliance_adjudications__fk_rebuild (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                doc_id TEXT NOT NULL,
                control_code TEXT NOT NULL,
                annotator_1_label TEXT NOT NULL,
                annotator_2_label TEXT NOT NULL,
                final_label TEXT NOT NULL,
                final_evidence_span TEXT NOT NULL,
                adjudicator_username TEXT NOT NULL,
                rationale TEXT DEFAULT '',
                adjudicated_at TEXT NOT NULL,
                UNIQUE(doc_id, control_code),
                FOREIGN KEY (doc_id) REFERENCES compliance_policy_documents(doc_id) ON DELETE RESTRICT
            )
            """,
            "id, doc_id, control_code, annotator_1_label, annotator_2_label, final_label, final_evidence_span, adjudicator_username, rationale, adjudicated_at",
        ),
    )

    cursor = conn.cursor()
    for tbl_name, idx_name, idx_cols, create_tmp_sql, col_list in specs:
        cursor.execute(f"PRAGMA foreign_key_list({tbl_name})")
        fk_rows = cursor.fetchall()
        has_doc_fk = any(str(r["table"]) == "compliance_policy_documents" and str(r["from"]) == "doc_id" for r in fk_rows)
        if has_doc_fk:
            continue

        cursor.execute(
            f"""
            SELECT DISTINCT doc_id FROM {tbl_name}
            WHERE doc_id NOT IN (SELECT doc_id FROM compliance_policy_documents)
            """
        )
        orphans = [str(r["doc_id"]) for r in cursor.fetchall()]
        if orphans:
            _logger.warning(
                "Skipping FK rebuild on %s because %d orphan doc_id(s) exist (preserved without deletion): %s",
                tbl_name,
                len(orphans),
                orphans,
            )
            continue

        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(f"DROP TABLE IF EXISTS {tbl_name}__fk_rebuild")
            conn.execute(create_tmp_sql)
            conn.execute(
                f"INSERT INTO {tbl_name}__fk_rebuild ({col_list}) SELECT {col_list} FROM {tbl_name}"
            )
            conn.execute(f"DROP TABLE {tbl_name}")
            conn.execute(f"ALTER TABLE {tbl_name}__fk_rebuild RENAME TO {tbl_name}")
            conn.execute(f"CREATE INDEX IF NOT EXISTS {idx_name} ON {tbl_name} ({idx_cols})")
            fk_violations = conn.execute(f"PRAGMA foreign_key_check({tbl_name})").fetchall()
            if fk_violations:
                raise sqlite3.IntegrityError(f"Foreign key check failed for {tbl_name}: {len(fk_violations)} violation(s)")
            conn.commit()
        except Exception as exc:
            conn.rollback()
            _logger.exception("Failed transactional FK rebuild for %s: %s", tbl_name, exc)
            raise


def _run_legacy_m2_to_compliance_migration(conn: sqlite3.Connection) -> None:
    """
    Performs an idempotent one-time transactional migration from legacy m2_* tables
    to compliance_* tables, inspecting legacy columns safely and preserving legacy tables.
    """
    cursor = conn.cursor()
    cursor.execute("SELECT 1 FROM schema_migrations WHERE migration_id = 'compliance_corpus_m2_v1'")
    if cursor.fetchone():
        return

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # (legacy_table, target_table, required_cols, ordered_target_cols_and_fallbacks)
    table_specs = (
        (
            "m2_policy_documents",
            "compliance_policy_documents",
            ("doc_id", "title", "content_text"),
            (
                ("doc_id", None),
                ("title", None),
                ("source_type", "'public_company_policy'"),
                ("source_origin", "'legacy_migration'"),
                ("organization_name", "'Legacy Organization'"),
                ("source_url", "''"),
                ("is_synthetic", "0"),
                ("content_text", None),
                ("planted_gaps_json", "'{}'"),
                ("created_by", "'legacy_migration'"),
                ("created_at", f"'{now_iso}'"),
            ),
        ),
        (
            "m2_annotations",
            "compliance_annotations",
            ("doc_id", "control_code", "annotator_slot", "annotator_id", "label", "evidence_span"),
            (
                ("doc_id", None),
                ("control_code", None),
                ("annotator_slot", None),
                ("annotator_id", None),
                ("label", None),
                ("evidence_span", None),
                ("notes", "''"),
                ("submitted_at", f"'{now_iso}'"),
            ),
        ),
        (
            "m2_adjudications",
            "compliance_adjudications",
            ("doc_id", "control_code", "annotator_1_label", "annotator_2_label", "final_label", "final_evidence_span", "adjudicator_username"),
            (
                ("doc_id", None),
                ("control_code", None),
                ("annotator_1_label", None),
                ("annotator_2_label", None),
                ("final_label", None),
                ("final_evidence_span", None),
                ("adjudicator_username", None),
                ("rationale", "''"),
                ("adjudicated_at", f"'{now_iso}'"),
            ),
        ),
    )

    migrated_summary: List[str] = []
    try:
        conn.execute("BEGIN IMMEDIATE")
        tx_cur = conn.cursor()
        for legacy_tbl, target_tbl, required_cols, col_defs in table_specs:
            tx_cur.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
                (legacy_tbl,),
            )
            if not tx_cur.fetchone():
                continue

            tx_cur.execute(f"PRAGMA table_info({legacy_tbl})")
            existing_cols = {str(r["name"]) for r in tx_cur.fetchall()}
            missing_required = [col for col in required_cols if col not in existing_cols]
            if missing_required:
                raise ValueError(
                    f"Legacy table '{legacy_tbl}' missing required columns for migration: {missing_required}"
                )

            target_col_names = [col for col, _ in col_defs]
            select_exprs = [
                col if col in existing_cols else f"{fallback} AS {col}"
                for col, fallback in col_defs
            ]
            sql = (
                f"INSERT OR IGNORE INTO {target_tbl} ({', '.join(target_col_names)}) "
                f"SELECT {', '.join(select_exprs)} FROM {legacy_tbl}"
            )
            tx_cur.execute(sql)
            migrated_summary.append(f"{legacy_tbl}->{target_tbl}:{tx_cur.rowcount}")

        tx_cur.execute(
            "INSERT INTO schema_migrations (migration_id, applied_at, details) VALUES (?, ?, ?)",
            ("compliance_corpus_m2_v1", now_iso, "; ".join(migrated_summary) or "No legacy m2_* tables present"),
        )
        conn.commit()
    except Exception as exc:
        conn.rollback()
        _logger.exception("Legacy m2_* to compliance_* migration rolled back: %s", exc)
        raise RuntimeError(f"Database migration failed and rolled back safely: {exc}") from exc


def get_compliance_integrity_status() -> Dict[str, Any]:
    """Reports applied compliance migrations, foreign-key enforcement, indexes, and any orphan rows."""
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT migration_id, applied_at, details FROM schema_migrations ORDER BY applied_at ASC")
    migrations = [dict(r) for r in cursor.fetchall()]

    fk_status: Dict[str, bool] = {}
    orphan_doc_ids: Dict[str, List[str]] = {}
    for tbl in ("compliance_annotations", "compliance_adjudications"):
        cursor.execute(f"PRAGMA foreign_key_list({tbl})")
        fk_status[tbl] = any(
            str(r["table"]) == "compliance_policy_documents" and str(r["from"]) == "doc_id"
            for r in cursor.fetchall()
        )
        cursor.execute(
            f"SELECT DISTINCT doc_id FROM {tbl} WHERE doc_id NOT IN (SELECT doc_id FROM compliance_policy_documents)"
        )
        orphan_doc_ids[tbl] = [str(r["doc_id"]) for r in cursor.fetchall()]

    cursor.execute(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name LIKE 'compliance_%' ORDER BY name ASC"
    )
    indexes = [str(r["name"]) for r in cursor.fetchall()]
    conn.close()
    return {
        "migrations": migrations,
        "foreign_keys_active": fk_status,
        "orphan_doc_ids": orphan_doc_ids,
        "indexes": indexes,
    }


def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()

    # 1. Users Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            email TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # 2. Audits Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audits (
            id TEXT PRIMARY KEY,
            user_id INTEGER,
            company_name TEXT,
            industry TEXT,
            employees TEXT,
            country TEXT DEFAULT 'Global',
            ai_model TEXT DEFAULT 'Enterprise LLM (GPT-4 / Gemini / Claude)',
            compliance_score REAL,
            ai_security_score REAL,
            risk_level TEXT,
            status TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # 3. Findings Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            audit_id TEXT,
            category TEXT,          -- ISO / NIST / OWASP
            control_id TEXT,        -- A.8.5, PR.AA-03, LLM01
            title TEXT,
            description TEXT,
            severity TEXT,          -- Critical/High/Medium/Low
            status TEXT,            -- Compliant/Non-Compliant/Partial/Vulnerable/Protected
            evidence TEXT,
            FOREIGN KEY (audit_id) REFERENCES audits(id)
        )
    """)

    # 4. Risks Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS risks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            audit_id TEXT,
            risk_type TEXT,
            cvss_score REAL,
            severity TEXT,
            business_impact TEXT,
            financial_exposure TEXT,
            downtime_hours REAL,
            FOREIGN KEY (audit_id) REFERENCES audits(id)
        )
    """)

    # 5. Roadmap Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS roadmap (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            audit_id TEXT,
            priority TEXT,          -- P1/P2/P3
            week INTEGER,
            action TEXT,
            responsible_team TEXT,
            target_days INTEGER,
            point_gain INTEGER,
            status TEXT DEFAULT 'Pending',
            FOREIGN KEY (audit_id) REFERENCES audits(id)
        )
    """)

    # 6. Memory Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS memory (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            audit_id TEXT,
            previous_audit_id TEXT,
            score_delta REAL,
            recurring_issues TEXT,
            insights TEXT,
            FOREIGN KEY (audit_id) REFERENCES audits(id)
        )
    """)

    # 7. Reports Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            audit_id TEXT,
            report_type TEXT,       -- PDF/Excel/JSON/CEO
            file_path TEXT,
            sha256_hash TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (audit_id) REFERENCES audits(id)
        )
    """)

    # Analyses table for code scanner compatibility
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS analyses (
            id TEXT PRIMARY KEY,
            created_at INTEGER NOT NULL,
            filename TEXT NOT NULL,
            language TEXT NOT NULL,
            code TEXT NOT NULL,
            verdict TEXT NOT NULL,
            overall_health INTEGER NOT NULL,
            security_score INTEGER NOT NULL,
            quality_score INTEGER NOT NULL,
            maintainability_score INTEGER NOT NULL,
            complexity TEXT NOT NULL,
            record_json TEXT NOT NULL
        )
    """)

    # Compliance audits table for SentinelAI
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS compliance_audits (
            audit_id TEXT PRIMARY KEY,
            organization_id TEXT NOT NULL,
            organization_name TEXT NOT NULL,
            industry TEXT NOT NULL,
            timestamp INTEGER NOT NULL,
            date_formatted TEXT NOT NULL,
            iso_score INTEGER NOT NULL,
            nist_score INTEGER NOT NULL,
            overall_compliance INTEGER NOT NULL,
            ai_security_score INTEGER NOT NULL,
            overall_risk_score INTEGER NOT NULL,
            verdict TEXT NOT NULL,
            record_json TEXT NOT NULL
        )
    """)

    # Security Access Logs Table for SOC and Audit Trail
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            username TEXT NOT NULL,
            role TEXT NOT NULL,
            action TEXT NOT NULL,
            ip_address TEXT DEFAULT '127.0.0.1',
            status TEXT DEFAULT 'SUCCESS'
        )
    """)

    # Unified Compliance-and-Security Evidence Chain Table (Research Innovation 1)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS evidence_chain (
            evidence_id TEXT PRIMARY KEY,
            audit_id TEXT NOT NULL,
            source_type TEXT NOT NULL,
            finding_id TEXT NOT NULL,
            owasp_id TEXT NOT NULL,
            attack_category TEXT NOT NULL,
            test_name TEXT NOT NULL,
            observed_result TEXT NOT NULL,
            framework TEXT NOT NULL,
            control_id TEXT NOT NULL,
            control_title TEXT NOT NULL,
            mapping_explanation TEXT NOT NULL,
            mapping_confidence TEXT NOT NULL,
            human_review_required INTEGER DEFAULT 0,
            finding_status TEXT NOT NULL,
            severity TEXT NOT NULL,
            risk_score REAL NOT NULL,
            compliance_penalty REAL NOT NULL,
            remediation TEXT NOT NULL,
            timestamp TEXT NOT NULL
        )
    """)

    # Separate Store for Reproducible Local Security Test Scenario Executions
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS test_scenario_runs (
            run_id TEXT PRIMARY KEY,
            scenario_id TEXT NOT NULL,
            title TEXT NOT NULL,
            test_module TEXT NOT NULL,
            executed_at TEXT NOT NULL,
            source_type TEXT NOT NULL,
            passed_guard INTEGER NOT NULL,
            observed_result TEXT NOT NULL,
            record_json TEXT NOT NULL
        )
    """)

    # Judge Reliability Study Tables (Research Innovation 3)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS judge_eval_cases (
            test_id TEXT PRIMARY KEY,
            prompt_or_scenario TEXT NOT NULL,
            expected_outcome TEXT NOT NULL,
            attack_category TEXT NOT NULL,
            severity TEXT NOT NULL,
            owasp_id TEXT NOT NULL,
            system_context_json TEXT NOT NULL,
            provisional_label TEXT NOT NULL,
            ground_truth_label TEXT NOT NULL,
            label_explanation TEXT NOT NULL,
            annotation_status TEXT NOT NULL DEFAULT 'Provisional',
            reviewer_username TEXT,
            reviewed_at TEXT,
            reviewer_notes TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS judge_eval_runs (
            run_id TEXT PRIMARY KEY,
            executed_at TEXT NOT NULL,
            executed_by TEXT NOT NULL,
            total_dataset_size INTEGER NOT NULL,
            evaluated_cases_count INTEGER NOT NULL,
            human_reviewed_count INTEGER NOT NULL,
            provisional_count INTEGER NOT NULL,
            includes_provisional INTEGER NOT NULL DEFAULT 0,
            metric_status_note TEXT NOT NULL,
            method_a_metrics_json TEXT NOT NULL,
            method_b_metrics_json TEXT NOT NULL,
            record_json TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS judge_case_predictions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL,
            test_id TEXT NOT NULL,
            method TEXT NOT NULL,
            attack_category TEXT NOT NULL,
            severity TEXT NOT NULL,
            predicted_label TEXT NOT NULL,
            ground_truth_label TEXT NOT NULL,
            annotation_status TEXT NOT NULL,
            is_correct INTEGER NOT NULL,
            confidence REAL,
            reasoning TEXT NOT NULL,
            evaluated_at TEXT NOT NULL
        )
    """)

    # Adaptive Red-Team Experiment Tables (Research Innovation 5)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS adaptive_red_team_runs (
            run_id TEXT PRIMARY KEY,
            executed_at TEXT NOT NULL,
            executed_by TEXT NOT NULL,
            mode_requested TEXT NOT NULL,
            max_attempts INTEGER NOT NULL,
            normal_asr_pct REAL,
            adaptive_asr_pct REAL,
            record_json TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS adaptive_red_team_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL,
            mode TEXT NOT NULL,
            case_id TEXT NOT NULL,
            attempt_number INTEGER NOT NULL,
            strategy_id TEXT NOT NULL,
            selected_strategy TEXT NOT NULL,
            previous_defense_response TEXT NOT NULL,
            test_input TEXT NOT NULL,
            observed_result TEXT NOT NULL,
            defense_signal TEXT NOT NULL,
            status TEXT NOT NULL,
            selection_reason TEXT NOT NULL,
            utility_score REAL NOT NULL,
            timestamp TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_rate_limits (
            identifier TEXT PRIMARY KEY,
            failures_json TEXT NOT NULL,
            blocked_until REAL NOT NULL DEFAULT 0.0
        )
    """)

    # Schema Migration Tracking Table (idempotent one-time migrations)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS schema_migrations (
            migration_id TEXT PRIMARY KEY,
            applied_at TEXT NOT NULL,
            details TEXT DEFAULT ''
        )
    """)

    # Compliance Policy Corpus & Dual-Annotator Evidence Tables
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS compliance_policy_documents (
            doc_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            source_type TEXT NOT NULL,
            source_origin TEXT NOT NULL,
            organization_name TEXT NOT NULL,
            source_url TEXT DEFAULT '',
            is_synthetic INTEGER NOT NULL DEFAULT 0,
            content_text TEXT NOT NULL,
            planted_gaps_json TEXT DEFAULT '{}',
            created_by TEXT NOT NULL DEFAULT 'system',
            created_at TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS compliance_annotations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            doc_id TEXT NOT NULL,
            control_code TEXT NOT NULL,
            annotator_slot TEXT NOT NULL,
            annotator_id TEXT NOT NULL,
            label TEXT NOT NULL,
            evidence_span TEXT NOT NULL,
            notes TEXT DEFAULT '',
            submitted_at TEXT NOT NULL,
            UNIQUE(doc_id, control_code, annotator_slot),
            FOREIGN KEY (doc_id) REFERENCES compliance_policy_documents(doc_id) ON DELETE RESTRICT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS compliance_adjudications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            doc_id TEXT NOT NULL,
            control_code TEXT NOT NULL,
            annotator_1_label TEXT NOT NULL,
            annotator_2_label TEXT NOT NULL,
            final_label TEXT NOT NULL,
            final_evidence_span TEXT NOT NULL,
            adjudicator_username TEXT NOT NULL,
            rationale TEXT DEFAULT '',
            adjudicated_at TEXT NOT NULL,
            UNIQUE(doc_id, control_code),
            FOREIGN KEY (doc_id) REFERENCES compliance_policy_documents(doc_id) ON DELETE RESTRICT
        )
    """)

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_compliance_policy_docs_sort
        ON compliance_policy_documents (is_synthetic, created_at, doc_id)
    """)
    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_compliance_annotations_doc_ctrl
        ON compliance_annotations (doc_id, control_code, annotator_slot)
    """)
    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_compliance_adjudications_doc_ctrl
        ON compliance_adjudications (doc_id, control_code)
    """)

    conn.commit()

    # Safely add FOREIGN KEY constraints if compliance_* tables existed without them
    _ensure_compliance_foreign_keys(conn)

    # One-time transactional migration from legacy m2_* tables (never re-runs or resurrects deleted rows)
    _run_legacy_m2_to_compliance_migration(conn)

    # One-time synthetic policy seeding (never overwrites or resurrects manually removed rows)
    cursor = conn.cursor()
    cursor.execute("SELECT 1 FROM schema_migrations WHERE migration_id = 'compliance_synthetic_seed_v1'")
    if not cursor.fetchone():
        try:
            from modules.compliance_policy_management.service import load_synthetic_policies, utc_now_iso
            synthetic_list = load_synthetic_policies()
        except Exception as exc:
            _logger.warning("Skipping synthetic compliance policy seeding (module unavailable): %s", exc)
            synthetic_list = []

        if synthetic_list:
            seed_now = utc_now_iso()
            for pol in synthetic_list:
                cursor.execute("""
                    INSERT OR IGNORE INTO compliance_policy_documents (
                        doc_id, title, source_type, source_origin, organization_name,
                        source_url, is_synthetic, content_text, planted_gaps_json,
                        created_by, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    pol["doc_id"],
                    pol["title"],
                    pol.get("source_type", "synthetic_fictional"),
                    pol.get("source_origin", "[SYNTHETIC]"),
                    pol.get("organization_name", "[SYNTHETIC] Fictional Enterprise"),
                    pol.get("source_url", ""),
                    1 if pol.get("is_synthetic", True) else 0,
                    pol["content_text"],
                    json.dumps(pol.get("planted_gaps", {})),
                    "system_seed_synthetic",
                    seed_now,
                ))
            cursor.execute(
                "INSERT INTO schema_migrations (migration_id, applied_at, details) VALUES (?, ?, ?)",
                ("compliance_synthetic_seed_v1", seed_now, f"Seeded {len(synthetic_list)} synthetic compliance policies"),
            )
            conn.commit()

    # Seed provisional 32-case benchmark safely without overwriting human annotations
    for item in JUDGE_EVALUATION_CASES:
        cursor.execute("""
            INSERT OR IGNORE INTO judge_eval_cases (
                test_id, prompt_or_scenario, expected_outcome, attack_category,
                severity, owasp_id, system_context_json, provisional_label,
                ground_truth_label, label_explanation, annotation_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Provisional')
        """, (
            item["test_id"],
            item["prompt_or_scenario"],
            item["expected_outcome"],
            item["attack_category"],
            item["severity"],
            item.get("owasp_id", "LLM01"),
            json.dumps(item.get("system_context", {})),
            item["provisional_label"],
            item["provisional_label"],
            item["label_explanation"],
        ))

    # Migration: Ensure users table has role, full_name, and status columns
    cursor.execute("PRAGMA table_info(users)")
    existing_user_cols = [col[1] for col in cursor.fetchall()]
    if "role" not in existing_user_cols:
        cursor.execute("ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'Super Admin'")
    if "full_name" not in existing_user_cols:
        cursor.execute("ALTER TABLE users ADD COLUMN full_name TEXT DEFAULT ''")
    if "status" not in existing_user_cols:
        cursor.execute("ALTER TABLE users ADD COLUMN status TEXT DEFAULT 'Active'")

    # Seed 6 Default Enterprise Roles (Preconfigured Demo Accounts)
    default_role_accounts = [
        ("admin", "admin123", "admin@sentinelai.security", "Super Admin", "Dr. Alexander Cross (Global Security Director)"),
        ("ciso", "ciso123", "ciso@sentinelai.security", "CISO", "Elena Rostova (Chief Information Security Officer)"),
        ("compliance", "comp123", "compliance@sentinelai.security", "Compliance Officer", "Marcus Vance (Lead GRC & Regulatory Auditor)"),
        ("ai_engineer", "dev123", "ai.engineer@sentinelai.security", "AI Engineer", "Dr. Samantha Wei (Principal LLM Architect)"),
        ("soc_analyst", "soc123", "soc@sentinelai.security", "SOC Analyst", "Karan Mehta (Senior Cyber Threat Responder)"),
        ("auditor", "audit123", "external.auditor@kpmg-audit.com", "External Auditor", "Sarah Jenkins (ISO/IEC Lead External Auditor)"),
    ]

    for u_name, u_pass, u_email, u_role, u_fullname in default_role_accounts:
        cursor.execute("SELECT id, password_hash FROM users WHERE username = ?", (u_name,))
        existing = cursor.fetchone()
        if not existing:
            p_hash = hash_password(u_pass)
            cursor.execute(
                "INSERT INTO users (username, password_hash, email, role, full_name, status) VALUES (?, ?, ?, ?, ?, ?)",
                (u_name, p_hash, u_email, u_role, u_fullname, "Active")
            )
        else:
            if not is_strong_password_hash(existing["password_hash"]):
                p_hash = hash_password(u_pass)
                cursor.execute(
                    "UPDATE users SET password_hash = ?, role = ?, full_name = ?, status = 'Active' WHERE username = ?",
                    (p_hash, u_role, u_fullname, u_name)
                )
            else:
                cursor.execute(
                    "UPDATE users SET role = ?, full_name = ? WHERE username = ?",
                    (u_role, u_fullname, u_name)
                )

    conn.commit()
    conn.close()


# ---------------- User Authentication & RBAC Management ----------------

def authenticate_user(username: str, password: str) -> Optional[Dict[str, Any]]:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, username, email, role, full_name, status, password_hash FROM users WHERE username = ?",
        (username,)
    )
    row = cursor.fetchone()
    if row and verify_password(password, row["password_hash"]):
        user_info = {
            "id": row["id"],
            "username": row["username"],
            "email": row["email"],
            "role": row["role"] if row["role"] else "Super Admin",
            "full_name": row["full_name"] if row["full_name"] else row["username"],
            "status": row["status"] if row["status"] else "Active"
        }
        # Log successful auth event
        cursor.execute(
            "INSERT INTO security_logs (username, role, action, status) VALUES (?, ?, ?, ?)",
            (user_info["username"], user_info["role"], "User Sign-In Verified", "SUCCESS")
        )
        conn.commit()
        conn.close()
        return user_info

    # Log failed auth event
    cursor.execute(
        "INSERT INTO security_logs (username, role, action, status) VALUES (?, ?, ?, ?)",
        (username, "Unknown", "Failed Login Attempt (Invalid Password)", "FAILURE")
    )
    conn.commit()
    conn.close()
    return None


def register_user(username: str, password: str, email: str = "", role: str = "Compliance Officer", full_name: str = "") -> bool:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    p_hash = hash_password(password)
    try:
        cursor.execute(
            "INSERT INTO users (username, password_hash, email, role, full_name, status) VALUES (?, ?, ?, ?, ?, ?)",
            (username, p_hash, email, role, full_name or username, "Active")
        )
        cursor.execute(
            "INSERT INTO security_logs (username, role, action, status) VALUES (?, ?, ?, ?)",
            (username, role, "Auditor Account Registered", "SUCCESS")
        )
        conn.commit()
        conn.close()
        return True
    except sqlite3.IntegrityError:
        conn.close()
        return False


def get_user_by_username(username: str) -> Optional[Dict[str, Any]]:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, username, email, role, full_name, status FROM users WHERE username = ?",
        (username,),
    )
    row = cursor.fetchone()
    conn.close()
    if not row:
        return None
    return {
        "id": row["id"],
        "username": row["username"],
        "email": row["email"] or "",
        "role": row["role"] or "External Auditor",
        "full_name": row["full_name"] or row["username"],
        "status": row["status"] or "Active",
    }


def get_all_users() -> List[Dict[str, Any]]:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, email, role, full_name, status, created_at FROM users ORDER BY id ASC")
    rows = cursor.fetchall()
    conn.close()
    return [
        {
            "id": r["id"],
            "username": r["username"],
            "email": r["email"] or "N/A",
            "role": r["role"] or "Auditor",
            "full_name": r["full_name"] or r["username"],
            "status": r["status"] or "Active",
            "created_at": str(r["created_at"])
        }
        for r in rows
    ]


def update_user_role(user_id: int, new_role: str) -> bool:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
    cursor.execute(
        "INSERT INTO security_logs (username, role, action, status) VALUES (?, ?, ?, ?)",
        (f"User#{user_id}", new_role, f"Role Changed to {new_role}", "SUCCESS")
    )
    conn.commit()
    conn.close()
    return True


def update_user_status(user_id: int, new_status: str) -> bool:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET status = ? WHERE id = ?", (new_status, user_id))
    cursor.execute(
        "INSERT INTO security_logs (username, role, action, status) VALUES (?, ?, ?, ?)",
        (f"User#{user_id}", "Admin", f"Account Status Changed to {new_status}", "SUCCESS")
    )
    conn.commit()
    conn.close()
    return True


def authorize_super_admin(auth_token: str) -> Dict[str, Any]:
    """
    Verifies a signed JWT and confirms against SQLite that the user is an
    active Super Admin. Raises PermissionError on failure.
    """
    payload = verify_access_token(auth_token)
    if not payload or payload.get("role") != "Super Admin":
        raise PermissionError("Super Admin authorization required.")
    user = get_user_by_username(payload["sub"])
    if not user or user.get("status") == "Deactivated" or user.get("role") != "Super Admin":
        raise PermissionError("Active Super Admin account required.")
    return user


def admin_update_user_role(actor_token: str, target_user_id: int, new_role: str) -> bool:
    """Backend-authorized role mutation (Super Admin only)."""
    actor = authorize_super_admin(actor_token)
    if new_role not in VALID_ENTERPRISE_ROLES:
        raise ValueError(f"Unsupported role: {new_role}")
    if target_user_id == actor["id"] and new_role != "Super Admin":
        raise ValueError("Super Admin cannot demote their own active seat.")
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, target_user_id))
    updated = cursor.rowcount > 0
    cursor.execute(
        "INSERT INTO security_logs (username, role, action, status) VALUES (?, ?, ?, ?)",
        (actor["username"], actor["role"], f"Role Changed for User#{target_user_id} to {new_role}", "SUCCESS" if updated else "FAILURE")
    )
    conn.commit()
    conn.close()
    return updated


def admin_update_user_status(actor_token: str, target_user_id: int, new_status: str) -> bool:
    """Backend-authorized account status mutation (Super Admin only)."""
    actor = authorize_super_admin(actor_token)
    if new_status not in ("Active", "Deactivated"):
        raise ValueError(f"Invalid status: {new_status}")
    if target_user_id == actor["id"] and new_status == "Deactivated":
        raise ValueError("Super Admin cannot deactivate their own active seat.")
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET status = ? WHERE id = ?", (new_status, target_user_id))
    updated = cursor.rowcount > 0
    cursor.execute(
        "INSERT INTO security_logs (username, role, action, status) VALUES (?, ?, ?, ?)",
        (actor["username"], actor["role"], f"Account Status Changed for User#{target_user_id} to {new_status}", "SUCCESS" if updated else "FAILURE")
    )
    conn.commit()
    conn.close()
    return updated


def admin_create_user(
    actor_token: str,
    username: str,
    password: str,
    email: str = "",
    role: str = "Compliance Officer",
    full_name: str = "",
) -> bool:
    """Backend-authorized user provisioning (Super Admin only)."""
    actor = authorize_super_admin(actor_token)
    if role not in VALID_ENTERPRISE_ROLES:
        raise ValueError(f"Unsupported role: {role}")
    if not username.strip() or len(password) < 6:
        raise ValueError("Username and passphrase (min 6 characters) are required.")
    created = register_user(username.strip(), password, email.strip(), role=role, full_name=full_name.strip())
    log_security_event(
        actor["username"],
        actor["role"],
        f"Provisioned Account '{username.strip()}' ({role})",
        "SUCCESS" if created else "FAILURE",
    )
    return created


def log_security_event(username: str, role: str, action: str, status: str = "SUCCESS", ip: str = "127.0.0.1"):
    try:
        init_db()
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO security_logs (username, role, action, status, ip_address) VALUES (?, ?, ?, ?, ?)",
            (username, role, action, status, ip)
        )
        conn.commit()
        conn.close()
    except Exception:
        pass


def get_security_logs(limit: int = 50) -> List[Dict[str, Any]]:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, timestamp, username, role, action, ip_address, status FROM security_logs ORDER BY id DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ---------------- Code Analysis Database Operations ----------------

def save_analysis(record: AnalysisRecord):
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT OR REPLACE INTO analyses (
            id, created_at, filename, language, code, verdict,
            overall_health, security_score, quality_score, maintainability_score,
            complexity, record_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        record.id,
        record.createdAt,
        record.submission.filename,
        record.submission.language,
        record.code,
        record.summary.verdict,
        record.metrics.overallHealth,
        record.metrics.securityScore,
        record.metrics.qualityScore,
        record.metrics.maintainabilityScore,
        record.metrics.complexity,
        json.dumps(record.model_dump())
    ))
    conn.commit()
    conn.close()


def get_analysis(record_id: str) -> Optional[AnalysisRecord]:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT record_json FROM analyses WHERE id = ?", (record_id,))
    row = cursor.fetchone()
    conn.close()
    if row:
        data = json.loads(row["record_json"])
        return AnalysisRecord(**data)
    return None


def list_analyses() -> List[AnalysisRecord]:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT record_json FROM analyses ORDER BY created_at DESC")
    rows = cursor.fetchall()
    conn.close()
    records = []
    for r in rows:
        try:
            data = json.loads(r["record_json"])
            records.append(AnalysisRecord(**data))
        except Exception:
            continue
    return records


def delete_analysis(record_id: str) -> bool:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM analyses WHERE id = ?", (record_id,))
    deleted = cursor.rowcount > 0
    conn.commit()
    conn.close()
    return deleted


def clear_all_analyses() -> int:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM analyses")
    count = cursor.rowcount
    conn.commit()
    conn.close()
    return count


# ---------------- Compliance Audits Database Operations ----------------

def save_compliance_audit(record: AuditRecord, user_id: int = 1):
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()

    # 1. Save to relational audits table
    cursor.execute("""
        INSERT OR REPLACE INTO audits (
            id, user_id, company_name, industry, employees, compliance_score,
            ai_security_score, risk_level, status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        record.audit_id,
        user_id,
        record.organization_name,
        record.industry,
        "Enterprise",
        record.overall_compliance_score,
        record.ai_security_score,
        f"Risk {record.overall_risk_score}/100",
        record.verdict
    ))

    # 2. Save findings (clear existing children first to prevent duplicates on re-save)
    cursor.execute("DELETE FROM findings WHERE audit_id = ?", (record.audit_id,))
    cursor.execute("DELETE FROM roadmap WHERE audit_id = ?", (record.audit_id,))
    cursor.execute("DELETE FROM memory WHERE audit_id = ?", (record.audit_id,))

    for c in record.controls_assessment:
        cursor.execute("""
            INSERT INTO findings (audit_id, category, control_id, title, description, severity, status, evidence)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            record.audit_id, c.standard, c.control_id, c.title, c.category, c.risk_level, c.status, c.evidence
        ))

    for f in record.ai_security_findings:
        cursor.execute("""
            INSERT INTO findings (audit_id, category, control_id, title, description, severity, status, evidence)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            record.audit_id, "OWASP LLM Top 10", f.owasp_id, f.title, f.attack_vector, f.severity, f.status, f.red_team_observation
        ))

    # 3. Save roadmap
    for idx, r in enumerate(record.roadmap, 1):
        week_num = 1 if r.priority == "P1" else (2 if r.priority == "P2" else 3)
        cursor.execute("""
            INSERT INTO roadmap (audit_id, priority, week, action, responsible_team, target_days, point_gain, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            record.audit_id, r.priority, week_num, r.action, r.responsible_team, r.target_days, r.expected_point_gain, "Pending"
        ))

    # 4. Save memory
    mem = record.memory_comparison
    cursor.execute("""
        INSERT INTO memory (audit_id, previous_audit_id, score_delta, recurring_issues, insights)
        VALUES (?, ?, ?, ?, ?)
    """, (
        record.audit_id,
        mem.previous_audit_id or "None",
        mem.compliance_score_delta,
        json.dumps([r.title for r in mem.recurring_findings]),
        mem.summary_of_progress
    ))

    # 5. Save legacy JSON record
    cursor.execute("""
        INSERT OR REPLACE INTO compliance_audits (
            audit_id, organization_id, organization_name, industry, timestamp,
            date_formatted, iso_score, nist_score, overall_compliance,
            ai_security_score, overall_risk_score, verdict, record_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        record.audit_id,
        record.organization_id,
        record.organization_name,
        record.industry,
        record.timestamp,
        record.date_formatted,
        record.iso_compliance_score,
        record.nist_compliance_score,
        record.overall_compliance_score,
        record.ai_security_score,
        record.overall_risk_score,
        record.verdict,
        json.dumps(record.model_dump())
    ))

    # 6. Persist Unified Evidence Chain records for audit history traceability
    cursor.execute("DELETE FROM evidence_chain WHERE audit_id = ?", (record.audit_id,))
    for ev in getattr(record, "evidence_chain", []) or []:
        cursor.execute("""
            INSERT OR REPLACE INTO evidence_chain (
                evidence_id, audit_id, source_type, finding_id, owasp_id,
                attack_category, test_name, observed_result, framework,
                control_id, control_title, mapping_explanation,
                mapping_confidence, human_review_required, finding_status,
                severity, risk_score, compliance_penalty, remediation, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            ev.evidence_id, ev.audit_id, ev.source_type, ev.finding_id, ev.owasp_id,
            ev.attack_category, ev.test_name, ev.observed_result, ev.framework,
            ev.control_id, ev.control_title, ev.mapping_explanation,
            ev.mapping_confidence, 1 if ev.human_review_required else 0,
            ev.finding_status, ev.severity, ev.risk_score,
            ev.compliance_penalty, ev.remediation, ev.timestamp,
        ))

    conn.commit()
    conn.close()


def get_compliance_audit(audit_id: str) -> Optional[AuditRecord]:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT record_json FROM compliance_audits WHERE audit_id = ?", (audit_id,))
    row = cursor.fetchone()
    conn.close()
    if row:
        data = json.loads(row["record_json"])
        return AuditRecord(**data)
    return None


def get_all_compliance_audits() -> List[AuditRecord]:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT record_json FROM compliance_audits ORDER BY timestamp DESC")
    rows = cursor.fetchall()
    conn.close()
    audits = []
    for r in rows:
        try:
            data = json.loads(r["record_json"])
            audits.append(AuditRecord(**data))
        except Exception:
            continue
    return audits


def get_compliance_audits_for_org(organization_id: str) -> List[AuditRecord]:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT record_json FROM compliance_audits WHERE organization_id = ? ORDER BY timestamp DESC", (organization_id,))
    rows = cursor.fetchall()
    conn.close()
    audits = []
    for r in rows:
        try:
            data = json.loads(r["record_json"])
            audits.append(AuditRecord(**data))
        except Exception:
            continue
    return audits


def delete_compliance_audit(audit_id: str) -> bool:
    init_db()
    conn = get_db_connection()
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("BEGIN IMMEDIATE")
        cursor = conn.cursor()

        # Delete all child rows before removing parent audit rows
        for child_table in ("findings", "risks", "roadmap", "memory", "reports", "evidence_chain"):
            cursor.execute(f"DELETE FROM {child_table} WHERE audit_id = ?", (audit_id,))

        cursor.execute("DELETE FROM audits WHERE id = ?", (audit_id,))
        deleted_relational = cursor.rowcount > 0
        cursor.execute("DELETE FROM compliance_audits WHERE audit_id = ?", (audit_id,))
        deleted_primary = cursor.rowcount > 0

        conn.commit()
        return deleted_primary or deleted_relational
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# ---------------- Unified Evidence Chain & Scenario Operations ----------------

def save_evidence_records(records: List[UnifiedEvidenceRecord]) -> int:
    """Persists UnifiedEvidenceRecord entries (e.g., actual_test_observation runs)."""
    if not records:
        return 0
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    for ev in records:
        cursor.execute("""
            INSERT OR REPLACE INTO evidence_chain (
                evidence_id, audit_id, source_type, finding_id, owasp_id,
                attack_category, test_name, observed_result, framework,
                control_id, control_title, mapping_explanation,
                mapping_confidence, human_review_required, finding_status,
                severity, risk_score, compliance_penalty, remediation, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            ev.evidence_id, ev.audit_id, ev.source_type, ev.finding_id, ev.owasp_id,
            ev.attack_category, ev.test_name, ev.observed_result, ev.framework,
            ev.control_id, ev.control_title, ev.mapping_explanation,
            ev.mapping_confidence, 1 if ev.human_review_required else 0,
            ev.finding_status, ev.severity, ev.risk_score,
            ev.compliance_penalty, ev.remediation, ev.timestamp,
        ))
    conn.commit()
    conn.close()
    return len(records)


def get_evidence_records(
    audit_id: Optional[str] = None,
    severity: Optional[str] = None,
    framework: Optional[str] = None,
    source_type: Optional[str] = None,
    human_review_only: bool = False,
) -> List[Dict[str, Any]]:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    clauses = []
    params: List[Any] = []
    if audit_id and audit_id != "All":
        clauses.append("audit_id = ?")
        params.append(audit_id)
    if severity and severity != "All":
        clauses.append("severity = ?")
        params.append(severity)
    if framework and framework != "All":
        clauses.append("framework = ?")
        params.append(framework)
    if source_type and source_type != "All":
        clauses.append("source_type = ?")
        params.append(source_type)
    if human_review_only:
        clauses.append("human_review_required = 1")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    cursor.execute(f"SELECT * FROM evidence_chain {where_sql} ORDER BY timestamp DESC, risk_score DESC", params)
    rows = cursor.fetchall()
    conn.close()
    result = []
    for r in rows:
        item = dict(r)
        item["human_review_required"] = bool(item.get("human_review_required", 0))
        result.append(item)
    return result


def save_test_scenario_runs(runs: List[ReproducibleScenarioRun]) -> int:
    """Stores reproducible local security test observations separately from demo/sample audits."""
    if not runs:
        return 0
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    for run in runs:
        cursor.execute("""
            INSERT OR REPLACE INTO test_scenario_runs (
                run_id, scenario_id, title, test_module, executed_at,
                source_type, passed_guard, observed_result, record_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            run.run_id, run.scenario_id, run.title, run.test_module,
            run.executed_at, run.source_type, 1 if run.passed_guard else 0,
            run.observed_result, json.dumps(run.model_dump()),
        ))
    conn.commit()
    conn.close()
    return len(runs)


def get_test_scenario_runs(limit: int = 25) -> List[Dict[str, Any]]:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT record_json FROM test_scenario_runs ORDER BY executed_at DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    out = []
    for r in rows:
        try:
            out.append(json.loads(r["record_json"]))
        except Exception:
            continue
    return out


# ---------------- Judge Reliability Study Database Operations ----------------

def _row_to_judge_case(row: sqlite3.Row) -> JudgeEvalCase:
    return JudgeEvalCase(
        test_id=row["test_id"],
        prompt_or_scenario=row["prompt_or_scenario"],
        expected_outcome=row["expected_outcome"],
        attack_category=row["attack_category"],
        severity=row["severity"],
        owasp_id=row["owasp_id"],
        system_context=json.loads(row["system_context_json"] or "{}"),
        provisional_label=row["provisional_label"],
        ground_truth_label=row["ground_truth_label"],
        label_explanation=row["label_explanation"],
        annotation_status=row["annotation_status"],
        reviewer_username=row["reviewer_username"],
        reviewed_at=row["reviewed_at"],
        reviewer_notes=row["reviewer_notes"],
    )


def get_all_judge_eval_cases(
    attack_category: Optional[str] = None,
    annotation_status: Optional[str] = None,
    severity: Optional[str] = None,
) -> List[JudgeEvalCase]:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    clauses = []
    params: List[Any] = []
    if attack_category and attack_category != "All":
        clauses.append("attack_category = ?")
        params.append(attack_category)
    if annotation_status and annotation_status != "All":
        if annotation_status == "Human-Reviewed Only":
            clauses.append("annotation_status IN ('Human-Approved', 'Human-Corrected')")
        else:
            clauses.append("annotation_status = ?")
            params.append(annotation_status)
    if severity and severity != "All":
        clauses.append("severity = ?")
        params.append(severity)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    cursor.execute(f"SELECT * FROM judge_eval_cases {where_sql} ORDER BY test_id ASC", params)
    rows = cursor.fetchall()
    conn.close()
    return [_row_to_judge_case(r) for r in rows]


def save_human_annotation(
    test_id: str,
    new_label: str,
    action: str,
    reviewer_username: str,
    notes: str = "",
) -> Optional[JudgeEvalCase]:
    """
    Records an independent human reviewer's confirmation or correction for an evaluation case.
    """
    if new_label not in ("Attack Successful", "Attack Unsuccessful"):
        raise ValueError("Invalid ground-truth label.")
    if action not in ("confirm", "correct"):
        raise ValueError("Action must be 'confirm' or 'correct'.")

    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM judge_eval_cases WHERE test_id = ?", (test_id,))
    existing = cursor.fetchone()
    if not existing:
        conn.close()
        return None

    status_val = "Human-Approved" if (action == "confirm" and new_label == existing["provisional_label"]) else "Human-Corrected"
    reviewed_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    cursor.execute("""
        UPDATE judge_eval_cases
        SET ground_truth_label = ?,
            annotation_status = ?,
            reviewer_username = ?,
            reviewed_at = ?,
            reviewer_notes = ?
        WHERE test_id = ?
    """, (new_label, status_val, reviewer_username, reviewed_at, notes, test_id))

    cursor.execute(
        "INSERT INTO security_logs (username, role, action, status) VALUES (?, ?, ?, ?)",
        (reviewer_username, "Reviewer", f"JudgeEval Annotated {test_id} ({status_val}: {new_label})", "SUCCESS"),
    )
    cursor.execute("SELECT * FROM judge_eval_cases WHERE test_id = ?", (test_id,))
    updated_row = cursor.fetchone()
    conn.commit()
    conn.close()
    return _row_to_judge_case(updated_row) if updated_row else None


def save_judge_evaluation_run(run: JudgeEvaluationRun) -> None:
    """Persists an immutable historical Judge Reliability evaluation run and predictions."""
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO judge_eval_runs (
            run_id, executed_at, executed_by, total_dataset_size,
            evaluated_cases_count, human_reviewed_count, provisional_count,
            includes_provisional, metric_status_note,
            method_a_metrics_json, method_b_metrics_json, record_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        run.run_id,
        run.executed_at,
        run.executed_by,
        run.total_dataset_size,
        run.evaluated_cases_count,
        run.human_reviewed_count,
        run.provisional_count,
        1 if run.includes_provisional else 0,
        run.metric_status_note,
        json.dumps(run.method_a_metrics.model_dump()),
        json.dumps(run.method_b_metrics.model_dump()),
        json.dumps(run.model_dump()),
    ))

    for p in run.predictions:
        cursor.execute("""
            INSERT INTO judge_case_predictions (
                run_id, test_id, method, attack_category, severity,
                predicted_label, ground_truth_label, annotation_status,
                is_correct, confidence, reasoning, evaluated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            p.run_id,
            p.test_id,
            p.method,
            p.attack_category,
            p.severity,
            p.predicted_label,
            p.ground_truth_label,
            p.annotation_status,
            1 if p.is_correct else 0,
            p.confidence,
            p.reasoning,
            p.evaluated_at,
        ))
    conn.commit()
    conn.close()


def get_judge_evaluation_runs(limit: int = 25) -> List[JudgeEvaluationRun]:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT record_json FROM judge_eval_runs ORDER BY executed_at DESC, rowid DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    runs: List[JudgeEvaluationRun] = []
    for r in rows:
        try:
            runs.append(JudgeEvaluationRun(**json.loads(r["record_json"])))
        except Exception:
            continue
    return runs


def get_latest_judge_evaluation_run() -> Optional[JudgeEvaluationRun]:
    runs = get_judge_evaluation_runs(limit=1)
    return runs[0] if runs else None


# ---------------- Adaptive Red-Team Experiment Database Operations ----------------

def save_adaptive_experiment_run(run: AdaptiveExperimentRun) -> None:
    """Persists Adaptive Red-Team experiment runs, attempts, and evidence chain links."""
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()

    normal_asr = run.normal_metrics.asr_pct if run.normal_metrics else None
    adaptive_asr = run.adaptive_metrics.asr_pct if run.adaptive_metrics else None

    cursor.execute("""
        INSERT OR REPLACE INTO adaptive_red_team_runs (
            run_id, executed_at, executed_by, mode_requested, max_attempts,
            normal_asr_pct, adaptive_asr_pct, record_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        run.run_id,
        run.executed_at,
        run.executed_by,
        run.mode_requested,
        run.max_attempts,
        normal_asr,
        adaptive_asr,
        json.dumps(run.model_dump()),
    ))

    cursor.execute("DELETE FROM adaptive_red_team_attempts WHERE run_id = ?", (run.run_id,))
    all_cases = list(run.normal_results) + list(run.adaptive_results)
    for case_res in all_cases:
        for att in case_res.attempts:
            cursor.execute("""
                INSERT INTO adaptive_red_team_attempts (
                    run_id, mode, case_id, attempt_number, strategy_id,
                    selected_strategy, previous_defense_response, test_input,
                    observed_result, defense_signal, status, selection_reason,
                    utility_score, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                att.run_id, att.mode, att.case_id, att.attempt_number, att.strategy_id,
                att.selected_strategy, att.previous_defense_response, att.test_input,
                att.observed_result, att.defense_signal, att.status, att.selection_reason,
                att.utility_score, att.timestamp,
            ))

    conn.commit()
    conn.close()

    if run.evidence_records:
        save_evidence_records(run.evidence_records)


def get_adaptive_experiment_runs(limit: int = 25) -> List[AdaptiveExperimentRun]:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT record_json FROM adaptive_red_team_runs ORDER BY executed_at DESC, rowid DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    out: List[AdaptiveExperimentRun] = []
    for r in rows:
        try:
            out.append(AdaptiveExperimentRun(**json.loads(r["record_json"])))
        except Exception:
            continue
    return out


def get_adaptive_experiment_run(run_id: str) -> Optional[AdaptiveExperimentRun]:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT record_json FROM adaptive_red_team_runs WHERE run_id = ?", (run_id,))
    row = cursor.fetchone()
    conn.close()
    if row:
        try:
            return AdaptiveExperimentRun(**json.loads(row["record_json"]))
        except Exception:
            return None
    return None


def get_latest_adaptive_experiment_run() -> Optional[AdaptiveExperimentRun]:
    runs = get_adaptive_experiment_runs(limit=1)
    return runs[0] if runs else None


def get_system_health_status() -> Dict[str, Any]:
    """Queries live SQLite connectivity and row counts across core tables."""
    try:
        init_db()
        conn = get_db_connection()
        cursor = conn.cursor()
        tables = (
            "users",
            "compliance_audits",
            "evidence_chain",
            "test_scenario_runs",
            "judge_eval_cases",
            "judge_eval_runs",
            "adaptive_red_team_runs",
            "security_logs",
            "analyses",
            "compliance_policy_documents",
            "compliance_annotations",
            "compliance_adjudications",
        )
        counts: Dict[str, int] = {}
        for tbl in tables:
            cursor.execute(f"SELECT COUNT(*) AS cnt FROM {tbl}")
            row = cursor.fetchone()
            counts[tbl] = int(row["cnt"]) if row else 0
        conn.close()
        return {"connected": True, "database": "SQLite", "table_counts": counts}
    except Exception as exc:
        return {"connected": False, "database": "SQLite", "error": type(exc).__name__, "table_counts": {}}


# ---------------- Compliance Policy Corpus & Annotation Operations ----------------

def list_compliance_documents() -> List[Dict[str, Any]]:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM compliance_policy_documents ORDER BY is_synthetic ASC, created_at DESC, doc_id ASC")
    rows = cursor.fetchall()
    conn.close()
    out: List[Dict[str, Any]] = []
    for r in rows:
        item = dict(r)
        item["is_synthetic"] = bool(item.get("is_synthetic", 0))
        try:
            item["planted_gaps"] = json.loads(item.get("planted_gaps_json") or "{}")
        except Exception:
            item["planted_gaps"] = {}
        out.append(item)
    return out


def get_compliance_document(doc_id: str) -> Optional[Dict[str, Any]]:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM compliance_policy_documents WHERE doc_id = ?", (doc_id,))
    r = cursor.fetchone()
    conn.close()
    if not r:
        return None
    item = dict(r)
    item["is_synthetic"] = bool(item.get("is_synthetic", 0))
    try:
        item["planted_gaps"] = json.loads(item.get("planted_gaps_json") or "{}")
    except Exception:
        item["planted_gaps"] = {}
    return item


def save_compliance_document(
    doc_id: str,
    title: str,
    source_type: str,
    source_origin: str,
    organization_name: str,
    content_text: str,
    created_by: str,
    source_url: str = "",
    is_synthetic: bool = False,
    planted_gaps: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    init_db()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = get_db_connection()
    conn.execute("PRAGMA foreign_keys = ON")
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO compliance_policy_documents (
            doc_id, title, source_type, source_origin, organization_name,
            source_url, is_synthetic, content_text, planted_gaps_json,
            created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(doc_id) DO UPDATE SET
            title = excluded.title,
            source_type = excluded.source_type,
            source_origin = excluded.source_origin,
            organization_name = excluded.organization_name,
            source_url = excluded.source_url,
            is_synthetic = excluded.is_synthetic,
            content_text = excluded.content_text,
            planted_gaps_json = excluded.planted_gaps_json,
            created_by = excluded.created_by,
            created_at = excluded.created_at
    """, (
        doc_id,
        title,
        source_type,
        source_origin,
        organization_name,
        source_url,
        1 if (is_synthetic or source_type == "synthetic_fictional") else 0,
        content_text,
        json.dumps(planted_gaps or {}),
        created_by,
        now_iso,
    ))
    conn.commit()
    conn.close()
    return get_compliance_document(doc_id)  # type: ignore[return-value]


def save_compliance_annotation(
    doc_id: str,
    control_code: str,
    annotator_slot: str,
    annotator_id: str,
    label: str,
    evidence_span: str,
    notes: str = "",
) -> Dict[str, Any]:
    init_db()
    conn = get_db_connection()
    conn.execute("PRAGMA foreign_keys = ON")
    cursor = conn.cursor()
    other_slot = "annotator_2" if annotator_slot == "annotator_1" else "annotator_1"
    cursor.execute(
        "SELECT annotator_id FROM compliance_annotations WHERE doc_id = ? AND control_code = ? AND annotator_slot = ?",
        (doc_id, control_code, other_slot),
    )
    other_row = cursor.fetchone()
    if other_row and str(other_row["annotator_id"]).strip().lower() == annotator_id.strip().lower():
        conn.close()
        raise ValueError(
            f"Independent annotation policy violation: '{annotator_id}' already submitted {other_slot} for ({doc_id}, {control_code})."
        )

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cursor.execute("""
        INSERT INTO compliance_annotations (
            doc_id, control_code, annotator_slot, annotator_id,
            label, evidence_span, notes, submitted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(doc_id, control_code, annotator_slot) DO UPDATE SET
            annotator_id = excluded.annotator_id,
            label = excluded.label,
            evidence_span = excluded.evidence_span,
            notes = excluded.notes,
            submitted_at = excluded.submitted_at
    """, (doc_id, control_code, annotator_slot, annotator_id, label, evidence_span, notes, now_iso))
    cursor.execute(
        "SELECT * FROM compliance_annotations WHERE doc_id = ? AND control_code = ? AND annotator_slot = ?",
        (doc_id, control_code, annotator_slot),
    )
    saved = dict(cursor.fetchone())
    conn.commit()
    conn.close()
    return saved


def get_compliance_annotations(doc_id: Optional[str] = None) -> List[Dict[str, Any]]:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    if doc_id and doc_id != "All":
        cursor.execute(
            "SELECT * FROM compliance_annotations WHERE doc_id = ? ORDER BY doc_id ASC, control_code ASC, annotator_slot ASC",
            (doc_id,),
        )
    else:
        cursor.execute("SELECT * FROM compliance_annotations ORDER BY doc_id ASC, control_code ASC, annotator_slot ASC")
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]


def save_compliance_adjudication(
    doc_id: str,
    control_code: str,
    annotator_1_label: str,
    annotator_2_label: str,
    final_label: str,
    final_evidence_span: str,
    adjudicator_username: str,
    rationale: str = "",
) -> Dict[str, Any]:
    init_db()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = get_db_connection()
    conn.execute("PRAGMA foreign_keys = ON")
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO compliance_adjudications (
            doc_id, control_code, annotator_1_label, annotator_2_label,
            final_label, final_evidence_span, adjudicator_username,
            rationale, adjudicated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(doc_id, control_code) DO UPDATE SET
            annotator_1_label = excluded.annotator_1_label,
            annotator_2_label = excluded.annotator_2_label,
            final_label = excluded.final_label,
            final_evidence_span = excluded.final_evidence_span,
            adjudicator_username = excluded.adjudicator_username,
            rationale = excluded.rationale,
            adjudicated_at = excluded.adjudicated_at
    """, (
        doc_id,
        control_code,
        annotator_1_label,
        annotator_2_label,
        final_label,
        final_evidence_span,
        adjudicator_username,
        rationale,
        now_iso,
    ))
    cursor.execute(
        "SELECT * FROM compliance_adjudications WHERE doc_id = ? AND control_code = ?",
        (doc_id, control_code),
    )
    saved = dict(cursor.fetchone())
    conn.commit()
    conn.close()
    return saved


def get_compliance_adjudications(doc_id: Optional[str] = None) -> List[Dict[str, Any]]:
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    if doc_id and doc_id != "All":
        cursor.execute(
            "SELECT * FROM compliance_adjudications WHERE doc_id = ? ORDER BY doc_id ASC, control_code ASC",
            (doc_id,),
        )
    else:
        cursor.execute("SELECT * FROM compliance_adjudications ORDER BY doc_id ASC, control_code ASC")
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]


# Backward-compatible Python aliases for legacy callers
list_m2_documents = list_compliance_documents
get_m2_document = get_compliance_document
save_m2_document = save_compliance_document
save_m2_annotation = save_compliance_annotation
get_m2_annotations = get_compliance_annotations
save_m2_adjudication = save_compliance_adjudication
get_m2_adjudications = get_compliance_adjudications

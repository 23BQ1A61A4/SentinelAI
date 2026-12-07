"""
SentinelAI - SQLite Database Schema & Persistence Unit Tests
Tests relational tables: users, audits, findings, risks, roadmap, memory, security_logs.
"""

import pytest
import uuid
from backend.app.database import (
    init_db,
    authenticate_user,
    register_user,
    get_all_users,
    update_user_role,
    log_security_event,
    get_security_logs,
    save_compliance_audit,
    get_compliance_audit,
    get_all_compliance_audits,
    delete_compliance_audit
)
from backend.app.agents.compliance_orchestrator import ComplianceOrchestrator
from backend.app.data.dummy_organizations import get_organization_by_id

@pytest.fixture(scope="module", autouse=True)
def setup_database():
    init_db()

def test_user_authentication_preseeded():
    # Test pre-seeded admin user with real passphrase
    user = authenticate_user("admin", "admin123")
    assert user is not None
    assert user["username"] == "admin"
    assert user["role"] == "Super Admin"

    # Hardcoded alias must NOT authenticate
    assert authenticate_user("admin", "admin") is None

    # Test invalid credentials
    invalid_user = authenticate_user("admin", "wrong_password")
    assert invalid_user is None

def test_user_registration_and_role_update():
    unique_user = f"tester_{uuid.uuid4().hex[:6]}"
    # Register new user
    registered = register_user(username=unique_user, password="password123", email=f"{unique_user}@sentinel.ai", role="SOC Analyst")
    assert registered is True

    # Duplicate registration should return False
    duplicate = register_user(username=unique_user, password="password123")
    assert duplicate is False

    # Authenticate new user
    auth = authenticate_user(unique_user, "password123")
    assert auth is not None
    assert auth["role"] == "SOC Analyst"

    # Update role
    updated = update_user_role(auth["id"], "AI Security Engineer")
    assert updated is True

    # Verify updated role
    re_auth = authenticate_user(unique_user, "password123")
    assert re_auth["role"] == "AI Security Engineer"

def test_security_event_logging():
    initial_logs = get_security_logs(limit=10)
    assert isinstance(initial_logs, list)

    log_security_event(username="test_auditor", role="Auditor", action="Security Scan Triggered", status="SUCCESS")
    new_logs = get_security_logs(limit=10)
    assert len(new_logs) > 0
    assert any(l["action"] == "Security Scan Triggered" for l in new_logs)

def test_compliance_audit_persistence():
    org = get_organization_by_id("org-retail-03")
    orchestrator = ComplianceOrchestrator()
    record = orchestrator.run_full_audit(org=org)

    # Save to SQLite
    save_compliance_audit(record)

    # Retrieve by ID
    fetched = get_compliance_audit(record.audit_id)
    assert fetched is not None
    assert fetched.audit_id == record.audit_id
    assert fetched.organization_name == record.organization_name
    assert fetched.overall_compliance_score == record.overall_compliance_score

    # Check list
    all_audits = get_all_compliance_audits()
    assert any(a.audit_id == record.audit_id for a in all_audits)

    # Delete test
    deleted = delete_compliance_audit(record.audit_id)
    assert deleted is True
    assert get_compliance_audit(record.audit_id) is None


def test_delete_compliance_audit_cleans_children_and_preserves_unrelated():
    from backend.app.database import get_db_connection, get_evidence_records

    org_target = get_organization_by_id("org-fintech-01")
    org_keep = get_organization_by_id("org-health-02")
    orchestrator = ComplianceOrchestrator()

    rec_target = orchestrator.run_full_audit(org=org_target)
    rec_keep = orchestrator.run_full_audit(org=org_keep)
    save_compliance_audit(rec_target)
    save_compliance_audit(rec_keep)

    # Seed child rows in tables not populated directly by save_compliance_audit (risks & reports)
    # plus standalone scenario evidence to verify unrelated records remain untouched.
    conn = get_db_connection()
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        for rec in (rec_target, rec_keep):
            conn.execute(
                "INSERT INTO risks (audit_id, risk_type, cvss_score, severity, business_impact, financial_exposure, downtime_hours) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (rec.audit_id, "Prompt Injection", 8.8, "High", "Unauthorized Data Access", "$5M", 12.0),
            )
            conn.execute(
                "INSERT INTO reports (audit_id, report_type, file_path, sha256_hash) VALUES (?, ?, ?, ?)",
                (rec.audit_id, "PDF", f"/tmp/{rec.audit_id}.pdf", f"hash-{rec.audit_id}"),
            )
        conn.commit()
    finally:
        conn.close()

    assert delete_compliance_audit(rec_target.audit_id) is True
    assert get_compliance_audit(rec_target.audit_id) is None

    conn = get_db_connection()
    try:
        for tbl, col in (
            ("audits", "id"),
            ("compliance_audits", "audit_id"),
            ("findings", "audit_id"),
            ("risks", "audit_id"),
            ("roadmap", "audit_id"),
            ("memory", "audit_id"),
            ("reports", "audit_id"),
            ("evidence_chain", "audit_id"),
        ):
            target_cnt = conn.execute(
                f"SELECT COUNT(*) FROM {tbl} WHERE {col} = ?", (rec_target.audit_id,)
            ).fetchone()[0]
            assert target_cnt == 0, f"Expected 0 rows in {tbl} for deleted audit, found {target_cnt}"

            keep_cnt = conn.execute(
                f"SELECT COUNT(*) FROM {tbl} WHERE {col} = ?", (rec_keep.audit_id,)
            ).fetchone()[0]
            assert keep_cnt >= 1, f"Expected unrelated rows in {tbl} for {rec_keep.audit_id} to be preserved"
    finally:
        conn.close()

    assert get_evidence_records(audit_id=rec_target.audit_id) == []
    assert delete_compliance_audit(f"nonexistent-{uuid.uuid4().hex[:8]}") is False
    # Clean up second test audit
    assert delete_compliance_audit(rec_keep.audit_id) is True

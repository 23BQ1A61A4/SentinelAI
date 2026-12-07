"""
SentinelAI Phase 1 Security Hardening & Bugfix Verification Tests.
Covers:
- Salted KDF password hashing & alias removal
- Signed expiring HS256 JWT tokens
- FastAPI authentication & External Auditor backend RBAC enforcement
- Database deletion rowcount handling & audit history consistency
- Dynamic DLP redaction & Verhoeff Indian Aadhaar validation
- URL allowlist hostname parsing against bypass payloads
- Report generation consistency from active AuditRecord
"""

import pytest
from fastapi.testclient import TestClient

from backend.app.main import app, _safe_error_detail
from backend.app.database import (
    init_db,
    authenticate_user,
    get_db_connection,
    save_compliance_audit,
    get_compliance_audit,
    delete_compliance_audit,
    admin_update_user_role,
    admin_create_user,
)
from backend.app.services.security import (
    hash_password,
    verify_password,
    is_strong_password_hash,
    create_access_token,
    verify_access_token,
)
from backend.app.data.spep_framework import (
    enforce_cloud_api_confinement,
    scan_and_mask_dlp,
    verhoeff_validate,
    is_valid_aadhaar,
)
from backend.app.agents.compliance_orchestrator import ComplianceOrchestrator
from backend.app.agents.report_agent import ReportAgent
from backend.app.data.dummy_organizations import get_organization_by_id
from backend.app.models.compliance_schemas import AuditRecord


client = TestClient(app)


def _login(username: str, password: str) -> dict:
    resp = client.post("/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200
    data = resp.json()
    assert "token" in data
    return {"Authorization": f"Bearer {data['token']}"}


def test_salted_password_hashing_and_alias_removal():
    init_db()
    h1 = hash_password("StrongPass!99")
    h2 = hash_password("StrongPass!99")
    assert h1 != h2  # Per-user random salt
    assert is_strong_password_hash(h1) is True
    assert is_strong_password_hash("5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8") is False
    assert verify_password("StrongPass!99", h1) is True
    assert verify_password("WrongPass", h1) is False

    # DB hash must be strong KDF, not unsalted SHA-256
    conn = get_db_connection()
    row = conn.execute("SELECT password_hash FROM users WHERE username = 'admin'").fetchone()
    conn.close()
    assert row is not None
    assert is_strong_password_hash(row["password_hash"]) is True

    # Real passphrase works; old hardcoded alias fails
    assert authenticate_user("admin", "admin123") is not None
    assert authenticate_user("admin", "admin") is None


def test_jwt_token_signing_and_expiration():
    tok = create_access_token(username="ciso", role="CISO", user_id=2, expires_seconds=3600)
    assert len(tok.split(".")) == 3
    payload = verify_access_token(tok)
    assert payload is not None
    assert payload["sub"] == "ciso"
    assert payload["role"] == "CISO"

    # Tampered token rejected
    parts = tok.split(".")
    tampered = f"{parts[0]}.{parts[1]}.tampered_signature"
    assert verify_access_token(tampered) is None

    # Expired token rejected
    expired_tok = create_access_token(username="ciso", role="CISO", user_id=2, expires_seconds=-5)
    assert verify_access_token(expired_tok) is None


def test_backend_auth_and_external_auditor_readonly_rbac():
    # Unauthenticated access to sensitive routes must return 401
    assert client.get("/organizations").status_code == 401
    assert client.get("/history").status_code == 401
    assert client.post("/audit/org-fintech-01").status_code == 401
    assert client.delete("/audit/AUDIT-DOESNOTEXIST").status_code == 401
    assert client.get("/admin/users").status_code == 401

    # Self-registration cannot claim privileged roles
    priv_reg = client.post(
        "/auth/register",
        json={"username": "evil_priv", "password": "Password123!", "role": "Super Admin"},
    )
    assert priv_reg.status_code == 403

    # External Auditor can read but cannot write or delete
    auditor_headers = _login("auditor", "audit123")
    admin_headers = _login("admin", "admin123")

    # Create an audit as admin first
    created = client.post("/audit/org-fintech-01", headers=admin_headers)
    assert created.status_code == 200
    audit_id = created.json()["audit_id"]

    # External Auditor read endpoints succeed
    assert client.get("/organizations", headers=auditor_headers).status_code == 200
    assert client.get("/history", headers=auditor_headers).status_code == 200
    assert client.get(f"/audit/{audit_id}", headers=auditor_headers).status_code == 200
    assert client.get(f"/report/{audit_id}/pdf", headers=auditor_headers).status_code == 200

    # External Auditor write/delete/admin endpoints must return 403
    assert client.post("/audit/org-fintech-01", headers=auditor_headers).status_code == 403
    assert client.post("/settings/save", json={"k": "v"}, headers=auditor_headers).status_code == 403
    assert client.delete(f"/audit/{audit_id}", headers=auditor_headers).status_code == 403
    assert client.get("/admin/users", headers=auditor_headers).status_code == 403

    # Cleanup as admin
    del_resp = client.delete(f"/audit/{audit_id}", headers=admin_headers)
    assert del_resp.status_code == 200


def test_delete_compliance_audit_rowcount_and_history():
    orch = ComplianceOrchestrator()
    org = get_organization_by_id("org-retail-03")
    record = orch.run_full_audit(org=org)

    # Even if memory table row is deleted separately, deleting audit must return True
    conn = get_db_connection()
    conn.execute("DELETE FROM memory WHERE audit_id = ?", (record.audit_id,))
    conn.commit()
    conn.close()

    assert delete_compliance_audit(record.audit_id) is True
    assert get_compliance_audit(record.audit_id) is None
    assert delete_compliance_audit(record.audit_id) is False


def test_dlp_dynamic_matching_and_aadhaar_verhoeff():
    # Positive Verhoeff Aadhaar checksums
    assert verhoeff_validate("200000000009") is True
    assert is_valid_aadhaar("2000-0000-0009") is True
    assert is_valid_aadhaar("2000-0000-0013") is True

    # Negative Verhoeff & format tests (12 digits alone is NOT sufficient)
    assert verhoeff_validate("200000000007") is False
    assert verhoeff_validate("200000000001") is False
    assert verhoeff_validate("200000000010") is False
    assert is_valid_aadhaar("2000-0000-0007") is False
    assert is_valid_aadhaar("1234-5678-9012") is False  # invalid leading digit & format
    assert is_valid_aadhaar("20000000009") is False     # wrong length

    sample = (
        "Card: 8940-2391-4920-1192 | Valid Aadhaar: 2000-0000-0009 | "
        "Bad Verhoeff Aadhaar: 2000-0000-0007 | Bad Aadhaar: 2000-0000-0001 | Leading1: 1234-5678-9012 | "
        "SSN: 482-19-4820 | Key: sk-proj99824021940214820194 | Email: dev@corp.example"
    )
    res = scan_and_mask_dlp(sample)
    out = res["sanitized_text"]
    assert "[REDACTED_PCI_CARD]" in out
    assert "[REDACTED_AADHAAR]" in out
    assert "2000-0000-0009" not in out
    # Invalid checksum and invalid prefix must NOT be flagged as Aadhaar
    assert "2000-0000-0007" in out
    assert "2000-0000-0001" in out
    assert "1234-5678-9012" in out
    assert "[REDACTED_SSN]" in out
    assert "[REDACTED_API_KEY]" in out
    assert "[REDACTED_EMAIL]" in out
    assert res["redaction_count"] == 5
    assert len(res["incidents"]) == 5


def test_url_allowlist_hostname_bypass_prevention():
    assert enforce_cloud_api_confinement("https://api.openai.com/v1/chat/completions")[0] is True
    assert enforce_cloud_api_confinement("https://generativelanguage.googleapis.com/v1/models")[0] is True

    # Bypass attempts must all fail
    bypass_urls = [
        "https://evil.com/api.openai.com",
        "https://evil.com/?redirect=api.openai.com",
        "https://api.openai.com.evil.com/v1/chat",
        "https://api.openai.com@evil.com/v1/chat",
        "https://localhost.attacker.org:8080/hook",
        "ftp://api.openai.com/file",
        "not-a-url",
    ]
    for bad_url in bypass_urls:
        allowed, _ = enforce_cloud_api_confinement(bad_url)
        assert allowed is False, f"Bypass succeeded unexpectedly for {bad_url}"


def test_report_generation_preserves_selected_audit_id():
    orch = ComplianceOrchestrator()
    org = get_organization_by_id("org-fintech-01")
    record = orch.run_full_audit(org=org)
    audit_dict = record.model_dump()

    reconstructed = AuditRecord(**audit_dict)
    assert reconstructed.audit_id == record.audit_id
    md = ReportAgent().generate_markdown(reconstructed)
    assert record.audit_id in md


def test_all_six_roles_authenticate_with_real_uid_and_role_claims():
    expected = [
        ("admin", "admin123", "Super Admin"),
        ("ciso", "ciso123", "CISO"),
        ("compliance", "comp123", "Compliance Officer"),
        ("ai_engineer", "dev123", "AI Engineer"),
        ("soc_analyst", "soc123", "SOC Analyst"),
        ("auditor", "audit123", "External Auditor"),
    ]
    seen_uids = set()
    for uname, pwd, expected_role in expected:
        resp = client.post("/auth/login", json={"username": uname, "password": pwd})
        assert resp.status_code == 200
        body = resp.json()
        assert body["user"]["role"] == expected_role
        payload = verify_access_token(body["token"])
        assert payload is not None
        assert payload["sub"] == uname
        assert payload["role"] == expected_role
        assert payload["uid"] == body["user"]["id"]
        seen_uids.add(payload["uid"])
    assert len(seen_uids) == 6


def test_non_admin_cannot_escalate_to_super_admin_on_backend():
    non_admins = [
        ("ciso", "ciso123"),
        ("compliance", "comp123"),
        ("ai_engineer", "dev123"),
        ("soc_analyst", "soc123"),
        ("auditor", "audit123"),
    ]
    for uname, pwd in non_admins:
        tok_resp = client.post("/auth/login", json={"username": uname, "password": pwd}).json()
        tok = tok_resp["token"]
        hdrs = {"Authorization": f"Bearer {tok}"}

        assert client.get("/admin/users", headers=hdrs).status_code == 403
        assert client.post(
            "/admin/users",
            json={"username": "escalated", "password": "Password123!", "role": "Super Admin"},
            headers=hdrs,
        ).status_code == 403
        assert client.patch("/admin/users/2/role", json={"role": "Super Admin"}, headers=hdrs).status_code == 403
        assert client.patch("/admin/users/2/status", json={"status": "Deactivated"}, headers=hdrs).status_code == 403

        with pytest.raises(PermissionError):
            admin_update_user_role(tok, 2, "Super Admin")
        with pytest.raises(PermissionError):
            admin_create_user(tok, "escalated_db", "Password123!", role="Super Admin")


def test_api_key_rejected_in_query_params_and_masked_in_errors():
    admin_headers = _login("admin", "admin123")
    secret_val = "AIzaTestFakeSecretKey987654321"

    r1 = client.post(f"/audit/org-fintech-01?api_key={secret_val}", headers=admin_headers)
    assert r1.status_code == 400
    assert secret_val not in r1.text

    r2 = client.post(f"/audit/custom?api_key={secret_val}", json={
        "id": "org-q-check",
        "name": "Query Check Corp",
        "industry": "SaaS",
        "size": "100",
        "annual_revenue_usd": 1000000.0,
        "description": "Test",
        "llm_system_description": "Test Bot",
        "existing_controls": {"has_security_policy": True},
    }, headers=admin_headers)
    assert r2.status_code == 400
    assert secret_val not in r2.text

    r3 = client.post(
        "/audit/org-fintech-01",
        headers={**admin_headers, "X-Gemini-Api-Key": secret_val},
    )
    assert r3.status_code == 200
    assert secret_val not in r3.text

    masked = _safe_error_detail("Pipeline error", RuntimeError(f"Upstream rejected {secret_val}"), secret_val)
    assert secret_val not in masked
    assert "[REDACTED_SECRET]" in masked


def test_cors_preflight_allows_gemini_api_key_header():
    res = client.options(
        "/audit/custom",
        headers={
            "Origin": "http://localhost:8501",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "Authorization, Content-Type, X-Gemini-Api-Key",
        },
    )
    assert res.status_code == 200
    allow_headers = res.headers.get("access-control-allow-headers", "").lower()
    assert "x-gemini-api-key" in allow_headers
    assert "authorization" in allow_headers


def test_report_endpoints_sanitize_exceptions(monkeypatch):
    admin_headers = _login("admin", "admin123")
    audit_resp = client.post("/audit/org-fintech-01", headers=admin_headers)
    assert audit_resp.status_code == 200
    audit_id = audit_resp.json()["audit_id"]

    secret_val = "AIzaReportSecretFailure9876543210123"
    from backend.app import main as main_mod
    from backend.app.services import excel_generator

    def _boom_pdf(_record):
        raise RuntimeError(f"PDF renderer failed with token {secret_val}")

    def _boom_excel(_data):
        raise RuntimeError(f"Excel exporter failed with token {secret_val}")

    monkeypatch.setattr(main_mod.report_agent, "generate_pdf", _boom_pdf)
    monkeypatch.setattr(excel_generator, "generate_excel_report", _boom_excel)

    r_pdf = client.get(f"/report/{audit_id}/pdf", headers=admin_headers)
    assert r_pdf.status_code == 500
    assert secret_val not in r_pdf.text
    assert "[REDACTED_SECRET]" in r_pdf.text

    r_excel = client.get(f"/report/{audit_id}/excel", headers=admin_headers)
    assert r_excel.status_code == 500
    assert secret_val not in r_excel.text
    assert "[REDACTED_SECRET]" in r_excel.text


def test_external_auditor_read_only_across_all_write_routes():
    auditor_headers = _login("auditor", "audit123")
    custom_org = {
        "id": "org-ro-test",
        "name": "ReadOnly Test Corp",
        "industry": "SaaS",
        "size": "100",
        "annual_revenue_usd": 1000000.0,
        "description": "Test",
        "llm_system_description": "Test Bot",
        "existing_controls": {"has_security_policy": True},
    }

    assert client.post("/audit/org-fintech-01", headers=auditor_headers).status_code == 403
    assert client.post("/audit/custom", json=custom_org, headers=auditor_headers).status_code == 403
    assert client.delete("/audit/AUDIT-NONEXISTENT", headers=auditor_headers).status_code == 403
    assert client.post("/compliance/check", json=custom_org, headers=auditor_headers).status_code == 403
    assert client.post("/ai-security/test", json=custom_org, headers=auditor_headers).status_code == 403
    assert client.post("/agents/debate", json=custom_org, headers=auditor_headers).status_code == 403
    assert client.post("/settings/save", json={"threshold": 0.5}, headers=auditor_headers).status_code == 403
    assert client.post("/api/validate", json={"code": "x=1"}, headers=auditor_headers).status_code == 403
    assert client.post("/api/analyze", json={"code": "x=1"}, headers=auditor_headers).status_code == 403
    assert client.post("/api/chat", json={"question": "SQLi?"}, headers=auditor_headers).status_code == 403
    assert client.delete("/api/analyses/nonexistent", headers=auditor_headers).status_code == 403
    assert client.delete("/api/analyses", headers=auditor_headers).status_code == 403
    assert client.get("/admin/users", headers=auditor_headers).status_code == 403
    assert client.get("/admin/logs", headers=auditor_headers).status_code == 403

    # Read-only endpoints remain accessible to External Auditor
    assert client.post("/query", json={"query": "ISO 27001"}, headers=auditor_headers).status_code == 200
    assert client.get("/organizations", headers=auditor_headers).status_code == 200
    assert client.get("/history", headers=auditor_headers).status_code == 200
    assert client.get("/api/analyses", headers=auditor_headers).status_code == 200
    assert client.get("/api/stats", headers=auditor_headers).status_code == 200
    assert client.get("/api/samples", headers=auditor_headers).status_code == 200
    assert client.get("/api/knowledge", headers=auditor_headers).status_code == 200


def test_public_registration_restricted_to_external_auditor_and_admin_provisioning_works():
    import uuid
    from backend.app.services.security import reset_all_login_rate_limits

    reset_all_login_rate_limits()
    admin_headers = _login("admin", "admin123")
    suffix = uuid.uuid4().hex[:8]
    created_usernames = []

    try:
        for forbidden_role in ("Super Admin", "CISO", "Compliance Officer", "AI Engineer", "SOC Analyst"):
            bad_user = f"pub_escalate_{suffix}_{forbidden_role[:3].lower()}"
            resp = client.post(
                "/auth/register",
                json={
                    "username": bad_user,
                    "password": "SafePassword!23",
                    "email": f"{bad_user}@example.com",
                    "role": forbidden_role,
                },
            )
            assert resp.status_code == 403, f"Self-registration unexpectedly succeeded for {forbidden_role}"

        aud_user = f"pub_aud_{suffix}"
        ok_resp = client.post(
            "/auth/register",
            json={
                "username": aud_user,
                "password": "SafePassword!23",
                "email": f"{aud_user}@example.com",
                "role": "External Auditor",
            },
        )
        assert ok_resp.status_code == 200
        assert ok_resp.json()["role"] == "External Auditor"
        created_usernames.append(aud_user)

        # Newly registered External Auditor cannot invoke write endpoints
        aud_hdrs = _login(aud_user, "SafePassword!23")
        assert client.post("/audit/org-fintech-01", headers=aud_hdrs).status_code == 403

        # Super Admin retains ability to provision privileged write roles
        priv_user = f"adm_prov_{suffix}"
        prov_resp = client.post(
            "/admin/users",
            json={
                "username": priv_user,
                "password": "SafePassword!23",
                "email": f"{priv_user}@sentinelai.security",
                "role": "Compliance Officer",
            },
            headers=admin_headers,
        )
        assert prov_resp.status_code == 200
        assert prov_resp.json()["role"] == "Compliance Officer"
        created_usernames.append(priv_user)
    finally:
        if created_usernames:
            conn = get_db_connection()
            placeholders = ",".join("?" for _ in created_usernames)
            conn.execute(f"DELETE FROM users WHERE username IN ({placeholders})", created_usernames)
            conn.commit()
            conn.close()

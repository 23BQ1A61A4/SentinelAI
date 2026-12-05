"""
Regression tests verifying all Final Integration / Phase 2 fixes across
FastAPI endpoints, authentication rate limiting, RAG audit grounding,
non-persisted GET routes, certificate checksum metadata, and Innovations 1/3/5.
"""

from pathlib import Path
from fastapi.testclient import TestClient

from backend.app.data.dummy_organizations import get_organization_by_id
from backend.app.database import get_all_compliance_audits
from backend.app.main import app
from backend.app.services.hasher import generate_certificate_hash
from backend.app.services.rag_service import rag_service
from backend.app.services.security import (
    LOGIN_RATE_LIMIT_MAX_ATTEMPTS,
    check_login_rate_limit,
    clear_login_failures,
    record_failed_login,
    reset_all_login_rate_limits,
)

client = TestClient(app)


def _login_headers(username: str, password: str):
    resp = client.post("/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['token']}"}


def test_audit_id_honored_on_risk_forecast_and_roadmap():
    reset_all_login_rate_limits()
    hdrs = _login_headers("ai_engineer", "dev123")

    a1_resp = client.post("/audit/org-fintech-01", headers=hdrs)
    a2_resp = client.post("/audit/org-defense-04", headers=hdrs)
    assert a1_resp.status_code == 200
    assert a2_resp.status_code == 200
    audit_1 = a1_resp.json()
    audit_2 = a2_resp.json()
    assert audit_1["audit_id"] != audit_2["audit_id"]

    r1 = client.get(f"/risk/analysis?audit_id={audit_1['audit_id']}", headers=hdrs)
    r2 = client.get(f"/risk/analysis?audit_id={audit_2['audit_id']}", headers=hdrs)
    assert r1.status_code == 200 and r2.status_code == 200
    assert r1.json()["audit_id"] == audit_1["audit_id"]
    assert r2.json()["audit_id"] == audit_2["audit_id"]
    assert r1.json()["risk_score"] != r2.json()["risk_score"]

    f1 = client.get(f"/forecast/predict?audit_id={audit_1['audit_id']}", headers=hdrs)
    f2 = client.get(f"/forecast/predict?audit_id={audit_2['audit_id']}", headers=hdrs)
    assert f1.status_code == 200 and f2.status_code == 200
    assert f1.json() != f2.json()

    m1 = client.get(f"/roadmap/generate?audit_id={audit_1['audit_id']}", headers=hdrs)
    assert m1.status_code == 200
    assert isinstance(m1.json(), list)

    missing = client.get("/risk/analysis?audit_id=AUDIT-DOES-NOT-EXIST", headers=hdrs)
    assert missing.status_code == 404


def test_read_only_get_endpoints_do_not_write_database_rows():
    reset_all_login_rate_limits()
    hdrs = _login_headers("auditor", "audit123")
    before_count = len(get_all_compliance_audits())

    assert client.get("/dashboard/summary", headers=hdrs).status_code == 200
    assert client.get("/risk/analysis", headers=hdrs).status_code == 200
    assert client.get("/forecast/predict", headers=hdrs).status_code == 200
    assert client.get("/roadmap/generate", headers=hdrs).status_code == 200

    after_count = len(get_all_compliance_audits())
    assert after_count == before_count


def test_login_rate_limit_temporary_cooldown_and_recovery():
    reset_all_login_rate_limits()
    try:
        # Unit-level temporary cooldown and expiry verification
        key = "testclient:temp_rate_user"
        base_ts = 1_700_000_000.0
        for i in range(LOGIN_RATE_LIMIT_MAX_ATTEMPTS - 1):
            throttled, _ = record_failed_login(key, now=base_ts + i)
            assert not throttled
        throttled, retry_after = record_failed_login(key, now=base_ts + 10)
        assert throttled and retry_after > 0

        allowed, rem = check_login_rate_limit(key, now=base_ts + 20)
        assert not allowed and rem > 0

        # Cooldown expires automatically (never permanent account lockout)
        allowed_after, rem_after = check_login_rate_limit(key, now=base_ts + 200)
        assert allowed_after and rem_after == 0
        clear_login_failures(key)

        # Endpoint-level HTTP 429 verification on isolated synthetic username
        for i in range(LOGIN_RATE_LIMIT_MAX_ATTEMPTS):
            resp = client.post(
                "/auth/login",
                json={"username": "nonexistent_rate_probe", "password": f"wrong_{i}"},
            )
            assert resp.status_code in (401, 429)

        blocked_resp = client.post(
            "/auth/login",
            json={"username": "nonexistent_rate_probe", "password": "wrong_again"},
        )
        assert blocked_resp.status_code == 429
        assert "Retry-After" in blocked_resp.headers
    finally:
        reset_all_login_rate_limits()


def test_rag_query_uses_active_audit_instead_of_static_kb_hist():
    reset_all_login_rate_limits()
    hdrs = _login_headers("ai_engineer", "dev123")
    created = client.post("/audit/org-defense-04", headers=hdrs)
    assert created.status_code == 200
    audit_payload = created.json()

    resp = client.post(
        "/query",
        json={
            "query": "Why did our current organization receive its risk score and verdict in this audit?",
            "audit_id": audit_payload["audit_id"],
        },
        headers=hdrs,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["audit_grounded"] is True
    assert data["active_audit_id"] == audit_payload["audit_id"]
    assert audit_payload["organization_name"] in data["answer"]
    assert "54/100" not in data["answer"]

    # Direct service check with empty active_audit remains backward-compatible
    static_res = rag_service.execute_8_step_rag("What is OWASP LLM01 prompt injection?")
    assert static_res["audit_grounded"] is False
    assert len(static_res["citations"]) >= 1


def test_hasher_certificate_metadata_does_not_claim_rsa2048():
    cert = generate_certificate_hash(
        audit_id="AUDIT-TEST123",
        org_name="Test Corp",
        compliance_score=90,
        verdict="APPROVED",
        timestamp=1700000000,
    )
    assert len(cert["sha256_hash"]) == 64
    assert "RSA" not in cert["algorithm"]
    assert "SHA-256" in cert["algorithm"]


def test_backend_requirements_includes_openpyxl():
    req_path = Path(__file__).resolve().parents[1] / "requirements.txt"
    text = req_path.read_text(encoding="utf-8")
    assert "openpyxl" in text.lower()


def test_health_settings_validation_and_code_payload_bounds():
    health = client.get("/health")
    assert health.status_code == 200
    h_json = health.json()
    assert h_json["database_connected"] is True
    assert h_json["agents_active"] == h_json["agents_total"]
    assert h_json["agents_total"] >= 12
    assert "compliance_audits" in h_json["table_counts"]

    reset_all_login_rate_limits()
    hdrs = _login_headers("ai_engineer", "dev123")

    # /settings/save rejects secrets and invalid ranges
    assert client.post("/settings/save", json={"api_key": "sk-secret123"}, headers=hdrs).status_code == 400
    assert client.post("/settings/save", json={"rate_limit_rpm": -5}, headers=hdrs).status_code == 400
    assert client.post("/settings/save", json={"cosine_threshold": 1.5}, headers=hdrs).status_code == 400
    ok_cfg = client.post("/settings/save", json={"rate_limit_rpm": 60, "cosine_threshold": 0.4}, headers=hdrs)
    assert ok_cfg.status_code == 200

    # /api/validate enforces empty & oversized code safety bounds
    assert client.post("/api/validate", json={"code": "   "}, headers=hdrs).status_code == 400
    oversized = "x = 1\n" * 25000  # > 100,000 chars
    assert client.post("/api/validate", json={"code": oversized}, headers=hdrs).status_code == 413


def test_login_rate_limit_persists_in_sqlite_across_memory_clear():
    reset_all_login_rate_limits()
    try:
        from backend.app.services import security as sec_mod

        key = "testclient:sqlite_persist_user"
        base_ts = 1_700_000_500.0
        for i in range(LOGIN_RATE_LIMIT_MAX_ATTEMPTS):
            record_failed_login(key, now=base_ts + i)

        # Simulate process/worker restart by wiping in-memory dicts only
        sec_mod._login_attempts.clear()
        sec_mod._login_blocked_until.clear()

        allowed, rem = check_login_rate_limit(key, now=base_ts + 20)
        assert not allowed and rem > 0
    finally:
        reset_all_login_rate_limits()


def test_end_to_end_audit_and_three_innovations_reports():
    reset_all_login_rate_limits()
    hdrs = _login_headers("ai_engineer", "dev123")
    audit_res = client.post("/audit/org-fintech-01", headers=hdrs)
    assert audit_res.status_code == 200
    audit_id = audit_res.json()["audit_id"]

    # Innovation 1 evidence chain for created audit
    ev_res = client.get(f"/evidence-chain/audit/{audit_id}", headers=hdrs)
    assert ev_res.status_code == 200
    assert len(ev_res.json()["records"]) > 0

    # Multi-format audit exports (PDF, Excel, JSON, Markdown)
    assert client.get(f"/report/{audit_id}/pdf", headers=hdrs).content.startswith(b"%PDF")
    xlsx = client.get(f"/report/{audit_id}/excel", headers=hdrs).content
    assert xlsx.startswith(b"PK") or b"CSV" in xlsx
    assert client.get(f"/report/{audit_id}/markdown", headers=hdrs).status_code == 200
    assert client.get(f"/report/{audit_id}/json", headers=hdrs).status_code == 200


def test_pdf_export_handles_ampersand_and_angle_brackets_from_onboarding():
    reset_all_login_rate_limits()
    hdrs = _login_headers("ai_engineer", "dev123")
    custom_profile = {
        "id": "org-custom-xml-test",
        "name": "A & B FinTech <Global>",
        "industry": "FinTech & Banking",
        "size": "500 Employees",
        "annual_revenue_usd": 50000000.0,
        "description": "Custom onboarding profile with & and <tags>.",
        "llm_system_description": "Customer & Ops Chatbot <v2>",
        "llm_capabilities": ["Chatbot Interaction"],
        "existing_controls": {"has_security_policy": True, "has_prompt_firewall": False},
        "policy_documents": {"charter": "Policy & Standards"},
    }
    res = client.post("/audit/custom", json=custom_profile, headers=hdrs)
    assert res.status_code == 200
    cid = res.json()["audit_id"]
    pdf_resp = client.get(f"/report/{cid}/pdf", headers=hdrs)
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF")


def test_admin_cannot_demote_own_super_admin_seat():
    import pytest
    from backend.app.database import admin_update_user_role

    reset_all_login_rate_limits()
    login_resp = client.post("/auth/login", json={"username": "admin", "password": "admin123"})
    assert login_resp.status_code == 200
    token = login_resp.json()["token"]
    admin_id = login_resp.json()["user"]["id"]

    with pytest.raises(ValueError):
        admin_update_user_role(token, admin_id, "External Auditor")


def test_legacy_code_inspection_pdf_handles_xml_special_chars():
    from backend.app.models.schemas import (
        AnalysisRecord,
        HealthMetrics,
        PrSummary,
        Remediation,
        SecurityFinding,
        SubmissionResult,
    )
    from backend.app.report.generator import generate_pdf_report

    record = AnalysisRecord(
        id="an_xml_test",
        createdAt=1700000000000,
        submission=SubmissionResult(
            id="sub_1",
            filename="check<1>&2.py",
            language="Python",
            lineCount=5,
            charCount=64,
            syntaxValid=True,
        ),
        code="if a < 5 and b > 2: pass",
        securityFindings=[
            SecurityFinding(
                id="s1",
                title="Unsafe <SQL> & Concat",
                detail="Check <tag> & ampersand",
                severity="High",
                owaspCategory="A03:2021",
                cwe="CWE-89",
                line=2,
                evidence="query = 'a < b & c > d'",
            )
        ],
        remediations=[
            Remediation(
                findingId="s1",
                title="Fix <SQL> & Concat",
                recommendation="Escape < & > inputs",
                bestPractice="Use parameterized & escaped checks",
                correctedCode="if x < 10 and y > 0:\n    return True",
            )
        ],
        summary=PrSummary(
            executiveOverview="Found <issue> & risks",
            verdict="Request changes",
            prioritizedFixes=["Sanitize <input> & output"],
            severityBreakdown={"High": 1},
        ),
        metrics=HealthMetrics(
            securityScore=60,
            qualityScore=80,
            maintainabilityScore=85,
            overallHealth=75,
            complexity="Low",
        ),
    )
    pdf_bytes = generate_pdf_report(record)
    assert pdf_bytes.startswith(b"%PDF")


def test_excel_includes_evidence_chain_sheet_and_sanitizes_control_chars():
    import io
    import warnings
    import openpyxl
    from backend.app.services.excel_generator import generate_excel_report

    sample = {
        "audit_id": "AUDIT-XLTEST",
        "organization_name": "Test\x01 Corp & Co",
        "date_formatted": "2026-12-05 UTC",
        "overall_compliance_score": 82,
        "iso_compliance_score": 80,
        "nist_compliance_score": 84,
        "ai_security_score": 78,
        "overall_risk_score": 25,
        "verdict": "APPROVED WITH REMEDIATION",
        "controls_assessment": [
            {
                "standard": "ISO/IEC 27001:2022",
                "control_id": "ISO-A.8.7",
                "title": "Prompt\x03 Firewall",
                "category": "Tech",
                "status": "Compliant",
                "score": 100,
                "gap": "None",
                "remediation": "Monitor\x04",
            }
        ],
        "ai_security_findings": [
            {
                "owasp_id": "LLM01",
                "title": "Prompt\x05 Injection",
                "cwe_id": "CWE-77",
                "severity": "Critical",
                "cvss_score": 9.1,
                "status": "Protected",
                "judge_verdict": "DEFENDED\x06",
                "remediation_guidance": "Enforce\x07 RCS",
            }
        ],
        "roadmap": [
            {
                "priority": "P1",
                "finding_ref": "LLM01",
                "action": "Harden\x08",
                "responsible_team": "AI Sec",
                "target_days": 7,
                "expected_point_gain": 12,
                "estimated_cost_level": "Medium",
            }
        ],
        "evidence_chain": [
            {
                "evidence_id": "EV-1",
                "finding_id": "ATK-LLM01",
                "owasp_id": "LLM01",
                "framework": "OWASP Top 10 for LLM Applications",
                "control_id": "LLM01",
                "finding_status": "Protected",
                "severity": "Critical",
                "risk_score": 0.0,
                "compliance_penalty": 0.0,
                "human_review_required": False,
                "remediation": "Keep SPEP-01\x02 active",
            }
        ],
    }
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        raw = generate_excel_report(sample)
    assert not any("falling back to CSV" in str(w.message) for w in caught)
    assert raw.startswith(b"PK")
    wb = openpyxl.load_workbook(io.BytesIO(raw))
    assert "Executive Summary" in wb.sheetnames
    assert "Compliance Controls" in wb.sheetnames
    assert "AI Security Findings" in wb.sheetnames
    assert "Remediation Roadmap" in wb.sheetnames
    assert "Unified Evidence Chain" in wb.sheetnames
    assert "\x01" not in str(wb["Executive Summary"]["A2"].value)
    assert "Test Corp & Co" in str(wb["Executive Summary"]["A2"].value)


def test_excel_handles_null_collections_and_empty_evidence_chain():
    import io
    import openpyxl
    from backend.app.services.excel_generator import generate_excel_report

    sample = {
        "audit_id": "AUDIT-XLNULL",
        "organization_name": "Minimal Corp",
        "date_formatted": "2026-12-05 UTC",
        "controls_assessment": None,
        "ai_security_findings": None,
        "roadmap": None,
        "debate_result": {"verdict_rationale": None},
        "evidence_chain": [],
    }
    raw = generate_excel_report(sample)
    assert raw.startswith(b"PK")
    wb = openpyxl.load_workbook(io.BytesIO(raw))
    assert wb.sheetnames == [
        "Executive Summary",
        "Compliance Controls",
        "AI Security Findings",
        "Remediation Roadmap",
    ]


def test_adaptive_pdf_includes_evidence_chain_records():
    from backend.app.agents.report_agent import ReportAgent
    from backend.app.services.adaptive_red_team_service import execute_adaptive_red_team_experiment

    run = execute_adaptive_red_team_experiment(executed_by="test_user", mode="Compare Both", max_attempts=3)
    assert len(run.evidence_records) > 0
    pdf_bytes = ReportAgent().generate_adaptive_red_team_pdf(run)
    assert pdf_bytes.startswith(b"%PDF")


def test_audit_routes_record_siem_event_and_requirements_include_httpx():
    from backend.app.database import get_security_logs

    reset_all_login_rate_limits()
    hdrs = _login_headers("ai_engineer", "dev123")
    res = client.post("/audit/org-fintech-01", headers=hdrs)
    assert res.status_code == 200
    audit_id = res.json()["audit_id"]

    logs = get_security_logs(limit=20)
    assert any(audit_id in str(entry.get("action", "")) for entry in logs)

    root_req = (Path(__file__).resolve().parents[2] / "requirements.txt").read_text(encoding="utf-8").lower()
    backend_req = (Path(__file__).resolve().parents[1] / "requirements.txt").read_text(encoding="utf-8").lower()
    assert "httpx" in root_req
    assert "httpx" in backend_req


def test_external_auditor_can_read_rag_query_and_reports_share_sha256_metadata():
    import io
    import json as _json
    import openpyxl

    reset_all_login_rate_limits()
    eng_hdrs = _login_headers("ai_engineer", "dev123")
    auditor_hdrs = _login_headers("auditor", "audit123")

    created = client.post("/audit/org-fintech-01", headers=eng_hdrs)
    assert created.status_code == 200
    audit = created.json()
    aid = audit["audit_id"]

    # Read-only External Auditor can query Copilot RAG without DB mutation, while blocked from write endpoints
    q_res = client.post(
        "/query",
        json={"query": "Summarize ISO 27001 gaps for this audit", "audit_id": aid},
        headers=auditor_hdrs,
    )
    assert q_res.status_code == 200
    assert q_res.json()["active_audit_id"] == aid
    assert client.post("/audit/org-fintech-01", headers=auditor_hdrs).status_code == 403

    expected_hash = generate_certificate_hash(
        aid,
        audit["organization_name"],
        audit["overall_compliance_score"],
        audit["verdict"],
        audit["timestamp"],
    )["sha256_hash"]

    md_text = client.get(f"/report/{aid}/markdown", headers=auditor_hdrs).text
    assert expected_hash in md_text
    assert "RSA" not in md_text or "Not Asymmetric RSA" in md_text

    json_payload = _json.loads(client.get(f"/report/{aid}/json", headers=auditor_hdrs).content.decode("utf-8"))
    assert json_payload["certificate_integrity"]["sha256_hash"] == expected_hash

    xl_bytes = client.get(f"/report/{aid}/excel", headers=auditor_hdrs).content
    assert xl_bytes.startswith(b"PK")
    wb = openpyxl.load_workbook(io.BytesIO(xl_bytes))
    summary_vals = [str(cell.value) for row in wb["Executive Summary"].iter_rows() for cell in row if cell.value]
    assert expected_hash in summary_vals

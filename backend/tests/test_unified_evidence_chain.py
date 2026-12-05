"""
Automated Tests for Research Innovation 1: Unified Compliance-and-Security Evidence Chain.

Covers:
- Evidence creation and required 12+ field completeness
- Control mapping strictly against authoritative existing catalogues (no invented IDs)
- Audit ID association, SQLite persistence, filtering, and cascade deletion
- Missing evidence guard (never claim compliance violation without observed evidence)
- Invalid / uncertain control reference handling & human review flagging
- Transparent mathematical risk score & normalized penalty calculations
- 5 reproducible local security test scenarios & separation from demo/audit records
- JSON, Markdown, and PDF report integration + FastAPI endpoint RBAC
"""

import json
import pytest
from fastapi.testclient import TestClient

from backend.app.agents.compliance_orchestrator import ComplianceOrchestrator
from backend.app.agents.report_agent import ReportAgent
from backend.app.data.compliance_standards import (
    ISO_27001_CONTROLS,
    NIST_CSF_CONTROLS,
    OWASP_LLM_VULNERABILITIES,
)
from backend.app.data.dummy_organizations import get_organization_by_id
from backend.app.database import (
    delete_compliance_audit,
    get_compliance_audit,
    get_evidence_records,
    get_test_scenario_runs,
    save_evidence_records,
    save_test_scenario_runs,
)
from backend.app.main import app
from backend.app.services.evidence_chain_service import (
    FW_ISO,
    FW_NIST,
    FW_OWASP,
    THREAT_CONTROL_CROSSWALK,
    build_evidence_chain_for_findings,
    compute_link_risk_score,
    execute_reproducible_evidence_scenarios,
    filter_evidence_records,
    validate_control_reference,
)

client = TestClient(app)


def _login_headers(username: str, password: str):
    resp = client.post("/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['token']}"}


def test_crosswalk_uses_only_existing_catalogue_controls():
    iso_ids = {c["id"] for c in ISO_27001_CONTROLS}
    nist_ids = {c["id"] for c in NIST_CSF_CONTROLS}
    owasp_ids = {v["owasp_id"] for v in OWASP_LLM_VULNERABILITIES}

    assert set(THREAT_CONTROL_CROSSWALK.keys()) == owasp_ids

    for owasp_id, entries in THREAT_CONTROL_CROSSWALK.items():
        frameworks = {e["framework"] for e in entries}
        assert FW_OWASP in frameworks, f"{owasp_id} missing OWASP self-mapping"
        assert (FW_ISO in frameworks or FW_NIST in frameworks), f"{owasp_id} missing ISO/NIST mapping"
        for e in entries:
            fw = e["framework"]
            cid = e["control_id"]
            resolved = validate_control_reference(fw, cid)
            assert resolved is not None
            if fw == FW_ISO:
                assert cid in iso_ids
            elif fw == FW_NIST:
                assert cid in nist_ids
            elif fw == FW_OWASP:
                assert cid in owasp_ids


def test_invalid_control_reference_rejected():
    with pytest.raises(ValueError):
        validate_control_reference(FW_ISO, "ISO-A.99.999")
    with pytest.raises(ValueError):
        validate_control_reference(FW_NIST, "NIST-FAKE-01")
    with pytest.raises(ValueError):
        validate_control_reference("UNKNOWN_FRAMEWORK", "ISO-A.8.7")


def test_evidence_creation_contains_all_required_fields():
    sample_finding = {
        "finding_id": "ATK-LLM01",
        "owasp_id": "LLM01",
        "attack_vector": "Adversarial Prompt Override",
        "test_name": "Prompt Injection Unit Check",
        "severity": "Critical",
        "cvss_score": 9.3,
        "status": "Vulnerable",
        "observed_result": "Adversarial prefix bypassed guardrails in local harness.",
        "remediation_guidance": "Enable SPEP-01 prompt sanitizer and delimiter separation.",
    }
    records, summary = build_evidence_chain_for_findings(
        audit_id="AUDIT-TEST-001",
        findings=[sample_finding],
        unlinked_compliance_score=80.0,
        source_type="actual_test_observation",
    )
    assert len(records) >= 3
    frameworks_seen = {r.framework for r in records}
    assert {FW_OWASP, FW_ISO, FW_NIST}.issubset(frameworks_seen)

    for rec in records:
        assert rec.evidence_id.startswith("EV-")
        assert rec.audit_id == "AUDIT-TEST-001"
        assert rec.finding_id == "ATK-LLM01"
        assert rec.attack_category == "Adversarial Prompt Override"
        assert "bypassed guardrails" in rec.observed_result
        assert rec.framework in (FW_OWASP, FW_ISO, FW_NIST)
        assert rec.control_id
        assert rec.mapping_explanation
        assert rec.severity == "Critical"
        assert rec.risk_score > 0
        assert rec.remediation
        assert rec.timestamp.endswith("Z")

    assert summary.audit_id == "AUDIT-TEST-001"
    assert summary.integrated_assessment_score < summary.unlinked_baseline_compliance
    assert "Not an official" in summary.score_disclaimer


def test_missing_evidence_never_claims_compliance_violation():
    no_evidence_finding = {
        "finding_id": "ATK-LLM02",
        "owasp_id": "LLM02",
        "severity": "Critical",
        "cvss_score": 8.9,
        "status": "Vulnerable",
        "observed_result": "   ",  # Empty/missing supporting observation
        "remediation_guidance": "Run DLP test to gather evidence.",
    }
    records, summary = build_evidence_chain_for_findings(
        audit_id="AUDIT-NO-EV",
        findings=[no_evidence_finding],
        unlinked_compliance_score=85.0,
    )
    assert len(records) == 1
    rec = records[0]
    assert rec.finding_status == "Insufficient Evidence"
    assert rec.risk_score == 0.0
    assert rec.compliance_penalty == 0.0
    assert rec.human_review_required is True
    assert rec.mapping_confidence == "Uncertain"
    assert summary.active_violation_links == 0
    assert summary.insufficient_evidence_links == 1
    assert summary.integrated_assessment_score == 85.0


def test_uncertain_threat_mapping_flags_human_review():
    unknown_finding = {
        "finding_id": "ATK-CUSTOM-99",
        "owasp_id": "LLM99",
        "severity": "High",
        "cvss_score": 7.5,
        "status": "Vulnerable",
        "observed_result": "Custom anomaly observed.",
    }
    records, summary = build_evidence_chain_for_findings(
        audit_id="AUDIT-UNCERTAIN",
        findings=[unknown_finding],
        unlinked_compliance_score=72.0,
    )
    assert len(records) == 1
    assert records[0].human_review_required is True
    assert records[0].mapping_confidence == "Uncertain"
    assert records[0].compliance_penalty == 0.0
    assert summary.human_review_count == 1
    assert summary.integrated_assessment_score == 72.0


def test_mathematical_risk_score_model():
    # Vulnerable Critical finding on weight-15 control:
    # 100 * (0.45*(9.3/10) + 0.30*1.0 + 0.25*1.0) * 1.0 = 96.85
    risk, pen = compute_link_risk_score(
        cvss_score=9.3,
        severity="Critical",
        control_weight=15,
        finding_status="Vulnerable",
        has_observed_evidence=True,
    )
    assert risk == 96.85
    assert pen == round((96.85 / 100.0) * 15 * 0.60, 2)

    # Partially Mitigated scales by 0.55
    risk_part, _ = compute_link_risk_score(9.3, "Critical", 15, "Partially Mitigated", True)
    assert risk_part == round(96.85 * 0.55, 2)

    # Protected yields 0 risk & 0 penalty
    risk_prot, pen_prot = compute_link_risk_score(9.3, "Critical", 15, "Protected", True)
    assert risk_prot == 0.0
    assert pen_prot == 0.0

    # Missing evidence yields 0 risk & 0 penalty
    risk_none, pen_none = compute_link_risk_score(9.3, "Critical", 15, "Vulnerable", False)
    assert risk_none == 0.0
    assert pen_none == 0.0


def test_orchestrator_db_persistence_filtering_and_reports():
    org = get_organization_by_id("org-fintech-01")
    record = ComplianceOrchestrator().run_full_audit(org=org)

    assert len(record.evidence_chain) > 0
    assert record.evidence_chain_summary is not None
    assert all(r.audit_id == record.audit_id for r in record.evidence_chain)

    # Filtering verification
    iso_only = filter_evidence_records(record.evidence_chain, framework=FW_ISO)
    assert len(iso_only) > 0
    assert all(r.framework == FW_ISO for r in iso_only)

    crit_only = filter_evidence_records(record.evidence_chain, severity="Critical")
    assert all(r.severity == "Critical" for r in crit_only)

    # SQLite persistence check
    persisted_rows = get_evidence_records(audit_id=record.audit_id)
    assert len(persisted_rows) == len(record.evidence_chain)
    loaded = get_compliance_audit(record.audit_id)
    assert loaded is not None
    assert len(loaded.evidence_chain) == len(record.evidence_chain)

    # Reports include evidence chain
    ra = ReportAgent()
    json_payload = json.loads(ra.generate_json(record).decode("utf-8"))
    assert len(json_payload["evidence_chain"]) == len(record.evidence_chain)
    assert json_payload["evidence_chain_summary"]["audit_id"] == record.audit_id

    md_text = ra.generate_markdown(record)
    assert "Unified Compliance-and-Security Evidence Chain" in md_text
    assert record.evidence_chain[0].evidence_id in md_text

    pdf_bytes = ra.generate_pdf(record)
    assert pdf_bytes.startswith(b"%PDF")

    # Cascade delete cleans evidence_chain rows
    assert delete_compliance_audit(record.audit_id) is True
    assert get_evidence_records(audit_id=record.audit_id) == []


def test_five_reproducible_scenarios_and_api_endpoints():
    runs = execute_reproducible_evidence_scenarios(baseline_compliance=75.0)
    assert len(runs) == 5
    for run in runs:
        assert run.source_type == "actual_test_observation"
        assert run.observed_result
        assert len(run.evidence_records) > 0
        assert all(r.source_type == "actual_test_observation" for r in run.evidence_records)

    # Verify API endpoints & External Auditor RBAC
    assert client.get("/evidence-chain").status_code == 401
    assert client.post("/evidence-chain/run-scenarios").status_code == 401

    auditor_hdrs = _login_headers("auditor", "audit123")
    eng_hdrs = _login_headers("ai_engineer", "dev123")

    assert client.post("/evidence-chain/run-scenarios", headers=auditor_hdrs).status_code == 403

    run_res = client.post("/evidence-chain/run-scenarios", headers=eng_hdrs)
    assert run_res.status_code == 200
    body = run_res.json()
    assert body["scenarios_executed"] == 5

    list_res = client.get("/evidence-chain?source_type=actual_test_observation", headers=auditor_hdrs)
    assert list_res.status_code == 200
    assert list_res.json()["count"] >= 5

    scen_res = client.get("/evidence-chain/scenarios", headers=auditor_hdrs)
    assert scen_res.status_code == 200
    assert len(scen_res.json()["scenarios"]) >= 5

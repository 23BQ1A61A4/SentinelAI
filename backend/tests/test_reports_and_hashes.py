"""
SentinelAI - Reporting & Cryptographic Integrity Unit Tests
Verifies PDF generation, Excel workbook generation, Markdown synthesis, and SHA-256 hashes.
"""

import pytest
import hashlib
from backend.app.agents.compliance_orchestrator import ComplianceOrchestrator
from backend.app.agents.report_agent import ReportAgent
from backend.app.services.excel_generator import generate_excel_report
from backend.app.services.hasher import generate_certificate_hash, generate_sha256_hash
from backend.app.data.dummy_organizations import get_organization_by_id

@pytest.fixture(scope="module")
def audit_record():
    orchestrator = ComplianceOrchestrator()
    org = get_organization_by_id("org-fintech-01")
    return orchestrator.run_full_audit(org=org)

def test_sha256_certificate_hasher(audit_record):
    cert = generate_certificate_hash(
        audit_id=audit_record.audit_id,
        org_name=audit_record.organization_name,
        compliance_score=audit_record.overall_compliance_score,
        verdict=audit_record.verdict,
        timestamp=audit_record.timestamp
    )
    assert "certificate_id" in cert
    assert "sha256_hash" in cert
    assert len(cert["sha256_hash"]) == 64  # Valid SHA-256 hex string
    assert cert["verification_status"] == "CRYPTOGRAPHICALLY_VERIFIED"

def test_reportlab_pdf_generation(audit_record):
    report_agent = ReportAgent()
    pdf_bytes = report_agent.generate_pdf(audit_record)
    assert isinstance(pdf_bytes, bytes)
    assert len(pdf_bytes) > 1000
    assert pdf_bytes.startswith(b"%PDF")  # Valid PDF header magic bytes

def test_openpyxl_excel_generation(audit_record):
    excel_bytes = generate_excel_report(audit_record.model_dump())
    assert isinstance(excel_bytes, bytes)
    assert len(excel_bytes) > 500
    # PK zip header for xlsx
    assert excel_bytes.startswith(b"PK") or b"CSV" in excel_bytes

def test_markdown_report_generation(audit_record):
    report_agent = ReportAgent()
    md_content = report_agent.generate_markdown(audit_record)
    assert isinstance(md_content, str)
    assert f"# Executive AI Security & Compliance Audit Report" in md_content
    assert audit_record.organization_name in md_content
    assert "ISO/IEC 27001" in md_content
    assert "OWASP Top 10" in md_content

def test_json_report_generation(audit_record):
    report_agent = ReportAgent()
    json_bytes = report_agent.generate_json(audit_record)
    assert isinstance(json_bytes, bytes)
    assert b"audit_id" in json_bytes
    assert b"controls_assessment" in json_bytes


def test_excel_and_csv_escape_formula_injection_triggers_and_preserve_numbers():
    import csv
    import io
    import openpyxl
    from backend.app.services.excel_generator import _build_csv_fallback, generate_excel_report
    from modules.compliance_policy_management.service import export_dual_annotation_template_csv

    malicious_payload = {
        "audit_id": "=CMD|' /C calc'!A0",
        "organization_name": "+1+1",
        "date_formatted": "-2+3",
        "overall_compliance_score": 88,
        "iso_compliance_score": 85,
        "nist_compliance_score": 91,
        "ai_security_score": 76,
        "overall_risk_score": 32,
        "verdict": "APPROVED WITH REMEDIATION",
        "controls_assessment": [
            {
                "standard": "ISO/IEC 27001:2022",
                "control_id": "A.8.28",
                "title": "  =HYPERLINK(\"http://evil\",\"Click\")",
                "category": "Tech",
                "status": "Compliant",
                "score": 95,
                "gap": "\t=1+1",
                "remediation": "\r@SUM(1,1)",
            }
        ],
        "ai_security_findings": [
            {
                "owasp_id": "LLM01",
                "title": "@IMPORTXML(\"http://evil\")",
                "cwe_id": "CWE-77",
                "severity": "High",
                "cvss_score": 8.5,
                "status": "Vulnerable",
                "judge_verdict": "Flagged",
                "remediation_guidance": "-cmd|' /C calc'!A0",
            }
        ],
        "roadmap": [],
        "evidence_chain": [],
    }

    xlsx_bytes = generate_excel_report(malicious_payload)
    assert xlsx_bytes.startswith(b"PK")
    wb = openpyxl.load_workbook(io.BytesIO(xlsx_bytes))
    assert str(wb["Executive Summary"]["A2"].value).startswith("'+1+1") is False  # Starts with "Organization: +1+1"
    assert wb["Compliance Controls"]["C2"].value == "'  =HYPERLINK(\"http://evil\",\"Click\")"
    assert wb["Compliance Controls"]["G2"].value == "'\t=1+1"
    assert wb["Compliance Controls"]["H2"].value == "'\r@SUM(1,1)"
    assert wb["AI Security Findings"]["B2"].value == "'@IMPORTXML(\"http://evil\")"
    assert wb["AI Security Findings"]["E2"].value == 8.5  # Numeric CVSS preserved as number
    assert wb["AI Security Findings"]["H2"].value == "'-cmd|' /C calc'!A0"

    csv_text = _build_csv_fallback(malicious_payload).decode("utf-8")
    csv_rows = list(csv.reader(io.StringIO(csv_text)))
    ctrl_row = csv_rows[2]
    finding_row = csv_rows[3]
    assert ctrl_row[2].startswith("'  =HYPERLINK")
    assert ctrl_row[5] == "95"
    assert finding_row[2] == "'@IMPORTXML(\"http://evil\")"
    assert finding_row[6] == "'-cmd|' /C calc'!A0"

    tpl_csv = export_dual_annotation_template_csv("=SUM(1,2)").decode("utf-8")
    tpl_rows = list(csv.reader(io.StringIO(tpl_csv)))
    assert tpl_rows[1][0] == "'=SUM(1,2)"
    assert tpl_rows[1][1] == "AC-2"  # Normal identifier preserved untouched

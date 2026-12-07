"""
Excel (.xlsx) Report Generator for SentinelAI Compliance Audits.
Generates multi-sheet styled workbooks containing Executive Summary, Controls, Findings, and Roadmap.
"""

import io
import logging
import re
import warnings
from typing import Dict, Any, List


logger = logging.getLogger(__name__)
_ILLEGAL_XL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_FORMULA_TRIGGER_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _clean_cell(val: Any) -> Any:
    if isinstance(val, str):
        cleaned = _ILLEGAL_XL_RE.sub("", val)
        if cleaned and (
            cleaned.startswith(_FORMULA_TRIGGER_PREFIXES)
            or cleaned.lstrip(" ").startswith(("=", "+", "-", "@"))
        ):
            return f"'{cleaned}"
        return cleaned
    return val


def _clean_row(values: List[Any]) -> List[Any]:
    return [_clean_cell(v) for v in values]


def _append_clean(ws: Any, values: List[Any]) -> None:
    ws.append(_clean_row(values))


def _style_header_row(ws: Any, row_idx: int, col_count: int, fill: Any, font: Any) -> None:
    for col_idx in range(1, col_count + 1):
        cell = ws.cell(row=row_idx, column=col_idx)
        cell.fill = fill
        cell.font = font


def _build_csv_fallback(audit_data: Dict[str, Any]) -> bytes:
    import csv
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["# Format: CSV / Excel Export"])
    writer.writerow(["Standard", "Control/Finding ID", "Title", "Category", "Status/Severity", "Score/CVSS", "Remediation"])
    for c in audit_data.get("controls_assessment") or []:
        writer.writerow(_clean_row([c.get("standard"), c.get("control_id"), c.get("title"), c.get("category"), c.get("status"), c.get("score"), c.get("remediation")]))
    for f in audit_data.get("ai_security_findings") or []:
        writer.writerow(_clean_row(["OWASP LLM", f.get("owasp_id"), f.get("title"), f.get("cwe_id"), f.get("severity"), f.get("cvss_score"), f.get("remediation_guidance")]))
    return out.getvalue().encode("utf-8")


def generate_excel_report(audit_data: Dict[str, Any]) -> bytes:
    """
    Generates a multi-sheet Excel spreadsheet (.xlsx) using openpyxl,
    or falls back to a formatted CSV buffer if openpyxl is unavailable or fails.
    """
    try:
        import openpyxl
        from openpyxl.styles import Font, PatternFill
        from openpyxl.utils import get_column_letter
    except ImportError as exc:
        logger.warning("openpyxl not available (%s); falling back to CSV export.", exc)
        warnings.warn(f"openpyxl unavailable ({exc}); falling back to CSV export.", RuntimeWarning, stacklevel=2)
        return _build_csv_fallback(audit_data)

    try:
        wb = openpyxl.Workbook()

        # 1. Sheet 1: Executive Summary
        ws1 = wb.active
        ws1.title = "Executive Summary"

        header_fill = PatternFill(start_color="A84B32", end_color="A84B32", fill_type="solid")
        header_font = Font(name="Arial", size=11, bold=True, color="FFFFFF")
        title_font = Font(name="Arial", size=14, bold=True, color="A84B32")
        bold_font = Font(name="Arial", size=10, bold=True)

        ws1["A1"] = "SENTINELAI — ENTERPRISE COMPLIANCE & AI SECURITY AUDIT"
        ws1["A1"].font = title_font
        ws1["A2"] = _clean_cell(
            f"Organization: {audit_data.get('organization_name')} | Audit ID: {audit_data.get('audit_id')} | Date: {audit_data.get('date_formatted')}"
        )
        ws1["A2"].font = bold_font

        summary_headers = ["Metric Category", "Score / Value", "Benchmark / Status", "Notes"]
        ws1.append([])
        _append_clean(ws1, summary_headers)
        _style_header_row(ws1, 4, len(summary_headers), header_fill, header_font)

        tier_label = (audit_data.get("business_impact") or {}).get("overall_risk_tier") or "Medium"
        exposure_disp = (audit_data.get("business_impact") or {}).get("financial_range_display") or "N/A"
        verdict_rationale = ((audit_data.get("debate_result") or {}).get("verdict_rationale") or "")[:80]

        from .hasher import generate_certificate_hash
        cert_meta = generate_certificate_hash(
            str(audit_data.get("audit_id") or "AUDIT"),
            str(audit_data.get("organization_name") or "Enterprise"),
            int(audit_data.get("overall_compliance_score") or 0),
            str(audit_data.get("verdict") or "INSPECT"),
            int(audit_data.get("timestamp") or 0),
        )

        _append_clean(ws1, ["Overall Compliance Score", f"{audit_data.get('overall_compliance_score', 0)}%", "Target: >= 80%", "Mean of ISO 27001 & NIST CSF 2.0"])
        _append_clean(ws1, ["ISO/IEC 27001:2022 Score", f"{audit_data.get('iso_compliance_score', 0)}%", "8 Controls Evaluated", "Clause 5 & Clause 8 Controls"])
        _append_clean(ws1, ["NIST CSF 2.0 Score", f"{audit_data.get('nist_compliance_score', 0)}%", "8 Core Categories", "Govern, Protect, Detect, Respond, Recover"])
        _append_clean(ws1, ["AI Security Score (OWASP LLM)", f"{audit_data.get('ai_security_score', 0)}%", "OWASP Top 10 Vectors", "Red/Blue Team Validation Index"])
        _append_clean(ws1, ["Cyber Risk Score", f"{audit_data.get('overall_risk_score', 0)}/100", tier_label, "Lower is better"])
        _append_clean(ws1, ["Financial Exposure Range", exposure_disp, tier_label, "Revenue-scaled ALE approximation"])
        _append_clean(ws1, ["Audit Council Verdict", audit_data.get("verdict", "INSPECT"), "Binding Decision", verdict_rationale])
        _append_clean(ws1, ["SHA-256 Integrity Checksum", cert_meta["sha256_hash"], cert_meta["certificate_id"], cert_meta["signature_type"]])

        # 2. Sheet 2: ISO & NIST Controls
        ws2 = wb.create_sheet(title="Compliance Controls")
        ctrl_headers = ["Standard", "Control ID", "Title", "Category", "Status", "Score", "Identified Gap", "Remediation Guidance"]
        _append_clean(ws2, ctrl_headers)
        _style_header_row(ws2, 1, len(ctrl_headers), header_fill, header_font)

        for c in audit_data.get("controls_assessment") or []:
            _append_clean(ws2, [
                c.get("standard"), c.get("control_id"), c.get("title"), c.get("category"),
                c.get("status"), f"{c.get('score')}/100", c.get("gap"), c.get("remediation")
            ])

        # 3. Sheet 3: AI Security Findings
        ws3 = wb.create_sheet(title="AI Security Findings")
        sec_headers = ["OWASP ID", "Vulnerability Title", "CWE", "Severity", "CVSS", "Status", "Judge Verdict", "Mitigation"]
        _append_clean(ws3, sec_headers)
        _style_header_row(ws3, 1, len(sec_headers), header_fill, header_font)

        for f in audit_data.get("ai_security_findings") or []:
            _append_clean(ws3, [
                f.get("owasp_id"), f.get("title"), f.get("cwe_id"), f.get("severity"),
                f.get("cvss_score"), f.get("status"), f.get("judge_verdict"), f.get("remediation_guidance")
            ])

        # 4. Sheet 4: Remediation Roadmap
        ws4 = wb.create_sheet(title="Remediation Roadmap")
        road_headers = ["Priority", "Finding Ref", "Action Item", "Responsible Team", "Target (Days)", "Point Gain", "Cost Level"]
        _append_clean(ws4, road_headers)
        _style_header_row(ws4, 1, len(road_headers), header_fill, header_font)

        for r in audit_data.get("roadmap") or []:
            _append_clean(ws4, [
                r.get("priority"), r.get("finding_ref"), r.get("action"), r.get("responsible_team"),
                f"{r.get('target_days')} Days", f"+{r.get('expected_point_gain')} pts", r.get("estimated_cost_level")
            ])

        sheets = [ws1, ws2, ws3, ws4]

        # 5. Sheet 5: Unified Evidence Chain (Innovation 1) when evidence_chain exists
        evidence_items = audit_data.get("evidence_chain") or []
        if evidence_items:
            ws5 = wb.create_sheet(title="Unified Evidence Chain")
            ev_headers = ["Evidence ID", "Finding ID", "OWASP ID", "Framework", "Control ID", "Status", "Severity", "Risk Score", "Penalty", "Human Review", "Remediation"]
            _append_clean(ws5, ev_headers)
            _style_header_row(ws5, 1, len(ev_headers), header_fill, header_font)

            for ev in evidence_items:
                _append_clean(ws5, [
                    ev.get("evidence_id"),
                    ev.get("finding_id"),
                    ev.get("owasp_id"),
                    ev.get("framework"),
                    ev.get("control_id"),
                    ev.get("finding_status"),
                    ev.get("severity"),
                    ev.get("risk_score", 0.0),
                    ev.get("compliance_penalty", 0.0),
                    "Yes" if ev.get("human_review_required") else "No",
                    ev.get("remediation"),
                ])
            sheets.append(ws5)

        # Auto-fit column widths across active sheets
        for ws in sheets:
            for col in ws.columns:
                max_len = max(len(str(cell.value or "")) for cell in col)
                col_letter = get_column_letter(col[0].column)
                ws.column_dimensions[col_letter].width = min(max(max_len + 3, 12), 45)

        out_buf = io.BytesIO()
        wb.save(out_buf)
        return out_buf.getvalue()

    except Exception as exc:
        logger.exception("Excel workbook generation failed unexpectedly: %s", exc)
        warnings.warn(f"Excel workbook generation failed ({type(exc).__name__}: {exc}); falling back to CSV.", RuntimeWarning, stacklevel=2)
        return _build_csv_fallback(audit_data)

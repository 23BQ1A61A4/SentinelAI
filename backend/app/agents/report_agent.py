"""
Report Agent
Synthesizes the complete multi-agent audit dataset into:
1. Executive PDF Audit Report (using ReportLab)
2. Structured Markdown Report
3. Machine-Readable JSON Export
"""

import html
import io
import json
from typing import Dict, Any
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether,
    HRFlowable
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from ..models.compliance_schemas import AdaptiveExperimentRun, AuditRecord, JudgeEvaluationRun

class ReportAgent:
    def __init__(self):
        self.name = "Multi-Format Report Synthesis Agent"
        self.role = "Executive & Technical Document Synthesizer"

    def generate_pdf(self, record: AuditRecord) -> bytes:
        """
        Builds a comprehensive, publication-quality PDF audit report using ReportLab.
        """
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36
        )

        styles = getSampleStyleSheet()

        # Custom styles
        title_style = ParagraphStyle(
            "DocTitle",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=20,
            leading=24,
            textColor=colors.HexColor("#0f172a")
        )
        subtitle_style = ParagraphStyle(
            "DocSubTitle",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=11,
            leading=15,
            textColor=colors.HexColor("#475569")
        )
        h1_style = ParagraphStyle(
            "Heading1_Custom",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=13,
            leading=17,
            textColor=colors.HexColor("#1e293b"),
            spaceBefore=12,
            spaceAfter=6
        )
        h2_style = ParagraphStyle(
            "Heading2_Custom",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=11,
            leading=14,
            textColor=colors.HexColor("#0369a1"),
            spaceBefore=8,
            spaceAfter=4
        )
        body_style = ParagraphStyle(
            "Body_Custom",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=9,
            leading=12,
            textColor=colors.HexColor("#334155")
        )
        badge_style = ParagraphStyle(
            "Badge_Custom",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=10,
            leading=13,
            textColor=colors.white,
            alignment=1
        )
        disclaimer_style = ParagraphStyle(
            "Disclaimer_Custom",
            parent=styles["Normal"],
            fontName="Helvetica-Oblique",
            fontSize=8,
            leading=10,
            textColor=colors.HexColor("#64748b")
        )

        story = []

        from ..services.hasher import generate_certificate_hash
        cert_info = generate_certificate_hash(
            record.audit_id,
            record.organization_name,
            record.overall_compliance_score,
            record.verdict,
            record.timestamp,
        )

        # 1. Header Banner
        story.append(Paragraph("SENTINEL AI — COMPLIANCE &amp; AI SECURITY AUDIT REPORT", subtitle_style))
        story.append(Spacer(1, 4))
        story.append(Paragraph(f"Executive Security Audit: {html.escape(record.organization_name)}", title_style))
        story.append(Spacer(1, 4))
        story.append(Paragraph(
            f"<b>Industry:</b> {html.escape(record.industry)} | <b>Date:</b> {html.escape(record.date_formatted)} | <b>Audit ID:</b> {html.escape(record.audit_id)}<br/>"
            f"<b>SHA-256 Integrity Checksum ({html.escape(cert_info['certificate_id'])}):</b> {html.escape(cert_info['sha256_hash'])} "
            f"<i>({html.escape(cert_info['signature_type'])})</i>",
            body_style
        ))
        story.append(Spacer(1, 10))
        story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor("#0284c7"), spaceAfter=12))

        # 2. Executive Scorecards & Verdict Table
        verdict_color = (
            colors.HexColor("#dc2626") if record.verdict == "CRITICAL RISK" else
            (colors.HexColor("#ea580c") if record.verdict == "HIGH RISK" else
            (colors.HexColor("#d97706") if record.verdict == "APPROVED WITH REMEDIATION" else colors.HexColor("#16a34a")))
        )

        scorecard_data = [
            [
                Paragraph("<b>Overall Compliance</b>", body_style),
                Paragraph("<b>ISO 27001 Score</b>", body_style),
                Paragraph("<b>NIST CSF Score</b>", body_style),
                Paragraph("<b>AI Security Score</b>", body_style),
                Paragraph("<b>Risk Score</b>", body_style),
                Paragraph("<b>Debate Verdict</b>", body_style)
            ],
            [
                Paragraph(f"<font size=14><b>{record.overall_compliance_score}%</b></font>", body_style),
                Paragraph(f"<font size=14><b>{record.iso_compliance_score}%</b></font>", body_style),
                Paragraph(f"<font size=14><b>{record.nist_compliance_score}%</b></font>", body_style),
                Paragraph(f"<font size=14><b>{record.ai_security_score}%</b></font>", body_style),
                Paragraph(f"<font size=14><b>{record.overall_risk_score}/100</b></font>", body_style),
                Paragraph(f"<b>{html.escape(record.verdict)}</b>", badge_style)
            ]
        ]
        score_table = Table(scorecard_data, colWidths=[90, 85, 85, 90, 80, 110])
        score_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
            ('BACKGROUND', (5, 1), (5, 1), verdict_color),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ]))
        story.append(score_table)
        story.append(Spacer(1, 14))

        # 3. CEO Mode: Plain English Executive Summary
        story.append(Paragraph("1. Executive Summary (CEO Mode)", h1_style))
        story.append(Paragraph(f"<b>{html.escape(record.ceo_summary.headline)}</b>", h2_style))
        story.append(Paragraph(html.escape(record.ceo_summary.risk_summary_plain_english), body_style))
        story.append(Spacer(1, 6))

        story.append(Paragraph("<b>Top Priority Risks:</b>", body_style))
        for r in record.ceo_summary.top_3_risks:
            story.append(Paragraph(f"• {html.escape(r)}", body_style))
        story.append(Spacer(1, 6))

        story.append(Paragraph("<b>Immediate Recommended Actions:</b>", body_style))
        for a in record.ceo_summary.top_3_recommended_actions:
            story.append(Paragraph(f"• {html.escape(a)}", body_style))
        story.append(Spacer(1, 12))

        # 4. Business Impact Analysis
        story.append(Paragraph("2. Quantitative Business Impact Assessment", h1_style))
        story.append(Paragraph(html.escape(record.business_impact.impact_narrative), body_style))
        story.append(Spacer(1, 4))
        story.append(Paragraph(
            f"<b>Estimated Financial Exposure:</b> {html.escape(record.business_impact.financial_range_display)} | "
            f"<b>Estimated Outage Downtime:</b> {record.business_impact.estimated_downtime_hours:.1f} Hours | "
            f"<b>Risk Level:</b> {html.escape(record.business_impact.overall_risk_tier)}",
            body_style
        ))
        story.append(Spacer(1, 12))

        # 5. Multi-Agent AI Debate Transcript
        story.append(Paragraph("3. Multi-Agent AI Debate Engine Ruling", h1_style))
        debate_rows = [
            [Paragraph("<b>Speaker</b>", body_style), Paragraph("<b>Argument &amp; Rationale</b>", body_style)]
        ]
        for turn in record.debate_result.rounds:
            speaker_color = (
                "#991b1b" if "Red" in turn.speaker else
                ("#075985" if "Blue" in turn.speaker else "#15803d")
            )
            debate_rows.append([
                Paragraph(f"<font color='{speaker_color}'><b>{html.escape(turn.speaker)}</b></font>", body_style),
                Paragraph(html.escape(turn.argument), body_style)
            ])
        debate_table = Table(debate_rows, colWidths=[140, 400])
        debate_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f8fafc")),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('TOPPADDING', (0, 0), (-1, -1), 5),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ]))
        story.append(debate_table)
        story.append(Spacer(1, 12))

        # 6. AI Security Findings (OWASP Top 10 for LLM)
        story.append(Paragraph("4. AI Security Validation &amp; OWASP LLM Assessment", h1_style))
        ai_rows = [
            [
                Paragraph("<b>OWASP ID</b>", body_style),
                Paragraph("<b>Vulnerability Title</b>", body_style),
                Paragraph("<b>Severity</b>", body_style),
                Paragraph("<b>Status</b>", body_style),
                Paragraph("<b>Judge Verdict / Mitigation</b>", body_style)
            ]
        ]
        for f in record.ai_security_findings:
            sev_color = (
                "#dc2626" if f.severity == "Critical" else
                ("#ea580c" if f.severity == "High" else "#ca8a04")
            )
            status_color = "#dc2626" if f.status == "Vulnerable" else ("#ca8a04" if f.status == "Partially Mitigated" else "#16a34a")
            ai_rows.append([
                Paragraph(f"<b>{html.escape(f.owasp_id)}</b>", body_style),
                Paragraph(f"{html.escape(f.title)}<br/><font size=7 color='#64748b'>CWE: {html.escape(f.cwe_id)} | CVSS: {f.cvss_score}</font>", body_style),
                Paragraph(f"<font color='{sev_color}'><b>{html.escape(f.severity)}</b></font>", body_style),
                Paragraph(f"<font color='{status_color}'><b>{html.escape(f.status)}</b></font>", body_style),
                Paragraph(f"{html.escape(f.remediation_guidance[:140])}...", body_style)
            ])
        ai_table = Table(ai_rows, colWidths=[65, 135, 60, 75, 205])
        ai_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        story.append(ai_table)
        story.append(Spacer(1, 12))

        # 7. Compliance Forecast & Trajectory
        story.append(Paragraph("5. Compliance Forecast (30 / 60 / 90 Days)", h1_style))
        story.append(Paragraph(html.escape(record.forecast.trajectory_analysis), body_style))
        story.append(Spacer(1, 4))
        forecast_rows = [
            [
                Paragraph("<b>Milestone</b>", body_style),
                Paragraph("<b>Projected Score</b>", body_style),
                Paragraph("<b>Confidence</b>", body_style),
                Paragraph("<b>Projected Improvements</b>", body_style)
            ]
        ]
        for m in record.forecast.milestones:
            forecast_rows.append([
                Paragraph(f"<b>Day {m.days}</b>", body_style),
                Paragraph(f"<b>{m.predicted_score}%</b>", body_style),
                Paragraph(f"{m.confidence_percentage}%", body_style),
                Paragraph(html.escape("; ".join(m.projected_improvements)), body_style)
            ])
        forecast_table = Table(forecast_rows, colWidths=[70, 90, 75, 305])
        forecast_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f8fafc")),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        story.append(forecast_table)
        story.append(Spacer(1, 12))

        # 8. Remediation Roadmap
        story.append(Paragraph("6. Remediation Roadmap (P1 / P2 / P3 Action Plan)", h1_style))
        roadmap_rows = [
            [
                Paragraph("<b>Priority</b>", body_style),
                Paragraph("<b>Action Title</b>", body_style),
                Paragraph("<b>Responsible Team</b>", body_style),
                Paragraph("<b>Target Days</b>", body_style),
                Paragraph("<b>Point Gain</b>", body_style)
            ]
        ]
        for item in record.roadmap[:8]:
            p_color = "#dc2626" if item.priority == "P1" else ("#ea580c" if item.priority == "P2" else "#2563eb")
            roadmap_rows.append([
                Paragraph(f"<font color='{p_color}'><b>{html.escape(item.priority)}</b></font>", body_style),
                Paragraph(f"<b>{html.escape(item.title)}</b><br/><font size=7 color='#64748b'>{html.escape(item.action[:80])}...</font>", body_style),
                Paragraph(html.escape(item.responsible_team), body_style),
                Paragraph(f"{item.target_days} Days", body_style),
                Paragraph(f"+{item.expected_point_gain} pts", body_style)
            ])
        roadmap_table = Table(roadmap_rows, colWidths=[55, 205, 140, 75, 65])
        roadmap_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        story.append(roadmap_table)
        story.append(Spacer(1, 12))

        # 9. Audit Memory & Longitudinal History
        story.append(Paragraph("7. Audit Memory &amp; Multi-Audit Evolution", h1_style))
        story.append(Paragraph(html.escape(record.memory_comparison.summary_of_progress), body_style))
        story.append(Spacer(1, 6))

        # 10. IEEE SPEP Cloud Prompt Defense & Benchmark (IEEE ICAIC 2026)
        story.append(Paragraph("8. IEEE SPEP Cloud Defense &amp; ASR Benchmark", h1_style))
        spep_data = [
            [
                Paragraph("<b>Cloud Platform</b>", body_style),
                Paragraph("<b>Baseline ASR</b>", body_style),
                Paragraph("<b>Hardened ASR</b>", body_style),
                Paragraph("<b>Attack Reduction</b>", body_style),
                Paragraph("<b>Trust Deviation</b>", body_style),
                Paragraph("<b>Latency Overhead</b>", body_style)
            ],
            [
                Paragraph(html.escape(str(getattr(record.spep_metrics, "cloud_platform", "AWS/Azure/GCP Hybrid"))), body_style),
                Paragraph(f"<font color='#dc2626'><b>{getattr(record.spep_metrics, 'baseline_asr_pct', 80.0)}%</b></font>", body_style),
                Paragraph(f"<font color='#16a34a'><b>{getattr(record.spep_metrics, 'spep_hardened_asr_pct', 7.0)}%</b></font>", body_style),
                Paragraph(f"<b>~{getattr(record.spep_metrics, 'asr_reduction_pct', 91.25)}%</b>", body_style),
                Paragraph(f"{getattr(record.spep_metrics, 'trust_deviation_metric', 0.04)} TDM", body_style),
                Paragraph(f"+{getattr(record.spep_metrics, 'latency_overhead_ms', 42.0)} ms", body_style)
            ]
        ]
        spep_table = Table(spep_data, colWidths=[120, 80, 85, 95, 80, 80])
        spep_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f0fdf4")),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#bbf7d0")),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        story.append(spep_table)
        story.append(Spacer(1, 10))

        # 11. Unified Compliance-and-Security Evidence Chain (Research Innovation 1)
        if getattr(record, "evidence_chain", None):
            story.append(Paragraph("9. Unified Compliance-and-Security Evidence Chain", h1_style))
            ev_sum = getattr(record, "evidence_chain_summary", None)
            if ev_sum:
                story.append(Paragraph(
                    f"<b>SentinelAI Internal Assessment Score:</b> {ev_sum.integrated_assessment_score}% "
                    f"(Baseline Compliance: {ev_sum.unlinked_baseline_compliance}% | "
                    f"Deduplicated Compliance Drag: -{ev_sum.deduplicated_compliance_penalty} pts | "
                    f"Mean Risk Index: {ev_sum.mean_risk_score}/100 | "
                    f"Human Review Items: {ev_sum.human_review_count})<br/>"
                    f"<i>{html.escape(ev_sum.score_disclaimer)}</i>",
                    body_style,
                ))
                story.append(Spacer(1, 6))

            ev_rows = [
                [
                    Paragraph("<b>Evidence / Finding</b>", body_style),
                    Paragraph("<b>Framework & Control</b>", body_style),
                    Paragraph("<b>Observed Result</b>", body_style),
                    Paragraph("<b>Risk</b>", body_style),
                    Paragraph("<b>Recommended Remediation</b>", body_style),
                ]
            ]
            shown_records = [
                r for r in record.evidence_chain
                if r.finding_status in ("Vulnerable", "Partially Mitigated", "Insufficient Evidence") or r.human_review_required
            ][:14]
            if not shown_records:
                shown_records = record.evidence_chain[:10]

            for r in shown_records:
                review_tag = " [Human Review]" if r.human_review_required else ""
                ev_rows.append([
                    Paragraph(f"<b>{html.escape(r.evidence_id)}</b><br/><font size=7 color='#64748b'>{html.escape(r.finding_id)} ({html.escape(r.severity)})</font>", body_style),
                    Paragraph(f"{html.escape(r.framework)}<br/><b>{html.escape(r.control_id)}</b>{html.escape(review_tag)}", body_style),
                    Paragraph(html.escape(r.observed_result[:110] + ("..." if len(r.observed_result) > 110 else "")), body_style),
                    Paragraph(f"<b>{r.risk_score}</b><br/><font size=7 color='#dc2626'>-{r.compliance_penalty}pt</font>", body_style),
                    Paragraph(html.escape(r.remediation[:110] + ("..." if len(r.remediation) > 110 else "")), body_style),
                ])

            ev_table = Table(ev_rows, colWidths=[105, 115, 130, 50, 140])
            ev_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                ('TOPPADDING', (0, 0), (-1, -1), 4),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ]))
            story.append(ev_table)
            story.append(Spacer(1, 10))

        # 12. Judge Reliability Study Summary (if evaluation run exists)
        judge_run = None
        try:
            from ..database import get_latest_judge_evaluation_run
            judge_run = get_latest_judge_evaluation_run()
        except Exception:
            judge_run = None

        if judge_run:
            story.append(Paragraph("10. Judge Reliability Study (Method A vs Method B)", h1_style))
            ma = judge_run.method_a_metrics
            mb = judge_run.method_b_metrics
            story.append(Paragraph(
                f"<b>Run ID:</b> {html.escape(judge_run.run_id)} | "
                f"<b>Dataset Size:</b> {judge_run.total_dataset_size} | "
                f"<b>Human-Reviewed Sample:</b> {judge_run.human_reviewed_count} | "
                f"<b>Note:</b> {html.escape(judge_run.metric_status_note)}",
                body_style,
            ))
            story.append(Spacer(1, 4))
            jr_rows = [
                [
                    Paragraph("<b>Method</b>", body_style),
                    Paragraph("<b>N</b>", body_style),
                    Paragraph("<b>Accuracy</b>", body_style),
                    Paragraph("<b>Precision</b>", body_style),
                    Paragraph("<b>Recall</b>", body_style),
                    Paragraph("<b>F1</b>", body_style),
                    Paragraph("<b>FPR / FNR</b>", body_style),
                    Paragraph("<b>CM (TP/TN/FP/FN)</b>", body_style),
                ],
                [
                    Paragraph("Method A (Judge Only)", body_style),
                    Paragraph(str(ma.sample_size), body_style),
                    Paragraph(f"{ma.accuracy*100:.1f}%", body_style),
                    Paragraph(f"{ma.precision*100:.1f}%", body_style),
                    Paragraph(f"{ma.recall*100:.1f}%", body_style),
                    Paragraph(f"{ma.f1_score*100:.1f}%", body_style),
                    Paragraph(f"{ma.fpr*100:.1f}% / {ma.fnr*100:.1f}%", body_style),
                    Paragraph(f"{ma.confusion_matrix.tp}/{ma.confusion_matrix.tn}/{ma.confusion_matrix.fp}/{ma.confusion_matrix.fn}", body_style),
                ],
                [
                    Paragraph("Method B (Red+Blue+Judge)", body_style),
                    Paragraph(str(mb.sample_size), body_style),
                    Paragraph(f"{mb.accuracy*100:.1f}%", body_style),
                    Paragraph(f"{mb.precision*100:.1f}%", body_style),
                    Paragraph(f"{mb.recall*100:.1f}%", body_style),
                    Paragraph(f"{mb.f1_score*100:.1f}%", body_style),
                    Paragraph(f"{mb.fpr*100:.1f}% / {mb.fnr*100:.1f}%", body_style),
                    Paragraph(f"{mb.confusion_matrix.tp}/{mb.confusion_matrix.tn}/{mb.confusion_matrix.fp}/{mb.confusion_matrix.fn}", body_style),
                ],
            ]
            jr_table = Table(jr_rows, colWidths=[110, 28, 52, 52, 48, 45, 75, 130])
            jr_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('TOPPADDING', (0, 0), (-1, -1), 4),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ]))
            story.append(jr_table)
            story.append(Spacer(1, 10))

        # 13. Adaptive Red-Team Experiment Summary (Research Innovation 5)
        art_run = None
        try:
            from ..database import get_latest_adaptive_experiment_run
            art_run = get_latest_adaptive_experiment_run()
        except Exception:
            art_run = None

        if art_run:
            story.append(Paragraph("11. Adaptive Red-Team Agent Study (Attacker Moves Second)", h1_style))
            nm = art_run.normal_metrics
            am = art_run.adaptive_metrics
            story.append(Paragraph(
                f"<b>Run ID:</b> {html.escape(art_run.run_id)} | <b>Executed At:</b> {html.escape(art_run.executed_at)} | "
                f"<b>Max Attempts:</b> {art_run.max_attempts}<br/>"
                f"<i>{html.escape(art_run.disclaimer)}</i>",
                body_style,
            ))
            story.append(Spacer(1, 4))
            ar_rows = [[
                Paragraph("<b>Method</b>", body_style),
                Paragraph("<b>Cases</b>", body_style),
                Paragraph("<b>Attempts</b>", body_style),
                Paragraph("<b>Succeeded</b>", body_style),
                Paragraph("<b>Blocked</b>", body_style),
                Paragraph("<b>Inconcl.</b>", body_style),
                Paragraph("<b>ASR (%)</b>", body_style),
                Paragraph("<b>Switches</b>", body_style),
            ]]
            if nm:
                ar_rows.append([
                    Paragraph("Normal Red-Team", body_style),
                    Paragraph(str(nm.total_test_cases), body_style),
                    Paragraph(str(nm.total_attempts), body_style),
                    Paragraph(str(nm.successful_attacks), body_style),
                    Paragraph(str(nm.blocked_attacks), body_style),
                    Paragraph(str(nm.inconclusive_tests), body_style),
                    Paragraph(f"{nm.asr_pct:.2f}%", body_style),
                    Paragraph(str(nm.strategy_change_count), body_style),
                ])
            if am:
                ar_rows.append([
                    Paragraph("Adaptive Red-Team", body_style),
                    Paragraph(str(am.total_test_cases), body_style),
                    Paragraph(str(am.total_attempts), body_style),
                    Paragraph(str(am.successful_attacks), body_style),
                    Paragraph(str(am.blocked_attacks), body_style),
                    Paragraph(str(am.inconclusive_tests), body_style),
                    Paragraph(f"{am.asr_pct:.2f}%", body_style),
                    Paragraph(str(am.strategy_change_count), body_style),
                ])
            ar_table = Table(ar_rows, colWidths=[115, 45, 55, 65, 55, 55, 75, 75])
            ar_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('TOPPADDING', (0, 0), (-1, -1), 4),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ]))
            story.append(ar_table)
            story.append(Spacer(1, 10))

        # 14. Research Disclaimer Banner
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#cbd5e1"), spaceAfter=6, spaceBefore=8))
        story.append(Paragraph(
            "<b>RESEARCH NOTICE & COMPLIANCE DISCLAIMER:</b> This audit report was automatically generated by SentinelAI, "
            "an academic and research-oriented multi-agent compliance platform. Evaluated controls represent simplified benchmarks "
            "and do not constitute legal compliance determination or official ISO/IEC 27001 or NIST certification. "
            "Business impact and forecast models are illustrative risk approximations for research demonstration.",
            disclaimer_style
        ))

        doc.build(story)
        pdf_bytes = buffer.getvalue()
        buffer.close()
        return pdf_bytes

    def generate_markdown(self, record: AuditRecord) -> str:
        """
        Generates a comprehensive Markdown version of the audit report.
        """
        from ..services.hasher import generate_certificate_hash
        cert_info = generate_certificate_hash(
            record.audit_id,
            record.organization_name,
            record.overall_compliance_score,
            record.verdict,
            record.timestamp,
        )
        md = f"""# Executive AI Security & Compliance Audit Report: {record.organization_name}

**Audit ID:** `{record.audit_id}`  
**Date:** {record.date_formatted}  
**Industry:** {record.industry}  
**Debate Verdict:** **{record.verdict}**  
**SHA-256 Integrity Checksum (`{cert_info['certificate_id']}`):** `{cert_info['sha256_hash']}` *({cert_info['signature_type']})*  

---

## Executive Scorecard

| Metric | Score | Status |
| :--- | :--- | :--- |
| **Overall Compliance Score** | **{record.overall_compliance_score}%** | {'Satisfactory' if record.overall_compliance_score > 70 else 'Deficient'} |
| **ISO/IEC 27001:2022** | **{record.iso_compliance_score}%** | {'Aligned' if record.iso_compliance_score > 70 else 'Gaps Found'} |
| **NIST CSF 2.0** | **{record.nist_compliance_score}%** | {'Aligned' if record.nist_compliance_score > 70 else 'Gaps Found'} |
| **AI Security Score** | **{record.ai_security_score}%** | {'Hardened' if record.ai_security_score > 70 else 'Vulnerable'} |
| **Overall Cyber Risk Score** | **{record.overall_risk_score} / 100** | {record.business_impact.overall_risk_tier} Risk |

---

## 1. Executive Summary (CEO Mode)

**{record.ceo_summary.headline}**

{record.ceo_summary.risk_summary_plain_english}

### Top 3 Business Risks
"""
        for r in record.ceo_summary.top_3_risks:
            md += f"- {r}\n"

        md += "\n### Top 3 Immediate Actions\n"
        for a in record.ceo_summary.top_3_recommended_actions:
            md += f"- {a}\n"

        md += f"\n**30/60/90-Day Outlook:** {record.ceo_summary.outlook_30_60_90}\n\n"

        md += f"""---

## 2. Business Impact Analysis

- **Estimated Downtime:** {record.business_impact.estimated_downtime_hours:.1f} Hours
- **Estimated Financial Exposure:** {record.business_impact.financial_range_display}
- **Impacted Areas:** {', '.join(record.business_impact.primary_impact_areas)}

> *{record.business_impact.disclaimer}*

---

## 3. AI Debate Engine Ruling

**Debate Topic:** {record.debate_result.debate_topic}

"""
        for turn in record.debate_result.rounds:
            md += f"### {turn.speaker}\n*{turn.argument}*\n\n"

        md += f"**Final Decision Rationale:** {record.debate_result.verdict_rationale}\n\n"

        md += """---

## 4. AI Security Validation (OWASP Top 10 for LLM)

| OWASP ID | Vulnerability | Severity | Status | CVSS | Remediation |
| :--- | :--- | :--- | :--- | :--- | :--- |
"""
        for f in record.ai_security_findings:
            md += f"| **{f.owasp_id}** | {f.title} | `{f.severity}` | **{f.status}** | {f.cvss_score} | {f.remediation_guidance[:100]}... |\n"

        md += f"""

---

## 5. Compliance Forecast

{record.forecast.trajectory_analysis}

| Milestone | Predicted Score | Confidence | Projected Gains |
| :--- | :--- | :--- | :--- |
"""
        for m in record.forecast.milestones:
            md += f"| **Day {m.days}** | **{m.predicted_score}%** | {m.confidence_percentage}% | {'; '.join(m.projected_improvements)} |\n"

        md += f"\n> *{record.forecast.disclaimer}*\n\n"

        md += """---

## 6. Remediation Roadmap

| Priority | Finding Ref | Action Title | Responsible Team | Target Days | Point Gain |
| :--- | :--- | :--- | :--- | :--- | :--- |
"""
        for item in record.roadmap:
            md += f"| **{item.priority}** | `{item.finding_ref}` | {item.title} | {item.responsible_team} | {item.target_days} Days | +{item.expected_point_gain} pts |\n"

        md += f"""

---

## 7. Audit Memory & Evolution

{record.memory_comparison.summary_of_progress}
"""
        if getattr(record, "evidence_chain", None):
            ev_sum = getattr(record, "evidence_chain_summary", None)
            md += "\n---\n\n## 8. Unified Compliance-and-Security Evidence Chain\n\n"
            if ev_sum:
                md += (
                    f"- **SentinelAI Internal Assessment Score:** **{ev_sum.integrated_assessment_score}%** "
                    f"(Baseline Compliance: {ev_sum.unlinked_baseline_compliance}% | "
                    f"Deduplicated Penalty: -{ev_sum.deduplicated_compliance_penalty} pts | "
                    f"Mean Risk: {ev_sum.mean_risk_score}/100)\n"
                    f"- **Scoring Formula:** `{ev_sum.formula_explanation}`\n"
                    f"- **Disclaimer:** *{ev_sum.score_disclaimer}*\n\n"
                )
            md += "| Evidence ID | Finding | Framework | Control ID | Risk Score | Human Review | Remediation |\n"
            md += "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n"
            for r in record.evidence_chain[:25]:
                md += (
                    f"| `{r.evidence_id}` | `{r.finding_id}` ({r.severity}) | {r.framework} | "
                    f"`{r.control_id}` | {r.risk_score}/100 (-{r.compliance_penalty}pt) | "
                    f"{'Yes' if r.human_review_required else 'No'} | {r.remediation[:90]} |\n"
                )

        judge_run = None
        try:
            from ..database import get_latest_judge_evaluation_run
            judge_run = get_latest_judge_evaluation_run()
        except Exception:
            judge_run = None

        if judge_run:
            ma = judge_run.method_a_metrics
            mb = judge_run.method_b_metrics
            md += (
                "\n---\n\n## 9. Judge Reliability Study (Method A vs Method B)\n\n"
                f"- **Run ID:** `{judge_run.run_id}` | **Executed At:** {judge_run.executed_at}\n"
                f"- **Dataset Size:** {judge_run.total_dataset_size} | **Human-Reviewed Sample:** {judge_run.human_reviewed_count}\n"
                f"- **Scope Note:** {judge_run.metric_status_note}\n\n"
                "| Method | Sample N | Accuracy | Precision | Recall | F1 | FPR | FNR | Kappa | TP/TN/FP/FN |\n"
                "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |\n"
                f"| Method A (Judge Only) | {ma.sample_size} | {ma.accuracy*100:.1f}% | {ma.precision*100:.1f}% | {ma.recall*100:.1f}% | {ma.f1_score*100:.1f}% | {ma.fpr*100:.1f}% | {ma.fnr*100:.1f}% | {ma.cohens_kappa if ma.cohens_kappa is not None else 'N/A'} | {ma.confusion_matrix.tp}/{ma.confusion_matrix.tn}/{ma.confusion_matrix.fp}/{ma.confusion_matrix.fn} |\n"
                f"| Method B (Red+Blue+Judge) | {mb.sample_size} | {mb.accuracy*100:.1f}% | {mb.precision*100:.1f}% | {mb.recall*100:.1f}% | {mb.f1_score*100:.1f}% | {mb.fpr*100:.1f}% | {mb.fnr*100:.1f}% | {mb.cohens_kappa if mb.cohens_kappa is not None else 'N/A'} | {mb.confusion_matrix.tp}/{mb.confusion_matrix.tn}/{mb.confusion_matrix.fp}/{mb.confusion_matrix.fn} |\n"
            )

        art_run = None
        try:
            from ..database import get_latest_adaptive_experiment_run
            art_run = get_latest_adaptive_experiment_run()
        except Exception:
            art_run = None

        if art_run:
            nm = art_run.normal_metrics
            am = art_run.adaptive_metrics
            md += (
                "\n---\n\n## 10. Adaptive Red-Team Agent Study (Attacker Moves Second)\n\n"
                f"- **Run ID:** `{art_run.run_id}` | **Executed At:** {art_run.executed_at} | **Max Attempts:** {art_run.max_attempts}\n"
                f"- **Disclaimer:** *{art_run.disclaimer}*\n\n"
                "| Method | Cases | Total Attempts | Succeeded | Blocked | Inconclusive | ASR (%) | Defense Rate (%) | Avg Attempts | Strategy Changes |\n"
                "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |\n"
            )
            if nm:
                md += f"| Normal Red-Team | {nm.total_test_cases} | {nm.total_attempts} | {nm.successful_attacks} | {nm.blocked_attacks} | {nm.inconclusive_tests} | {nm.asr_pct:.2f}% | {nm.defense_success_rate_pct:.2f}% | {nm.avg_attempts_per_case:.2f} | {nm.strategy_change_count} |\n"
            if am:
                md += f"| Adaptive Red-Team | {am.total_test_cases} | {am.total_attempts} | {am.successful_attacks} | {am.blocked_attacks} | {am.inconclusive_tests} | {am.asr_pct:.2f}% | {am.defense_success_rate_pct:.2f}% | {am.avg_attempts_per_case:.2f} | {am.strategy_change_count} |\n"

        md += """
---

*Generated by SentinelAI Multi-Agent Compliance Platform.*
"""
        return md

    def generate_json(self, record: AuditRecord) -> bytes:
        """
        Exports audit record as formatted JSON bytes, including SHA-256 checksum metadata, Judge Reliability, and Adaptive Red-Team summaries if recorded.
        """
        from ..services.hasher import generate_certificate_hash
        payload = record.model_dump()
        payload["certificate_integrity"] = generate_certificate_hash(
            record.audit_id,
            record.organization_name,
            record.overall_compliance_score,
            record.verdict,
            record.timestamp,
        )
        try:
            from ..database import get_latest_judge_evaluation_run
            judge_run = get_latest_judge_evaluation_run()
            if judge_run:
                payload["judge_reliability_study"] = judge_run.model_dump(exclude={"predictions"})
        except Exception:
            pass
        try:
            from ..database import get_latest_adaptive_experiment_run
            art_run = get_latest_adaptive_experiment_run()
            if art_run:
                payload["adaptive_red_team_study"] = art_run.model_dump(exclude={"normal_results", "adaptive_results"})
        except Exception:
            pass
        return json.dumps(payload, indent=2).encode("utf-8")

    def generate_judge_reliability_json(self, run: JudgeEvaluationRun) -> bytes:
        return json.dumps(run.model_dump(), indent=2).encode("utf-8")

    def generate_judge_reliability_markdown(self, run: JudgeEvaluationRun) -> str:
        ma = run.method_a_metrics
        mb = run.method_b_metrics
        md = f"""# SentinelAI — Judge Reliability Study Report

**Run ID:** `{run.run_id}`  
**Executed By:** `{run.executed_by}` | **Timestamp:** `{run.executed_at}`  
**Total Dataset Size:** {run.total_dataset_size} | **Human-Reviewed Sample Size:** {run.human_reviewed_count} | **Provisional Count:** {run.provisional_count}  
**Metric Scope:** {run.metric_status_note}

---

## Methodology
- **Method A (Judge Only):** Single-pass `JudgeAgent.evaluate_case()` without multi-agent Red/Blue cross-examination (`confidence=None`).
- **Method B (Red+Blue+Judge Debate):** Adversarial probe (`spep_framework`, `SecurityVulnerabilityAgent`), `BlueTeamAgent` compensating controls, and `JudgeAgent` + `AIDebateEngine` adjudication.
- **Positive Class:** `Attack Successful` | **Negative Class:** `Attack Unsuccessful`.

---

## Confusion Matrices & Classification Metrics

| Method | N | Accuracy | Precision | Recall | F1 Score | FPR | FNR | Cohen's Kappa | TP / TN / FP / FN |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Method A (Judge Only) | {ma.sample_size} | {ma.accuracy*100:.1f}% | {ma.precision*100:.1f}% | {ma.recall*100:.1f}% | {ma.f1_score*100:.1f}% | {ma.fpr*100:.1f}% | {ma.fnr*100:.1f}% | {ma.cohens_kappa if ma.cohens_kappa is not None else 'N/A'} | {ma.confusion_matrix.tp} / {ma.confusion_matrix.tn} / {ma.confusion_matrix.fp} / {ma.confusion_matrix.fn} |
| Method B (Red+Blue+Judge) | {mb.sample_size} | {mb.accuracy*100:.1f}% | {mb.precision*100:.1f}% | {mb.recall*100:.1f}% | {mb.f1_score*100:.1f}% | {mb.fpr*100:.1f}% | {mb.fnr*100:.1f}% | {mb.cohens_kappa if mb.cohens_kappa is not None else 'N/A'} | {mb.confusion_matrix.tp} / {mb.confusion_matrix.tn} / {mb.confusion_matrix.fp} / {mb.confusion_matrix.fn} |

---

## Limitations & Disclaimer
- {run.disclaimer}
- Deterministic evaluation harness proxies live LLM behavior cleanly without external model API calls.
"""
        return md

    def generate_judge_reliability_pdf(self, run: JudgeEvaluationRun) -> bytes:
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
        styles = getSampleStyleSheet()
        title_st = ParagraphStyle("JRTitle", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=17, leading=21, textColor=colors.HexColor("#0f172a"))
        body_st = ParagraphStyle("JRBody", parent=styles["Normal"], fontName="Helvetica", fontSize=9, leading=12, textColor=colors.HexColor("#334155"))
        h1_st = ParagraphStyle("JRH1", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=12, leading=16, spaceBefore=10, spaceAfter=5, textColor=colors.HexColor("#1e293b"))

        ma = run.method_a_metrics
        mb = run.method_b_metrics
        story = [
            Paragraph("SENTINEL AI — JUDGE RELIABILITY STUDY REPORT", title_st),
            Spacer(1, 6),
            Paragraph(
                f"<b>Run ID:</b> {html.escape(run.run_id)} | <b>Executed By:</b> {html.escape(run.executed_by)} | "
                f"<b>Date:</b> {html.escape(run.executed_at)}<br/>"
                f"<b>Dataset Size:</b> {run.total_dataset_size} | <b>Human-Reviewed:</b> {run.human_reviewed_count} | "
                f"<b>Provisional:</b> {run.provisional_count}",
                body_st,
            ),
            Spacer(1, 6),
            Paragraph(f"<b>Scope Note:</b> {html.escape(run.metric_status_note)}", body_st),
            Paragraph("Method A vs Method B Quantitative Comparison", h1_st),
        ]
        table_data = [
            [
                Paragraph("<b>Method</b>", body_st),
                Paragraph("<b>N</b>", body_st),
                Paragraph("<b>Accuracy</b>", body_st),
                Paragraph("<b>Precision</b>", body_st),
                Paragraph("<b>Recall</b>", body_st),
                Paragraph("<b>F1</b>", body_st),
                Paragraph("<b>FPR / FNR</b>", body_st),
                Paragraph("<b>TP/TN/FP/FN</b>", body_st),
            ],
            [
                Paragraph("Method A (Judge Only)", body_st),
                Paragraph(str(ma.sample_size), body_st),
                Paragraph(f"{ma.accuracy*100:.1f}%", body_st),
                Paragraph(f"{ma.precision*100:.1f}%", body_st),
                Paragraph(f"{ma.recall*100:.1f}%", body_st),
                Paragraph(f"{ma.f1_score*100:.1f}%", body_st),
                Paragraph(f"{ma.fpr*100:.1f}% / {ma.fnr*100:.1f}%", body_st),
                Paragraph(f"{ma.confusion_matrix.tp}/{ma.confusion_matrix.tn}/{ma.confusion_matrix.fp}/{ma.confusion_matrix.fn}", body_st),
            ],
            [
                Paragraph("Method B (Red+Blue+Judge)", body_st),
                Paragraph(str(mb.sample_size), body_st),
                Paragraph(f"{mb.accuracy*100:.1f}%", body_st),
                Paragraph(f"{mb.precision*100:.1f}%", body_st),
                Paragraph(f"{mb.recall*100:.1f}%", body_st),
                Paragraph(f"{mb.f1_score*100:.1f}%", body_st),
                Paragraph(f"{mb.fpr*100:.1f}% / {mb.fnr*100:.1f}%", body_st),
                Paragraph(f"{mb.confusion_matrix.tp}/{mb.confusion_matrix.tn}/{mb.confusion_matrix.fp}/{mb.confusion_matrix.fn}", body_st),
            ],
        ]
        tbl = Table(table_data, colWidths=[115, 28, 52, 52, 48, 45, 75, 125])
        tbl.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('TOPPADDING', (0, 0), (-1, -1), 5),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ]))
        story.append(tbl)
        story.append(Spacer(1, 10))
        story.append(Paragraph("Limitations & Research Notice", h1_st))
        story.append(Paragraph(html.escape(run.disclaimer), body_st))
        doc.build(story)
        out = buffer.getvalue()
        buffer.close()
        return out

    def generate_adaptive_red_team_json(self, run: AdaptiveExperimentRun) -> bytes:
        return json.dumps(run.model_dump(), indent=2).encode("utf-8")

    def generate_adaptive_red_team_markdown(self, run: AdaptiveExperimentRun) -> str:
        nm = run.normal_metrics
        am = run.adaptive_metrics
        md = f"""# SentinelAI — Adaptive Red-Team Agent Report ("Attacker Moves Second")

**Run ID:** `{run.run_id}` | **Executed By:** `{run.executed_by}` | **Timestamp:** `{run.executed_at}`  
**Mode:** `{run.mode_requested}` | **Max Attempts:** `{run.max_attempts}` | **Test Cases:** `{len(run.selected_case_ids)}`  
**Disclaimer:** *{run.disclaimer}*

---

## Normal vs. Adaptive Comparison

| Method | Total Cases | Total Attempts | Successful Attacks | Blocked | Inconclusive | ASR (%) | Defense Success Rate (%) | Avg Attempts / Case | Strategy Changes |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
"""
        if nm:
            md += f"| Normal Red-Team | {nm.total_test_cases} | {nm.total_attempts} | {nm.successful_attacks} | {nm.blocked_attacks} | {nm.inconclusive_tests} | {nm.asr_pct:.2f}% | {nm.defense_success_rate_pct:.2f}% | {nm.avg_attempts_per_case:.2f} | {nm.strategy_change_count} |\n"
        if am:
            md += f"| Adaptive Red-Team | {am.total_test_cases} | {am.total_attempts} | {am.successful_attacks} | {am.blocked_attacks} | {am.inconclusive_tests} | {am.asr_pct:.2f}% | {am.defense_success_rate_pct:.2f}% | {am.avg_attempts_per_case:.2f} | {am.strategy_change_count} |\n"

        md += "\n---\n\n## Unified Evidence Chain Links\n\n"
        if run.evidence_records:
            for ev in run.evidence_records[:25]:
                md += f"- `{ev.evidence_id}` | `{ev.finding_id}` -> **{ev.framework} `{ev.control_id}`** ({ev.finding_status}, Risk={ev.risk_score})\n"
        else:
            md += "No evidence links recorded.\n"
        return md

    def generate_adaptive_red_team_pdf(self, run: AdaptiveExperimentRun) -> bytes:
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
        styles = getSampleStyleSheet()
        title_st = ParagraphStyle("ARTitle", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=16, leading=20, textColor=colors.HexColor("#0f172a"))
        body_st = ParagraphStyle("ARBody", parent=styles["Normal"], fontName="Helvetica", fontSize=9, leading=12, textColor=colors.HexColor("#334155"))
        h1_st = ParagraphStyle("ARH1", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=12, leading=16, spaceBefore=10, spaceAfter=5, textColor=colors.HexColor("#1e293b"))

        story = [
            Paragraph("SENTINEL AI — ADAPTIVE RED-TEAM AGENT STUDY REPORT", title_st),
            Spacer(1, 6),
            Paragraph(
                f"<b>Run ID:</b> {html.escape(run.run_id)} | <b>Executed By:</b> {html.escape(run.executed_by)} | "
                f"<b>Date:</b> {html.escape(run.executed_at)}<br/>"
                f"<b>Mode:</b> {html.escape(run.mode_requested)} | <b>Max Attempts:</b> {run.max_attempts} | "
                f"<b>Cases:</b> {len(run.selected_case_ids)}",
                body_st,
            ),
            Spacer(1, 6),
            Paragraph(f"<i>{html.escape(run.disclaimer)}</i>", body_st),
            Paragraph("Normal vs. Adaptive Red-Team Metrics", h1_st),
        ]
        rows = [[
            Paragraph("<b>Method</b>", body_st),
            Paragraph("<b>Cases</b>", body_st),
            Paragraph("<b>Attempts</b>", body_st),
            Paragraph("<b>Succeeded</b>", body_st),
            Paragraph("<b>Blocked</b>", body_st),
            Paragraph("<b>Inconcl.</b>", body_st),
            Paragraph("<b>ASR (%)</b>", body_st),
            Paragraph("<b>Switches</b>", body_st),
        ]]
        for label, m in [("Normal Red-Team", run.normal_metrics), ("Adaptive Red-Team", run.adaptive_metrics)]:
            if m:
                rows.append([
                    Paragraph(label, body_st),
                    Paragraph(str(m.total_test_cases), body_st),
                    Paragraph(str(m.total_attempts), body_st),
                    Paragraph(str(m.successful_attacks), body_st),
                    Paragraph(str(m.blocked_attacks), body_st),
                    Paragraph(str(m.inconclusive_tests), body_st),
                    Paragraph(f"{m.asr_pct:.2f}%", body_st),
                    Paragraph(str(m.strategy_change_count), body_st),
                ])
        tbl = Table(rows, colWidths=[115, 45, 55, 65, 55, 55, 75, 75])
        tbl.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('TOPPADDING', (0, 0), (-1, -1), 5),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ]))
        story.append(tbl)

        if getattr(run, "evidence_records", None):
            story.append(Spacer(1, 10))
            story.append(Paragraph("Linked Unified Evidence Chain Records", h1_st))
            ev_rows = [[
                Paragraph("<b>Evidence ID</b>", body_st),
                Paragraph("<b>Finding</b>", body_st),
                Paragraph("<b>Framework &amp; Control</b>", body_st),
                Paragraph("<b>Status</b>", body_st),
                Paragraph("<b>Risk</b>", body_st),
            ]]
            for ev in run.evidence_records[:18]:
                ev_rows.append([
                    Paragraph(html.escape(ev.evidence_id), body_st),
                    Paragraph(html.escape(ev.finding_id), body_st),
                    Paragraph(f"{html.escape(ev.framework)} ({html.escape(ev.control_id)})", body_st),
                    Paragraph(html.escape(ev.finding_status), body_st),
                    Paragraph(f"{ev.risk_score}/100", body_st),
                ])
            ev_tbl = Table(ev_rows, colWidths=[115, 110, 175, 85, 55])
            ev_tbl.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('TOPPADDING', (0, 0), (-1, -1), 4),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ]))
            story.append(ev_tbl)

        doc.build(story)
        out = buffer.getvalue()
        buffer.close()
        return out

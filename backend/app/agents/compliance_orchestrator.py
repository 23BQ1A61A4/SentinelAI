"""
SentinelAI Compliance & Security Pipeline Orchestrator
Coordinates 11+ specialized agents into a cohesive, deterministic & LLM-augmented audit pipeline.
"""

import time
import uuid
import os
from typing import Optional, List, Dict, Any

from ..models.compliance_schemas import (
    OrganizationProfile,
    AuditRecord,
    AuditVerdict
)
from ..data.dummy_organizations import get_organization_by_id
from ..database import get_all_compliance_audits, save_compliance_audit

# Import all agents
from .policy_agent import PolicyAgent
from .compliance_agent import ComplianceAgent
from .risk_agent import RiskAgent
from .red_team_agent import RedTeamAgent
from .blue_team_agent import BlueTeamAgent
from .judge_agent import JudgeAgent
from .debate_engine import AIDebateEngine
from .decision_agent import DecisionAgent
from .forecast_agent import ForecastAgent
from .roadmap_agent import RoadmapAgent
from .memory_agent import MemoryAgent
from .ceo_agent import CEOAgent
from .report_agent import ReportAgent
from ..services.evidence_chain_service import build_evidence_chain_for_findings

class ComplianceOrchestrator:
    def __init__(self):
        self.policy_agent = PolicyAgent()
        self.compliance_agent = ComplianceAgent()
        self.risk_agent = RiskAgent()
        self.red_team_agent = RedTeamAgent()
        self.blue_team_agent = BlueTeamAgent()
        self.judge_agent = JudgeAgent()
        self.debate_engine = AIDebateEngine()
        self.decision_agent = DecisionAgent()
        self.forecast_agent = ForecastAgent()
        self.roadmap_agent = RoadmapAgent()
        self.memory_agent = MemoryAgent()
        self.ceo_agent = CEOAgent()
        self.report_agent = ReportAgent()

    def run_full_audit(
        self,
        org: OrganizationProfile,
        api_key: Optional[str] = None,
        user_id: int = 1,
        persist: bool = True,
    ) -> AuditRecord:
        """
        Executes the full 11+ agent audit workflow sequentially, tracking execution timings.
        Set persist=False for read-only/preview computations that must not write DB rows.
        """
        timings: Dict[str, float] = {}
        total_start_time = time.time()
        llm_used = False
        audit_id = f"AUDIT-{uuid.uuid4().hex[:8].upper()}"
        timestamp = int(time.time())
        date_formatted = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(timestamp))

        # 1. Policy Agent
        t0 = time.time()
        policy_res = self.policy_agent.analyze_policies(org)
        timings["Policy Agent"] = round((time.time() - t0) * 1000, 2)

        # 2. Compliance Agent (ISO & NIST)
        t0 = time.time()
        controls_assessment, iso_score, nist_score, overall_compliance = self.compliance_agent.evaluate_compliance(org)
        timings["Compliance Agent"] = round((time.time() - t0) * 1000, 2)

        # 3. Red Team Agent (Simulated Attacks)
        t0 = time.time()
        red_findings = self.red_team_agent.execute_simulated_attacks(org)
        timings["Red Team Agent"] = round((time.time() - t0) * 1000, 2)

        # 4. Blue Team Agent (Defensive Evaluation)
        t0 = time.time()
        defensive_findings = self.blue_team_agent.evaluate_defenses(org, red_findings)
        timings["Blue Team Agent"] = round((time.time() - t0) * 1000, 2)

        # 5. Judge Agent (Adjudication & OWASP LLM Classification)
        t0 = time.time()
        ai_findings, ai_security_score = self.judge_agent.adjudicate_findings(defensive_findings)
        timings["Judge Agent"] = round((time.time() - t0) * 1000, 2)

        # 6. Risk Agent
        t0 = time.time()
        risk_res = self.risk_agent.assess_risk(overall_compliance, controls_assessment, ai_findings)
        overall_risk_score = risk_res["overall_risk_score"]
        timings["Risk Agent"] = round((time.time() - t0) * 1000, 2)

        # Optional live Gemini prompt callback shared across Debate Engine and Executive Summary
        active_api_key = (api_key or os.getenv("GEMINI_API_KEY", "")).strip()
        llm_state = {"used": False}

        def _gemini_prompt_callback(prompt_text: str) -> Optional[str]:
            if not active_api_key:
                return None
            from google import genai
            client = genai.Client(api_key=active_api_key)
            resp = client.models.generate_content(
                model=os.getenv("GEMINI_MODEL", "gemini-2.5-flash"),
                contents=prompt_text,
            )
            txt = getattr(resp, "text", None)
            if txt and txt.strip():
                llm_state["used"] = True
                return txt.strip()
            return None

        # 7. AI Debate Engine
        t0 = time.time()
        debate_result = self.debate_engine.conduct_debate(
            org=org,
            overall_compliance_score=overall_compliance,
            ai_security_score=ai_security_score,
            controls=controls_assessment,
            ai_findings=ai_findings,
            gemini_reasoning_prompt_func=_gemini_prompt_callback if active_api_key else None,
            policy_analysis=policy_res,
        )
        timings["AI Debate Engine"] = round((time.time() - t0) * 1000, 2)

        # 8. Decision Agent
        t0 = time.time()
        decision_res = self.decision_agent.issue_decision(
            debate_result=debate_result,
            overall_compliance=overall_compliance,
            ai_security=ai_security_score
        )
        verdict: AuditVerdict = decision_res["verdict"]
        timings["Decision Agent"] = round((time.time() - t0) * 1000, 2)

        # 9. Roadmap Agent
        t0 = time.time()
        roadmap = self.roadmap_agent.build_roadmap(controls_assessment, ai_findings)
        timings["Roadmap Agent"] = round((time.time() - t0) * 1000, 2)

        # 10. Forecast Agent (30/60/90 Days)
        t0 = time.time()
        forecast = self.forecast_agent.generate_forecast(
            current_overall_score=overall_compliance,
            roadmap=roadmap,
            ai_findings=ai_findings
        )
        timings["Forecast Agent"] = round((time.time() - t0) * 1000, 2)

        # 11. Memory Agent (Retrieve past audits from database)
        t0 = time.time()
        past_audits = get_all_compliance_audits()
        memory_comparison = self.memory_agent.compare_with_history(
            current_org_id=org.id,
            current_overall_score=overall_compliance,
            current_security_score=ai_security_score,
            current_risk_score=overall_risk_score,
            current_findings=ai_findings,
            past_audits=past_audits
        )
        timings["Memory Agent"] = round((time.time() - t0) * 1000, 2)

        # 12. CEO & Business Impact Agent
        t0 = time.time()
        ceo_summary, business_impact = self.ceo_agent.generate_executive_insights(
            org=org,
            overall_compliance_score=overall_compliance,
            ai_security_score=ai_security_score,
            verdict=verdict,
            controls=controls_assessment,
            ai_findings=ai_findings,
            policy_analysis=policy_res,
        )
        timings["CEO & Business Impact Agent"] = round((time.time() - t0) * 1000, 2)

        # Standard canonical keys for automated integration tests
        timings["policy_analysis"] = timings.get("Policy Agent", 0.0)
        timings["compliance_evaluation"] = timings.get("Compliance Agent", 0.0)
        timings["red_team_attacks"] = timings.get("Red Team Agent", 0.0)
        timings["judge_adjudication"] = timings.get("Judge Agent", 0.0)
        timings["total_pipeline"] = round((time.time() - total_start_time) * 1000, 2)

        # Optional Gemini Enhancement (Only if API key is provided and valid)
        if active_api_key:
            try:
                exec_prompt = (
                    f"You are the Lead Cybersecurity Auditor for SentinelAI. Summarize the following audit findings concisely in 2 short bullet points without inventing metrics or control IDs: "
                    f"Organization: {org.name}, Verdict: {verdict}, Overall Compliance: {overall_compliance}%, "
                    f"AI Security Score: {ai_security_score}%, Policy Gaps: {len(policy_res.get('policy_gaps', []))}, Key Risks: {', '.join(ceo_summary.top_3_risks)}."
                )
                gemini_text = _gemini_prompt_callback(exec_prompt)
                if gemini_text:
                    ceo_summary.risk_summary_plain_english = (
                        f"{ceo_summary.risk_summary_plain_english}\n\n"
                        f"[Gemini AI Executive Synthesis]\n{gemini_text}"
                    )
            except Exception:
                # Gracefully fallback to deterministic output without failing the audit
                pass
        llm_used = llm_state["used"]

        # Calculate IEEE SPEP Defense Metrics dynamically based on active controls
        controls_dict = org.existing_controls
        active_spep = []
        if controls_dict.get("has_prompt_firewall", False):
            active_spep.append("SPEP-01: Contextual Sanitization Filter (ISF)")
        if controls_dict.get("has_ai_dev_security_policy", False):
            active_spep.append("SPEP-02: Instruction-Data Dual-Channel Separation (RCS)")
        if controls_dict.get("has_ai_governance_board", False):
            active_spep.append("SPEP-03: Multi-Agent Quorum Consensus (MAC)")
        if controls_dict.get("has_output_dlp", False):
            active_spep.append("SPEP-04: Cloud API Output Confinement (CAR)")
        if controls_dict.get("has_human_in_the_loop_for_tools", False):
            active_spep.append("SPEP-05: Execution Confirmation & Step-Up Gate (ECF)")

        # Dynamic ASR reduction calculation (IEEE Paper Fig 11)
        base_asr = 80.0
        pattern_mitigation_weight = len(active_spep) * 14.6  # Up to ~73% drop when all 5 active
        spep_asr = max(6.0, round(base_asr - pattern_mitigation_weight, 1))
        asr_reduction = round(((base_asr - spep_asr) / base_asr) * 100, 2)
        tdm_val = round(max(0.02, 0.42 - (len(active_spep) * 0.08)), 2)

        from ..models.compliance_schemas import SPEPDefenseMetrics
        spep_metrics = SPEPDefenseMetrics(
            cloud_platform=getattr(org, "cloud_provider", "AWS / Azure / GCP Hybrid"),
            baseline_asr_pct=base_asr,
            spep_hardened_asr_pct=spep_asr,
            asr_reduction_pct=asr_reduction,
            trust_deviation_metric=tdm_val,
            average_cosine_trigger_score=0.88 if len(active_spep) > 0 else 0.24,
            latency_overhead_ms=42.0 if len(active_spep) > 0 else 0.0,
            dual_channel_schema_enforced=controls_dict.get("has_ai_dev_security_policy", False),
            output_confinement_pass_rate=100.0 if controls_dict.get("has_output_dlp", False) else 45.0,
            execution_confirmation_active=controls_dict.get("has_human_in_the_loop_for_tools", False),
            active_patterns=active_spep if active_spep else ["None active (Operating in Vulnerable Baseline Mode)"]
        )

        # Unified Compliance-and-Security Evidence Chain (Research Innovation 1)
        t_ev = time.time()
        evidence_records, evidence_summary = build_evidence_chain_for_findings(
            audit_id=audit_id,
            findings=ai_findings,
            unlinked_compliance_score=overall_compliance,
            source_type="audit_simulation",
        )
        timings["Unified Evidence Chain Engine"] = round((time.time() - t_ev) * 1000, 2)

        record = AuditRecord(
            audit_id=audit_id,
            organization_id=org.id,
            organization_name=org.name,
            industry=org.industry,
            timestamp=timestamp,
            date_formatted=date_formatted,
            iso_compliance_score=iso_score,
            nist_compliance_score=nist_score,
            overall_compliance_score=overall_compliance,
            ai_security_score=ai_security_score,
            overall_risk_score=overall_risk_score,
            verdict=verdict,
            controls_assessment=controls_assessment,
            ai_security_findings=ai_findings,
            debate_result=debate_result,
            forecast=forecast,
            roadmap=roadmap,
            memory_comparison=memory_comparison,
            spep_metrics=spep_metrics,
            business_impact=business_impact,
            ceo_summary=ceo_summary,
            evidence_chain=evidence_records,
            evidence_chain_summary=evidence_summary,
            llm_reasoning_used=llm_used,
            agent_execution_times=timings
        )

        # Save to SQLite database only when persistence is requested
        if persist:
            save_compliance_audit(record, user_id=user_id)

        return record

    def get_agent_health_snapshot(self, audit_timings: Optional[Dict[str, float]] = None) -> List[Dict[str, Any]]:
        """
        Inspects actual initialized orchestrator agent instances and combines
        readiness status with real observed execution timings (ms) from an audit.
        """
        timings = audit_timings or {}
        specs = [
            ("Policy Agent", self.policy_agent, "analyze_policies", "Maps organizational information security charters", "Policy Agent"),
            ("Compliance Agent", self.compliance_agent, "evaluate_compliance", "Evaluates ISO/IEC 27001 & NIST CSF 2.0 controls", "Compliance Agent"),
            ("Red Team Agent", self.red_team_agent, "execute_simulated_attacks", "Simulates OWASP Top 10 for LLM attack vectors", "Red Team Agent"),
            ("Blue Team Agent", self.blue_team_agent, "evaluate_defenses", "Evaluates WAF, DLP, RBAC, and compensating guards", "Blue Team Agent"),
            ("Judge Agent", self.judge_agent, "adjudicate_findings", "Adjudicates exploitability & computes CVSS/security scores", "Judge Agent"),
            ("Risk Agent", self.risk_agent, "assess_risk", "Quantifies Cyber Risk Index (0-100)", "Risk Agent"),
            ("AI Debate Engine", self.debate_engine, "conduct_debate", "Coordinates multi-turn Red vs Blue vs Judge deliberation", "AI Debate Engine"),
            ("Decision Agent", self.decision_agent, "issue_decision", "Issues formal compliance verdict & clearance mandate", "Decision Agent"),
            ("Roadmap Agent", self.roadmap_agent, "build_roadmap", "Builds P1/P2/P3 prioritized remediation plan", "Roadmap Agent"),
            ("Forecast Agent", self.forecast_agent, "generate_forecast", "Models 30/60/90-day compliance score trajectories", "Forecast Agent"),
            ("Memory Agent", self.memory_agent, "compare_with_history", "Tracks longitudinal score deltas in SQLite history", "Memory Agent"),
            ("CEO & Impact Agent", self.ceo_agent, "generate_executive_insights", "Synthesizes executive summaries & financial exposure", "CEO & Business Impact Agent"),
            ("Report Agent", self.report_agent, "generate_pdf", "Compiles ReportLab PDF, Excel (.xlsx), Markdown & JSON", None),
        ]
        snapshot: List[Dict[str, Any]] = []
        for display_name, instance, method_name, desc, timing_key in specs:
            healthy = instance is not None and callable(getattr(instance, method_name, None))
            observed_ms = timings.get(timing_key) if timing_key else None
            snapshot.append({
                "name": display_name,
                "healthy": healthy,
                "status": "Initialized" if healthy else "Unavailable",
                "description": desc,
                "last_execution_ms": round(float(observed_ms), 2) if observed_ms is not None else None,
            })
        return snapshot

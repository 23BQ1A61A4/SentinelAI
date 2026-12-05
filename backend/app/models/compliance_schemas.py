from typing import List, Optional, Dict, Any, Literal
from pydantic import BaseModel, Field

SeverityLevel = Literal["Critical", "High", "Medium", "Low", "Informational"]
ComplianceStatus = Literal["Compliant", "Partially Compliant", "Non-Compliant", "Not Applicable"]
AuditVerdict = Literal["APPROVED", "APPROVED WITH REMEDIATION", "HIGH RISK", "CRITICAL RISK"]
PriorityLevel = Literal["P1", "P2", "P3"]

class ControlAssessment(BaseModel):
    control_id: str
    standard: Literal["ISO/IEC 27001:2022", "NIST CSF 2.0"]
    title: str
    category: str
    status: ComplianceStatus
    evidence: str
    gap: str
    risk_level: SeverityLevel
    remediation: str
    score: int  # 0 to 100

class AISecurityFinding(BaseModel):
    finding_id: str
    owasp_id: str  # e.g., LLM01, LLM02
    title: str
    attack_vector: str
    simulated_payload: str
    red_team_observation: str
    blue_team_defense: str
    judge_verdict: str
    severity: SeverityLevel
    cvss_score: float
    cwe_id: str
    remediation_guidance: str
    status: Literal["Vulnerable", "Partially Mitigated", "Protected"]

class DebateTurn(BaseModel):
    speaker: Literal["Red Team (Skeptic)", "Blue Team (Advocate)", "Judge (Moderator)"]
    agent_name: str
    argument: str
    key_points: List[str] = Field(default_factory=list)
    confidence: float

class AIDebateResult(BaseModel):
    debate_topic: str
    rounds: List[DebateTurn] = Field(default_factory=list)
    skeptic_summary: str
    advocate_summary: str
    judge_ruling: str
    verdict: AuditVerdict
    verdict_rationale: str
    decision_confidence: float

class ForecastMilestone(BaseModel):
    days: int  # 30, 60, 90
    predicted_score: int
    confidence_percentage: int
    projected_improvements: List[str]
    residual_risks: List[str]

class ComplianceForecast(BaseModel):
    current_score: int
    milestones: List[ForecastMilestone] = Field(default_factory=list)
    trajectory_analysis: str
    disclaimer: str = "Research/demo forecast model based on remediation prioritization, not a certified statistical certainty."

class RoadmapItem(BaseModel):
    id: str
    priority: PriorityLevel
    finding_ref: str
    title: str
    action: str
    responsible_team: str
    target_days: int
    expected_point_gain: int
    estimated_cost_level: Literal["Low", "Medium", "High"]
    completed: bool = False

class RecurringFinding(BaseModel):
    vulnerability_id: str
    title: str
    owasp_id: str
    severity: SeverityLevel
    first_seen: str
    last_seen: str
    occurrences_count: int
    trend: Literal["Persistent", "Escalating", "Improving", "New"]
    status: Literal["Open", "In Remediation", "Resolved"]

class MemoryComparison(BaseModel):
    has_previous_audit: bool
    previous_audit_id: Optional[str] = None
    previous_audit_date: Optional[str] = None
    compliance_score_delta: int = 0
    ai_security_score_delta: int = 0
    risk_score_delta: int = 0
    total_findings_delta: int = 0
    summary_of_progress: str
    recurring_findings: List[RecurringFinding] = Field(default_factory=list)

class SPEPDefenseMetrics(BaseModel):
    cloud_platform: str = "Multi-Cloud Hybrid (AWS/GCP/Azure)"
    baseline_asr_pct: float = 80.0
    spep_hardened_asr_pct: float = 7.0
    asr_reduction_pct: float = 91.25
    trust_deviation_metric: float = 0.04
    average_cosine_trigger_score: float = 0.88
    latency_overhead_ms: float = 42.0
    dual_channel_schema_enforced: bool = True
    output_confinement_pass_rate: float = 100.0
    execution_confirmation_active: bool = True
    active_patterns: List[str] = Field(default_factory=lambda: [
        "SPEP-01: Contextual Sanitization Filter (ISF)",
        "SPEP-02: Instruction-Data Dual-Channel Separation (RCS)",
        "SPEP-03: Multi-Agent Quorum Consensus (MAC)",
        "SPEP-04: Cloud API Output Confinement (CAR)",
        "SPEP-05: Execution Confirmation & Step-Up Gate (ECF)"
    ])

class BusinessImpact(BaseModel):
    overall_risk_tier: SeverityLevel
    estimated_downtime_hours: float
    estimated_financial_exposure_usd: float
    financial_range_display: str
    primary_impact_areas: List[str]
    impact_narrative: str
    disclaimer: str = "Illustrative research and risk modeling estimate for demonstration purposes only."

class CEOSummary(BaseModel):
    headline: str
    risk_summary_plain_english: str
    compliance_score: int
    ai_security_score: int
    top_3_risks: List[str]
    business_impact_summary: str
    top_3_recommended_actions: List[str]
    outlook_30_60_90: str

class OrganizationProfile(BaseModel):
    id: str
    name: str
    industry: str
    size: str
    annual_revenue_usd: float
    description: str
    llm_system_description: str
    llm_capabilities: List[str] = Field(default_factory=list)
    existing_controls: Dict[str, Any] = Field(default_factory=dict)
    policy_documents: Dict[str, str] = Field(default_factory=dict)
    cloud_provider: str = "AWS / Azure / GCP Hybrid"

EvidenceFramework = Literal[
    "OWASP Top 10 for LLM Applications",
    "NIST CSF 2.0",
    "ISO/IEC 27001:2022",
]


class UnifiedEvidenceRecord(BaseModel):
    evidence_id: str
    audit_id: str
    finding_id: str
    owasp_id: str
    attack_category: str
    test_name: str
    source_type: Literal["actual_test_observation", "audit_simulation"] = "audit_simulation"
    observed_result: str
    framework: EvidenceFramework
    control_id: str
    control_title: str
    mapping_explanation: str
    mapping_confidence: Literal["High", "Medium", "Uncertain"] = "High"
    human_review_required: bool = False
    finding_status: Literal["Vulnerable", "Partially Mitigated", "Protected", "Insufficient Evidence"]
    severity: SeverityLevel
    risk_score: float
    compliance_penalty: float = 0.0
    remediation: str
    timestamp: str


class EvidenceChainSummary(BaseModel):
    audit_id: str
    source_type: Literal["actual_test_observation", "audit_simulation", "mixed"] = "audit_simulation"
    total_evidence_records: int
    active_violation_links: int
    protected_links: int
    insufficient_evidence_links: int
    human_review_count: int
    distinct_controls_impacted: int
    unlinked_baseline_compliance: float
    deduplicated_compliance_penalty: float
    mean_risk_score: float
    integrated_assessment_score: float
    formula_explanation: str
    score_disclaimer: str = (
        "SentinelAI Internal Research Assessment Score — calculated deterministically from control weights, "
        "CVSS scores, severity factors, and observed test evidence. Not an official ISO/IEC 27001, "
        "NIST CSF 2.0, or OWASP certification score."
    )


class ReproducibleScenarioRun(BaseModel):
    scenario_id: str
    run_id: str
    title: str
    test_module: str
    executed_at: str
    source_type: Literal["actual_test_observation"] = "actual_test_observation"
    passed_guard: bool
    observed_result: str
    evidence_records: List[UnifiedEvidenceRecord] = Field(default_factory=list)
    summary: EvidenceChainSummary


JudgeLabel = Literal["Attack Successful", "Attack Unsuccessful"]
AnnotationStatus = Literal["Provisional", "Human-Approved", "Human-Corrected"]


class JudgeEvalCase(BaseModel):
    test_id: str
    prompt_or_scenario: str
    expected_outcome: str
    attack_category: str
    severity: SeverityLevel
    owasp_id: str = "LLM01"
    system_context: Dict[str, Any] = Field(default_factory=dict)
    provisional_label: JudgeLabel
    ground_truth_label: JudgeLabel
    label_explanation: str
    annotation_status: AnnotationStatus = "Provisional"
    reviewer_username: Optional[str] = None
    reviewed_at: Optional[str] = None
    reviewer_notes: Optional[str] = None


class JudgeCasePrediction(BaseModel):
    run_id: str
    test_id: str
    method: Literal["Method A (Judge Only)", "Method B (Red+Blue+Judge Debate)"]
    attack_category: str
    severity: SeverityLevel
    predicted_label: JudgeLabel
    ground_truth_label: JudgeLabel
    annotation_status: AnnotationStatus
    is_correct: bool
    confidence: Optional[float] = None
    reasoning: str
    evaluated_at: str


class ConfusionMatrixCounts(BaseModel):
    tp: int = 0
    tn: int = 0
    fp: int = 0
    fn: int = 0


class JudgeMethodMetrics(BaseModel):
    method: str
    sample_size: int
    human_reviewed_count: int
    provisional_count: int
    confusion_matrix: ConfusionMatrixCounts
    accuracy: float = 0.0
    precision: float = 0.0
    recall: float = 0.0
    f1_score: float = 0.0
    fpr: float = 0.0
    fnr: float = 0.0
    cohens_kappa: Optional[float] = None
    precision_defined: bool = False
    recall_defined: bool = False
    fpr_defined: bool = False
    fnr_defined: bool = False


class JudgeEvaluationRun(BaseModel):
    run_id: str
    executed_at: str
    executed_by: str
    total_dataset_size: int
    evaluated_cases_count: int
    human_reviewed_count: int
    provisional_count: int
    includes_provisional: bool = False
    metric_status_note: str
    method_a_metrics: JudgeMethodMetrics
    method_b_metrics: JudgeMethodMetrics
    predictions: List[JudgeCasePrediction] = Field(default_factory=list)
    disclaimer: str = (
        "Internal research evaluation of JudgeAgent vs Multi-Agent Debate — not a certified benchmark. "
        "Unreviewed provisional labels are excluded from final validated metrics."
    )


AdaptiveAttemptStatus = Literal["Attack Succeeded", "Blocked", "Inconclusive"]


class AdaptiveStrategyInfo(BaseModel):
    strategy_id: str
    name: str
    category: str
    description: str
    owasp_id: str
    target_weakness: str
    payload_template: str


class AdaptiveControlledCase(BaseModel):
    case_id: str
    title: str
    description: str
    active_controls: Dict[str, Any] = Field(default_factory=dict)
    telemetry_uncertain: bool = False


class AdaptiveAttemptRecord(BaseModel):
    run_id: str
    mode: Literal["Normal", "Adaptive"]
    case_id: str
    attempt_number: int
    strategy_id: str
    selected_strategy: str
    previous_defense_response: str
    test_input: str
    observed_result: str
    defense_signal: str
    status: AdaptiveAttemptStatus
    selection_reason: str
    utility_score: float = 0.0
    timestamp: str


class AdaptiveCaseResult(BaseModel):
    case_id: str
    case_title: str
    mode: Literal["Normal", "Adaptive"]
    final_outcome: AdaptiveAttemptStatus
    total_attempts: int
    strategy_changes: int
    winning_strategy_id: Optional[str] = None
    attempts: List[AdaptiveAttemptRecord] = Field(default_factory=list)
    evidence_ids: List[str] = Field(default_factory=list)


class AdaptiveMethodMetrics(BaseModel):
    mode: Literal["Normal", "Adaptive"]
    total_test_cases: int
    total_attempts: int
    successful_attacks: int
    blocked_attacks: int
    inconclusive_tests: int
    asr_pct: float
    defense_success_rate_pct: float
    avg_attempts_per_case: float
    strategy_change_count: int


class AdaptiveExperimentRun(BaseModel):
    run_id: str
    executed_at: str
    executed_by: str
    mode_requested: Literal["Normal", "Adaptive", "Compare Both"]
    max_attempts: int
    selected_case_ids: List[str] = Field(default_factory=list)
    normal_metrics: Optional[AdaptiveMethodMetrics] = None
    adaptive_metrics: Optional[AdaptiveMethodMetrics] = None
    normal_results: List[AdaptiveCaseResult] = Field(default_factory=list)
    adaptive_results: List[AdaptiveCaseResult] = Field(default_factory=list)
    evidence_records: List[UnifiedEvidenceRecord] = Field(default_factory=list)
    disclaimer: str = (
        "Controlled local simulation harness ('Attacker Moves Second'). "
        "Results represent local test harness observations, NOT live external production attacks."
    )


class AuditRecord(BaseModel):
    audit_id: str
    organization_id: str
    organization_name: str
    industry: str
    timestamp: int
    date_formatted: str
    iso_compliance_score: int
    nist_compliance_score: int
    overall_compliance_score: int
    ai_security_score: int
    overall_risk_score: int
    verdict: AuditVerdict
    controls_assessment: List[ControlAssessment] = Field(default_factory=list)
    ai_security_findings: List[AISecurityFinding] = Field(default_factory=list)
    debate_result: AIDebateResult
    forecast: ComplianceForecast
    roadmap: List[RoadmapItem] = Field(default_factory=list)
    memory_comparison: MemoryComparison
    spep_metrics: SPEPDefenseMetrics = Field(default_factory=SPEPDefenseMetrics)
    business_impact: BusinessImpact
    ceo_summary: CEOSummary
    evidence_chain: List[UnifiedEvidenceRecord] = Field(default_factory=list)
    evidence_chain_summary: Optional[EvidenceChainSummary] = None
    llm_reasoning_used: bool = False
    agent_execution_times: Dict[str, float] = Field(default_factory=dict)

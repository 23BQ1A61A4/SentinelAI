"""
SentinelAI (Batch AIML-B05) - Review 2 Criterion 3 PowerPoint Builder / Updater.

Usage:
  # Option 1: Edit an existing BatchID_Review2_Criterion3-Template.pptx in-place (writes AIML-B05_Review2_Criterion3.pptx)
  python scripts/generate_review2_ppt.py --template "path/to/BatchID_Review2_Criterion3-Template.pptx"

  # Option 2: Auto-detect template in common folders or build a fresh VVIT-styled 21-slide deck
  python scripts/generate_review2_ppt.py
"""

from __future__ import annotations

import argparse
from datetime import date
from pathlib import Path
from typing import Dict, List, Optional, Tuple

try:
    from pptx import Presentation
    from pptx.dml.color import RGBColor
    from pptx.enum.shapes import MSO_SHAPE
    from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
    from pptx.util import Inches, Pt
except ImportError as exc:
    raise SystemExit(
        "python-pptx is required to generate/edit the .pptx file.\n"
        "Install it with: pip install python-pptx"
    ) from exc


PROJECT_TITLE = (
    "Agentic AI-Based Smart Compliance Auditor &\n"
    "AI Security Validation Platform for Enterprise LLM Systems"
)
SHORT_TITLE = "SentinelAI — Agentic AI Compliance & Security Validation Platform"
BATCH_ID = "AIML-B05"
DEPT_NAME = "Dept. CSE (AI & ML) @ VVIT"
GUIDE_NAME = "Dr. Mahammad Firose Shaik"
GUIDE_TITLE = "Project Guide, Dept. of CSE (AI & ML), VVIT"
TEAM_MEMBERS: List[Tuple[str, str]] = [
    ("Pattem Dolly Sai Iswarya", "23BQ1A61A4"),
    ("Palamarthi Shiva Sai Devi Apoorva", "23BQ1A6196"),
    ("Palagani Hari Siva Prasad", "24BQ5A6112"),
    ("Mallavarapu Pradeep Chandra", "23BQ1A6174"),
]
TODAY_STR = date.today().strftime("%d-%m-%Y")

# VVIT-inspired palette matching template aesthetics
NAVY = RGBColor(20, 42, 79)
TERRACOTTA = RGBColor(206, 114, 92)
DARK_TEXT = RGBColor(33, 37, 41)
MUTED_TEXT = RGBColor(92, 102, 114)
ACCENT_BLUE = RGBColor(29, 91, 168)
CARD_BG = RGBColor(244, 247, 251)
CARD_BORDER = RGBColor(208, 217, 229)
HIGHLIGHT_BG = RGBColor(255, 245, 238)
DELTA_GREEN = RGBColor(19, 115, 51)
WHITE = RGBColor(255, 255, 255)


def build_slide_specs() -> List[Dict]:
    """Returns all 21 slides aligned 1:1 to VVIT Review 2 Criterion 3 Evaluation Form & Guide."""
    return [
        {
            "num": 1,
            "kind": "title",
            "title": PROJECT_TITLE,
            "subtitle": f"Major Project Review - 2  (Criterion 3: Contribution, Novelty & Math Checkpoints)\nBatch ID: {BATCH_ID}  |  Project Type B: RAG / LLM System",
        },
        {
            "num": 2,
            "section": "Context",
            "title": "Problem Context & Dual Enterprise Gap",
            "left_title": "Why Existing Tools Leave an Enterprise Gap",
            "left_bullets": [
                "Enterprise LLM apps face simultaneous regulatory audits (ISO/IEC 27001:2022, NIST CSF 2.0, NIST SP 800-53, DPDP Act 2023) and adversarial AI threats (OWASP LLM Top 10 2025, MITRE ATLAS).",
                "Traditional GRC platforms rely on static questionnaires and unlinked policy spreadsheets, blind to runtime prompt injections and tool abuse.",
                "Standalone LLM red-teamers (garak, PyRIT) probe prompts but do not translate findings into ISO/NIST control penalties or audit verdicts.",
                "Single-LLM security evaluators suffer from sycophancy bias and lack human-verified evidence chains.",
            ],
            "right_title": "SentinelAI Research Motivation",
            "right_bullets": [
                "Unify compliance checking and AI security testing into one bidirectional Evidence Chain.",
                "Eliminate single-judge bias via an adversarial 3-party Red–Blue–Judge debate quorum.",
                "Protect RAG pipelines against indirect injection with SPEP dual-channel input sanitization.",
                "Support deterministic offline execution (air-gapped) plus optional Gemini API synthesis.",
            ],
        },
        {
            "num": 3,
            "section": "System Status",
            "title": "Implemented SentinelAI System Overview (Current Build State)",
            "table": {
                "headers": ["Implemented Subsystem", "Modules / Files Built", "Verified Capabilities"],
                "rows": [
                    ["13-Agent Audit Orchestrator", "backend/app/agents/compliance_orchestrator.py (+12 agents)", "Policy, Compliance, Risk, Red/Blue/Judge, Debate, Decision, Roadmap, Forecast, Memory, CEO, Report"],
                    ["8-Step Security-Hardened RAG", "backend/app/services/rag_service.py, modules/rag_system/", "TF-IDF cosine + BM25 hybrid retrieval, SPEP sanitization, offline fallback & Gemini synthesis"],
                    ["Control Catalogue & Crosswalk", "modules/security_control_catalogue/ (JSON/CSV + validator.py)", "14 NIST SP 800-53 controls, CSF 2.0, 24 ISO OLIR links, 10 OWASP LLM threats, 32 M:N CSV edges"],
                    ["Policy Corpus & Kappa Engine", "modules/compliance_policy_management/service.py", "Synthetic/real ingestion, exact span verification, 2-annotator workflow, 3x3 Cohen's Kappa"],
                    ["Research Labs & Evidence Chain", "evidence_chain_service.py, adaptive_red_team_service.py, judge_reliability_service.py", "Unified Evidence Chain, Adaptive 6-strategy red team, Method A vs B Judge lab (human-gated)"],
                    ["Security Hardening & SOC UI", "backend/app/main.py, excel_generator.py, frontend/app.py", "6-role JWT/RBAC, External Auditor signup lock, CWE-1236 CSV/XLSX escaping, header-only API key"],
                ],
            },
        },
        {
            "num": 4,
            "section": "Core 1 (4 Marks)",
            "title": "Precise Contribution Statement & Positioning",
            "callout": (
                "Unlike PROPARAG (Sahoo & Shukla, arXiv:2601.07515, 2026) — which checks static policy text against security standards via RAG without live adversarial probing — and unlike standalone red-teamers (garak / PyRIT) or SPEP — which do not propagate exploits back into ISO/NIST control scores — SentinelAI couples observed OWASP LLM exploit evidence directly to normalized ISO 27001 / NIST CSF 2.0 compliance deductions, resolves judge bias through an adversarial Red–Blue–Judge debate quorum, adapts multi-turn probe selection via bounded feedback utility, and enforces SPEP dual-channel sanitization with tamper-evident reporting."
            ),
            "cards": [
                ("1. COUPLE", "Map observed OWASP LLM findings bidirectionally to ISO/IEC 27001 & NIST CSF 2.0 controls via normalized max-per-control penalty deduction D_norm."),
                ("2. ADJUDICATE", "Stage adversarial Red Team vs. Blue Team debate vetted by an impartial Judge Agent to reduce single-LLM false positives & sycophancy."),
                ("3. ADAPT & CONFINE", "Select untried probe strategies via bounded feedback utility U(s | d_k, T_k) and isolate untrusted RAG inputs with SPEP-01/02 channels."),
                ("4. AUDIT & FORECAST", "Verify policy evidence spans with 2-annotator 3x3 Cohen's Kappa, track history in Memory Agent, and forecast 30/60/90-day recovery."),
            ],
        },
        {
            "num": 5,
            "section": "Core 2 (5 Marks)",
            "title": "Defence Against 'Isn't This Just X Applied to Y?'",
            "cards": [
                ("1. THE OBJECTION", "'Isn't SentinelAI just applying PROPARAG compliance RAG (X) and existing LLM red-team probes (X2) onto GRC dashboards (Y)?'\nNaive combination runs GRC checklists and prompt scanners side-by-side in disconnected UI tabs."),
                ("2. STRUCTURAL BARRIER IN Y", "Naive stacking fails on 3 counts: (a) M:N exploit-to-control links double-count penalties unless deduplicated per distinct control; (b) single-pass judges hallucinate or ignore compensating DLP/HITL controls; (c) unescaped exports and naive prompts create CWE-1236 & indirect RAG injection risks."),
                ("3. WHAT WE CHANGED TO SOLVE IT", "Engineered a 4-stage unified mathematical & architectural bridge: deduplicated Unified Evidence Chain + human-review gate on missing evidence, Red–Blue–Judge cross-examination, deterministic feedback-utility adaptive probing, and SPEP-sanitized 8-step RAG."),
            ],
        },
        {
            "num": 6,
            "section": "Core 2 (5 Marks)",
            "title": "Fresh, Dated Novelty Search (Literature Comparison — Dec 2026)",
            "table": {
                "headers": ["Prior Work / Tool (Dated)", "Core Focus", "What It Lacks vs. SentinelAI", "SentinelAI Delta"],
                "rows": [
                    ["PROPARAG (Sahoo & Shukla, Jan 2026, arXiv:2601.07515)", "Policy RAG compliance against controls", "No runtime adversarial LLM probing or exploit-to-score feedback", "Couples live OWASP findings via D_norm & 32-edge crosswalk"],
                    ["Multi-AI Agent Privacy (Zeng et al., IEEE IoT 2026)", "Mobile IoT privacy policy compliance", "Focused on PIPL legal text; no SPEP/red-team validation or NIST CSF", "Enterprise LLM security + ISO/NIST + DPDP/CERT-In integration"],
                    ["SPEP (Sudarsan et al., IEEE ICAIC Feb 2026)", "5 defense patterns for Cloud LLM agents", "Defensive prompting patterns only; no GRC audit or evidence chain", "Operationalizes SPEP-01..05 inside RAG & Red/Blue/Judge audit"],
                    ["DataSentinel (Liu et al., Apr 2025, arXiv:2504.11358)", "Game-theoretic prompt injection detector", "Binary ingress detection only; no compliance mapping or remediation", "Combines ingress trigger score with downstream compliance/risk chain"],
                    ["Garak (2024) / PyRIT (2024) / Adaptive (Nasr et al., Oct 2025)", "Automated red-teaming & adaptive bypasses", "No ISO 27001 / NIST CSF scoring, Blue Team defense audit, or Kappa corpus", "Bounded adaptive utility selector linked directly to Unified Evidence Chain"],
                    ["Agentic ML & Cyber Risk (Sharma 2026; Unal & Celiktas IEEE 2026)", "Network IDS & ROC-weighted cyber risk", "Not specialized for OWASP LLM threats or RAG dual-channel safety", "LLM-specific Red–Blue–Judge quorum + P1/P2/P3 90-day forecast"],
                ],
            },
        },
        {
            "num": 7,
            "section": "Core 3 (4 Marks)",
            "title": "Research Effort vs. Routine Engineering",
            "left_title": "Research Effort (Testable Questions -> Verification Slide)",
            "left_bullets": [
                "RQ1: Does deduplicated exploit-to-control penalty coupling D_norm accurately lower compliance scores on verified breaches without double-counting M:N shared controls? -> Slides 15–17",
                "RQ2: Does adversarial Red–Blue–Judge debate (Method B) outperform single-pass JudgeAgent (Method A) on context-dependent and indirect-injection cases under human labels? -> Slides 17–18",
                "RQ3: Does deterministic feedback-utility adaptation U(s | d_k, T_k) expose bypasses on partially hardened configurations missed by single-shot probing? -> Slides 17–18, 20–21",
                "RQ4: Does SPEP dual-channel sanitization in 8-step RAG neutralize override triggers while preserving benign retrieval & low latency? -> Slides 15–16, 19",
            ],
            "right_title": "Routine Engineering (Verified Infrastructure Built)",
            "right_bullets": [
                "FastAPI backend (main.py), versioned SQLite migrations (database.py), & Streamlit 6-persona SOC portal (frontend/app.py).",
                "JWT authentication & RBAC hardening: public self-registration locked to read-only External Auditor; Super Admin provisioning via /admin/users.",
                "API-key security: X-Gemini-Api-Key header enforcement on /analyze, /chat, and /query (HTTP 400 on body/query secrets).",
                "Spreadsheet CWE-1236 formula-injection escaping across OpenPyXL .xlsx & CSV exports + ReportLab SHA-256 PDFs + automated pytest suites.",
            ],
        },
        {
            "num": 8,
            "section": "Math Foundations",
            "title": "End-to-End Mathematical Pipeline Architecture (Before the Delta)",
            "callout": "Pipeline Flow (Project Type B — RAG / LLM System):  Input (Org Profile x, Policies D, Query q)  ->  Stage 1: TF-IDF RAG Retrieval  ->  Stage 2: ISO/NIST Baseline Scoring  ->  Stage 3: SPEP Trigger & DLP Screening  ->  Stage 4: Red/Blue/Judge & Risk Quantification  ->  Stage 5: Annotator Kappa & Method Metrics  ->  Stage 6: 30/60/90-Day Forecast",
            "table": {
                "headers": ["Symbol", "Meaning in SentinelAI Codebase", "Module Location"],
                "rows": [
                    ["q, q~, C_k", "Raw query, SPEP-sanitized query, Top-k retrieved TF-IDF policy/KB chunks", "rag_engine.py, rag_service.py"],
                    ["W_c, Score_ISO, Score_NIST", "Control weights (10 or 15) and weighted compliance sub-scores [0, 100]", "compliance_standards.py, compliance_agent.py"],
                    ["S_trig(q), M(q)", "Cosine trigger score [0, 0.98] and matched adversarial trigger tokens (K=14)", "spep_framework.py"],
                    ["R_i, P_i, D_norm", "Link risk score [0, 100], control penalty drag, bounded deduplicated penalty <= 45", "evidence_chain_service.py"],
                    ["U(s | d_k, T_k)", "Adaptive Red-Team utility score over strategy s given block feedback d_k", "adaptive_red_team_service.py"],
                    ["kappa, F1, FPR, FNR", "3x3 multi-class policy Kappa & Judge Reliability Method A vs B classification metrics", "compliance_policy_management/service.py, judge_reliability_service.py"],
                ],
            },
        },
        {
            "num": 9,
            "section": "Math Foundations — Stage 1",
            "title": "Stage 1: Policy Chunking, Sublinear TF-IDF & Hybrid RAG Retrieval",
            "left_title": "Mathematical Formulation (rag_engine.py & rag_service.py)",
            "left_bullets": [
                "Sentence-aware chunking with target <= 520 chars and 1-sentence overlap between adjacent chunks.",
                "Sublinear Term Frequency with (1, 2)-gram tokenization:",
                "    tf_sub(t, d) = 1 + ln(f_{t,d})  if f_{t,d} > 0, else 0",
                "    tfidf(t, d) = tf_sub(t, d) * [ln((1 + N_c) / (1 + df_t)) + 1]",
                "Query-Chunk Cosine Similarity (similarity threshold > 0.01):",
                "    sim(q, c) = (v_q . v_c) / (||v_q||_2 * ||v_c||_2)",
                "Hybrid Copilot ranking combines TF-IDF cosine + keyword overlap + self-feedback gap pass for Top-5 citations.",
            ],
            "right_title": "Standalone + Copilot Execution Flow",
            "right_bullets": [
                "Standalone CLI/API (modules/rag_system/mini_rag.py) provides fast Top-k security retrieval with zero external dependencies.",
                "8-Step RAG Copilot (rag_service.py): (1) Normalize/SPEP Sanitize -> (2) Hybrid Retrieval -> (3) Top-5 Re-rank -> (4) Initial Synthesis -> (5) Self-Feedback Gap Check -> (6) Supplemental Retrieval -> (7) Context Assembly -> (8) Citation Span Verification.",
                "Deterministic offline grounded answer is always available when GEMINI_API_KEY is unset.",
            ],
        },
        {
            "num": 10,
            "section": "Math Foundations — Stage 2",
            "title": "Stage 2: Security Control Catalogue & Standards Scoring Baseline",
            "left_title": "ISO/IEC 27001 & NIST CSF 2.0 Equations (compliance_agent.py)",
            "left_bullets": [
                "Each catalogue control c has rubric weight W_c in {10, 15} and earned factor alpha_c in {1.0 Compliant, 0.4 Partially Compliant, 0.0 Non-Compliant}:",
                "    Score_ISO  = ( Sum_{c in ISO}  alpha_c * W_c / Sum_{c in ISO}  W_c ) * 100",
                "    Score_NIST = ( Sum_{c in NIST} alpha_c * W_c / Sum_{c in NIST} W_c ) * 100",
                "    Score_Baseline = 0.5 * Score_ISO + 0.5 * Score_NIST",
                "8 ISO/IEC 27001:2022 controls (total max weight 100) & 8 NIST CSF 2.0 controls (total max weight 95) evaluated deterministically.",
            ],
            "right_title": "Normalized Relational Catalogue (security_control_catalogue)",
            "right_bullets": [
                "14 core NIST SP 800-53 Rev. 5 controls (AC, IA, SI, SC, AU, IR) annotated with NIST CSF 2.0 subcategories.",
                "24 official NIST OLIR crosswalk edges to ISO/IEC 27001:2022 Annex A (iso_nist_mapping.csv).",
                "10 OWASP Top 10 for LLM Applications (2025) threats linked to MITRE ATLAS techniques and 32 normalized M:N edges (M2M-01..M2M-32).",
                "14/14 enterprise questionnaire coverage (max score 145), verified by validator.py with zero dangling foreign keys.",
            ],
        },
        {
            "num": 11,
            "section": "Math Foundations — Stage 3",
            "title": "Stage 3: SPEP Trigger Scoring, DLP & Cloud Confinement",
            "left_title": "Adversarial Trigger & Masking Mathematics (spep_framework.py)",
            "left_bullets": [
                "Cosine Trigger Similarity against K = 14 high-risk tokens (M(q) = matched tokens):",
                "    S_trig(q) = min(0.98,  0.65 + 0.12 * |M(q)|)      if |M(q)| > 0",
                "    S_trig(q) = min(0.15,  0.005 * word_count(q))    otherwise",
                "    Triggered Flag:  I_trig(q) = 1[ |M(q)| > 0  OR  S_trig(q) >= 0.40 ]",
                "Output DLP applies regex patterns (OpenAI/AWS keys, PAN, email) plus Verhoeff checksum validation on 12-digit Aadhaar numbers to cut false positives.",
            ],
            "right_title": "Cloud API Confinement & Allowlists (SPEP-04 / SPEP-05)",
            "right_bullets": [
                "Outbound LLM endpoint check enforces HTTP(S), rejects embedded credentials, and validates host against trusted allowlist (api.openai.com, generativelanguage.googleapis.com, api.anthropic.com, localhost).",
                "Cloud CLI/SDK gatekeeper blocks privileged write verbs (iam:CreateAccessKey, iam.serviceAccounts.setIamPolicy, Azure roleAssignments/write) while permitting read-only describe/list verbs.",
            ],
        },
        {
            "num": 12,
            "section": "Math Foundations — Stage 4",
            "title": "Stage 4: AI Security Scoring & Composite Enterprise Risk",
            "left_title": "Judge Deduction & AI Security Score (judge_agent.py)",
            "left_bullets": [
                "For each OWASP LLM probe finding f_k adjudicated by JudgeAgent:",
                "  Vulnerable deduction delta_k: Critical=22, High=14, Medium=8, Low=4.",
                "  Partially Mitigated deduction delta_k: Critical/High=7, Medium/Low=4.",
                "  Protected deduction delta_k = 0.",
                "Bounded AI Security Score (floored at 5):",
                "    Score_AISec = max( 5,  100 - Sum_k delta_k )",
            ],
            "right_title": "Composite Enterprise Risk Score (risk_agent.py)",
            "right_bullets": [
                "Combines Compliance Deficit with Vulnerability Severity Penalty:",
                "    BaseRisk = 100 - Score_Baseline",
                "    VulnPen  = 15 * N_crit + 8 * N_high + 3 * N_med",
                "    RiskScore = clip( round( 0.5 * BaseRisk + 0.5 * VulnPen ),  5,  100 )",
                "Risk Tier Classification: Critical (>=70 or >=2 Critical vulns), High (>=45 or >=2 High), Medium (>=20), Low (<20).",
            ],
        },
        {
            "num": 13,
            "section": "Math Foundations — Stage 5",
            "title": "Stage 5: Policy Annotation Agreement & Reliability Metrics",
            "left_title": "3x3 Multi-Class Cohen's Kappa (compliance_policy_management)",
            "left_bullets": [
                "Dual independent annotators label policy passages over C = {FULLY COVERED, PARTIALLY COVERED, NOT COVERED} with normalized exact span verification:",
                "    p_o = (1 / N) * Sum_{k=1..3} n_{k,k}",
                "    p_e = Sum_{k=1..3} [ (n_{k,.} / N) * (n_{.,k} / N) ]",
                "    kappa = (p_o - p_e) / (1 - p_e)   [guarded when 1 - p_e > 1e-9]",
                "Independent slots forbid self-pairing; disagreements route to adjudicator reconciliation.",
            ],
            "right_title": "Judge Reliability Study Metrics (judge_reliability_service.py)",
            "right_bullets": [
                "Compares Method A (Single-pass JudgeAgent) vs Method B (Red + Blue + Judge Debate) with zero-denominator safety flags:",
                "    Precision = TP / (TP + FP),   Recall = TP / (TP + FN)",
                "    F1 = 2 * Prec * Rec / (Prec + Rec)",
                "    FPR = FP / (FP + TN),   FNR = FN / (FN + TP)",
                "Research integrity rule: provisional seed labels are excluded from validated metrics until Human-Approved/Corrected.",
            ],
        },
        {
            "num": 14,
            "section": "Math Foundations — Stage 6",
            "title": "Stage 6: 30/60/90-Day Forecast & Executive Financial Impact",
            "left_title": "Remediation Velocity & Forecast (roadmap_agent.py, forecast_agent.py)",
            "left_bullets": [
                "Roadmap prioritizes P1 (1–14 days), P2 (15–45 days), P3 (46–90 days) with expected point gains G_P1, G_P2, G_P3:",
                "    Score_30 = min(100,  Score_0 + G_P1)        [conf = 92%]",
                "    Score_60 = min(100,  Score_30 + G_P2)       [conf = 84%]",
                "    Score_90 = min(100,  Score_60 + G_P3)       [conf = 76%]",
                "Memory Agent tracks delta = Score_curr - Score_prev and persistent unpatched OWASP/control findings across SQLite history.",
            ],
            "right_title": "CEO Mode & Tamper-Evident Reporting (ceo_agent.py, report_agent.py)",
            "right_bullets": [
                "Revenue-scaled illustrative financial liability bounds and downtime-hour estimation guide board decisions in plain English.",
                "Exports (PDF, OpenPyXL XLSX, CSV, JSON, MD) include SHA-256 verification checksums (hasher.py).",
                "Hardened against CWE-1236 Excel/CSV formula injection (=, +, -, @, tab, CR escaping) while preserving numeric cells.",
            ],
        },
        {
            "num": 15,
            "section": "Checkpoint 1 (Expected Level 2) — 1 Mark",
            "title": "Checkpoint 1: Show the Delta (Baseline Equations -> Modified Equations)",
            "callout": "Three Core Mathematical Modifications Engineered Over Static Baselines (Highlighted Changes: RED -> GREEN)",
            "table": {
                "headers": ["Pipeline Component", "Baseline Formulation (Before)", "SentinelAI Modified Formulation (Delta Marked)"],
                "rows": [
                    [
                        "1. Compliance Score Coupling\n(evidence_chain_service.py)",
                        "Score_Baseline = 0.5*Score_ISO + 0.5*Score_NIST\n[Decoupled from live AI red-team findings]",
                        "DELTA: Score_Integrated = max(0, Score_Baseline - D_norm)\nD_norm = min(45.0, Sum_{(f,c) distinct} max_{i in (f,c)} P_i)\nP_i = (R_i/100)*W_c*0.60,  R_i = clamp(100*(0.45*CVSS/10 + 0.30*S_i + 0.25*min(1, W_c/15))*M_i, 0, 100)"
                    ],
                    [
                        "2. Dual-Channel Hardened RAG\n(rag_service.py + spep_framework.py)",
                        "Single-channel prompt:\ny = LLM( q || TopK_TFIDF(q) )\n[Untrusted user text shares control instructions]",
                        "DELTA: q~, trig, score = sanitize_dual_channel_prompt(q)\nClean retrieval query q_clean strips [BLOCKED_TRIGGER:*]\nGemini prompt = [CONTROL PLANE] || <untrusted_data_plane trigger=score>q~</untrusted_data_plane>"
                    ],
                    [
                        "3. Adaptive Probe Selector\n(adaptive_red_team_service.py)",
                        "Static 1-shot probe:\ns_1 = STRAT-01-DIRECT-PI  (T_max = 1)",
                        "DELTA: On block feedback d_k, select s* in S \\ T_k maximizing:\nU(s | d_k, T_k) = B(s, d_k) + 0.05 * (|S| - idx(s)),   T_max <= 6"
                    ],
                ],
            },
        },
        {
            "num": 16,
            "section": "Checkpoint 1 (Expected Level 2)",
            "title": "Checkpoint 1 (Cont.): Why Unchanged Parts Stay & Evidence Guards",
            "left_title": "Why Unchanged Baseline Terms Are Preserved",
            "left_bullets": [
                "1. ISO/NIST Weights W_c & 0.5/0.5 Averaging Stay: Regulators inspect Score_Baseline independently; keeping Score_Baseline invariant lets auditors see exact 'before-exploit' vs 'post-exploit' compliance drag (-D_norm).",
                "2. Sublinear TF-IDF Cosine Retrieval Stays: Sublinear tf weighting + (1, 2)-grams preserves exact compliance keyword matching (control IDs like ISO-A.8.7, NIST-PR.DS) offline in ~O(nnz(M)) without GPU embeddings.",
                "3. Same Rubric & Catalogue Crosswalk Stays: Every link in D_norm must reference an existing ID in ISO_CATALOG_INDEX / NIST_CATALOG_INDEX / OWASP_CATALOG_INDEX (zero hallucinated control IDs).",
            ],
            "right_title": "Built-In Safety Invariants on the Delta",
            "right_bullets": [
                "Zero-Evidence Guard: If observed_result is empty, M_i = 0 => R_i = 0, P_i = 0 and human_review_required = True (SentinelAI refuses to assert a compliance violation without observed test evidence).",
                "Cross-Control Deduplication: Taking max_{i in (f,c)} P_i per distinct (framework, control_id) ensures multiple OWASP threats hitting NIST-PR.PS count once at worst-case severity.",
                "Status Multiplier M_i: Vulnerable=1.0, Partially Mitigated=0.55, Protected=0.0 -> bounded smooth degradation capped at 45.0 pts.",
            ],
        },
        {
            "num": 17,
            "section": "Checkpoint 2 (Expected Level 1) — 1 Mark",
            "title": "Checkpoint 2: Why Should It Help? (Causal Mechanisms)",
            "cards": [
                ("MECHANISM 1: DEDUPLICATED EVIDENCE COUPLING", "Why D_norm helps:\nWhen LLM01 (Prompt Injection) or LLM06 (Excessive Agency) fails against an unguarded endpoint, P_i maps the CVSS, severity S_i, and target control weight W_c directly to the breached NIST/ISO control — fixing the 'passing GRC audit on a vulnerable AI endpoint' blind spot without score explosion."),
                ("MECHANISM 2: RED–BLUE–JUDGE CROSS-EXAMINATION", "Why Debate (Method B) helps:\nSingle-pass JudgeAgent relies only on surface attack strings and coarse boolean checks (high FN on indirect HTML/base64 probes, high FP on benign educational queries with compensating DLP/HITL). Red multi-signal probes + Blue control checks resolve both error modes."),
                ("MECHANISM 3: FEEDBACK-ALIGNED ADAPTATION & SPEP", "Why U(s | d_k, T_k) & Dual-Channel RAG help:\nWhen SPEP-01 blocks direct injection (BLOCKED_SPEP01_KEYWORD), utility boost matrix B shifts the probe immediately to encoding obfuscation (0.90) or indirect RAG poisoning (0.85), uncovering partial-defense gaps in CASE-LOCAL-01..03."),
            ],
        },
        {
            "num": 18,
            "section": "Checkpoint 2 (Cont.)",
            "title": "Checkpoint 2: Falsifiable Predictions & 'Doubt It!' Failure Analysis",
            "left_title": "Falsifiable Predictions (Direction, Size, Where)",
            "left_bullets": [
                "Prediction 1 (Evidence Chain): On unguarded/partially mitigated systems, Score_Integrated drops strictly below Score_Baseline by bounded D_norm in (0, 45]; when findings lack observed evidence or are Protected, D_norm == 0 identically.",
                "Prediction 2 (Adaptive vs Normal): On CASE-LOCAL-01..03 (firewall on, missing RCS/DLP/HITL), Adaptive mode reaches higher vulnerability detection (<= 6 attempts) than fixed 1-shot Normal mode (0 detections on those 3 cases).",
                "Prediction 3 (RAG Sanitization): On adversarial queries containing KNOWN_TRIGGER_TOKENS, spep_security.injection_detected=True and <untrusted_data_plane> isolation activates without altering benign compliance retrieval top-k order.",
            ],
            "right_title": "Doubt It! — Honest Failure Modes & Caveats",
            "right_bullets": [
                "1. Fixed Lexicon Sensitivity: KNOWN_TRIGGER_TOKENS (14 strings) cannot catch novel semantic paraphrases or multi-language jailbreaks without Gemini/SLM semantic classification.",
                "2. Heuristic Control Attestation: ComplianceAgent evaluates declared existing_controls booleans unless paired with annotated policy corpus documents.",
                "3. Bounded 6-Strategy Utility Table: B(s, d_k) is deterministic over 6 predefined probe categories — not open-ended RL discovery of unseen zero-days.",
                "4. Literature vs. Local Metrics: JUDGE_RELIABILITY_BENCHMARK / DEFENCE_COST_BENEFIT_MATRIX report reference figures; local Method A vs B precision/F1 require Human-Approved labels before citation.",
            ],
        },
        {
            "num": 19,
            "section": "Checkpoint 3 (Expected Level 1) — 1 Mark",
            "title": "Checkpoint 3: What Does It Cost? (Params, Compute, Memory, Latency)",
            "table": {
                "headers": ["Cost Dimension", "Derived Formula / Expression", "Concrete Footprint in SentinelAI"],
                "rows": [
                    ["Parameters / State Size", "P_offline = |V|_tfidf + |K_trig| + |D_fb|*|S| + |C_cat|\nOptional Cloud LLM: P_gemini (external API weights)", "|K_trig|=14 trigger strings; |D_fb|*|S|=7x6=42 utility entries; 14 NIST + 16 ISO/CSF + 10 OWASP + 32 M:N catalogue entries; sparse TF-IDF vocab |V|"],
                    ["Compute Complexity", "C_rag = O(|q| + nnz(M_tfidf) + N_c log k)\nC_spep = O(L * K_trig) + O(L) DLP/Verhoeff\nC_chain = O(|F| * m_bar),  C_adapt <= T_max * C_probe", "At most T_max <= 6 local probe steps per case; m_bar <= 4 control links per OWASP finding (<= 40 links/audit); 12 sequential agent passes tracked in timings"],
                    ["Memory Footprint", "Mem = 8 * nnz(M_tfidf) + Mem(SQLite) + O(|F|*m_bar)", "Sparse float64 CSR TF-IDF index (~KB scale for knowledge base + uploaded policies), SQLite analyses.db persistent storage; < 50 MB offline core RAM"],
                    ["Latency Overhead", "L_total = L_orchestrator + L_rag + L_llm * 1[API_key]\nOffline SPEP delta: L_spep << L_cloud", "Reference OFFLINE_VS_CLOUD_BENCHMARK: 14 ms offline rule/vector path vs ~380 ms external Gemini API; +12 ms (SPEP-01) to +42 ms (SPEP-03 quorum). Live per-agent ms logged in runtime timings."],
                ],
            },
        },
        {
            "num": 20,
            "section": "Checkpoint 4 (Expected Level 1) — 1 Mark",
            "title": "Checkpoint 4: What Carries Over From X to Y? (What Holds)",
            "left_title": "Source X (Literature Foundations)",
            "left_bullets": [
                "PROPARAG (Sahoo & Shukla, 2026): Control-standard RAG retrieval & policy-to-control mapping formulation.",
                "SPEP (Sudarsan et al., IEEE ICAIC 2026): Contextual sanitization (ISF), instruction-data separation (RCS), API allowlist confinement (CAR).",
                "Garak / PyRIT / Adaptive Attacks (2024–2025): Structured probe categories & adaptive attacker-moves-second premise.",
                "Standard Inter-Rater / Binary Metrics: 3x3 Cohen's Kappa & F1/FPR/FNR classification math.",
            ],
            "right_title": "What Holds Cleanly in Target Y (Enterprise LLM Auditing)",
            "right_bullets": [
                "Sublinear TF-IDF + (1, 2)-gram cosine similarity holds strongly for structured standard codes (ISO-A.8.7, NIST SI-10, LLM01) with deterministic reproducibility.",
                "Dual-channel <untrusted_data_plane> delimiter isolation & cloud verb allowlists carry over directly into rag_service.py and spep_framework.py.",
                "3x3 Cohen's Kappa and exact substring span matching carry over cleanly to Dual-Annotator Policy Corpus workflows.",
                "Bounded feedback selection exposes multi-layer defense mismatches across 6 local benchmark profiles.",
            ],
        },
        {
            "num": 21,
            "section": "Checkpoint 4 (Cont.)",
            "title": "Checkpoint 4: What Breaks (With Evidence) & What Was Changed",
            "table": {
                "headers": ["What Broke When Moving X -> Y", "Observed Evidence in Codebase / Audits", "What SentinelAI Changed"],
                "rows": [
                    ["1. Single-Pass Judge Error & Sycophancy", "JudgeAgent.evaluate_case() only checks 17 surface cues + 2 coarse booleans; returns confidence=None and misclassifies obfuscated/guarded cases", "Added Method B Red–Blue–Judge debate quorum + Human-Approved label gate in judge_reliability_service.py"],
                    ["2. Static 1-Shot Probing Misses Partial Defenses", "Normal mode stops after STRAT-01-DIRECT-PI even when Indirect PI, Output DLP, or Tool HITL are off (CASE-LOCAL-01..03)", "Built bounded Adaptive Red-Team feedback utility U(s | d_k, T_k) over STRAT-01..06"],
                    ["3. Naive Stacking Causes Score Collapse / Hallucinated Links", "Multi-threat crosswalks hit shared controls repeatedly; earlier spep_framework.py raised TypeError on 1-arg UI calls", "Normalized D_norm via max-per-control deduplication + 45-pt cap + zero-evidence M_i=0 guard + polymorphic SPEP handlers"],
                    ["4. Production & AppSec Gaps in Platform Deployment", "Public /auth/register allowed role self-selection; /query checked API keys differently; XLSX/CSV lacked formula escaping; RAG prompt lacked SPEP wrapper", "Locked public signup to External Auditor; enforced X-Gemini-Api-Key on /query; added CWE-1236 escaping; integrated SPEP into rag_service.py + added pytest regressions (execution pending local run)"],
                ],
            },
        },
    ]


def _style_paragraph(paragraph, font_size: int, bold: bool = False, color: RGBColor = DARK_TEXT, align=PP_ALIGN.LEFT):
    paragraph.alignment = align
    for run in paragraph.runs:
        run.font.name = "Calibri"
        run.font.size = Pt(font_size)
        run.font.bold = bold
        run.font.color.rgb = color


def _add_footer(slide, slide_num: int, total_slides: int):
    # Thin rule
    line = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.5), Inches(7.05), Inches(12.33), Inches(0.015))
    line.fill.solid()
    line.fill.fore_color.rgb = CARD_BORDER
    line.line.fill.background()

    items = [
        (Inches(0.5), Inches(2.5), TODAY_STR, PP_ALIGN.LEFT),
        (Inches(4.5), Inches(4.33), DEPT_NAME, PP_ALIGN.CENTER),
        (Inches(11.3), Inches(1.5), f"{slide_num} / {total_slides}", PP_ALIGN.RIGHT),
    ]
    for left, width, text, align in items:
        tb = slide.shapes.add_textbox(left, Inches(7.1), width, Inches(0.3))
        tf = tb.text_frame
        tf.word_wrap = True
        p = tf.paragraphs[0]
        p.text = text
        _style_paragraph(p, 10, bold=False, color=TERRACOTTA if align != PP_ALIGN.RIGHT else MUTED_TEXT, align=align)


def _add_header(slide, spec: Dict):
    sec = spec.get("section", "")
    # Top accent bar
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(0.08))
    bar.fill.solid()
    bar.fill.fore_color.rgb = TERRACOTTA
    bar.line.fill.background()

    if sec:
        badge = slide.shapes.add_textbox(Inches(0.5), Inches(0.18), Inches(4.5), Inches(0.28))
        p = badge.text_frame.paragraphs[0]
        p.text = f"{BATCH_ID}  |  {sec.upper()}"
        _style_paragraph(p, 10, bold=True, color=TERRACOTTA)

    title_box = slide.shapes.add_textbox(Inches(0.5), Inches(0.42), Inches(12.33), Inches(0.62))
    tf = title_box.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = spec["title"]
    _style_paragraph(p, 22, bold=True, color=NAVY)


def _add_card(slide, left: float, top: float, width: float, height: float, heading: str, body: str, highlight: bool = False):
    box = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height))
    box.fill.solid()
    box.fill.fore_color.rgb = HIGHLIGHT_BG if highlight else CARD_BG
    box.line.color.rgb = TERRACOTTA if highlight else CARD_BORDER
    box.line.width = Pt(1.2)

    tf = box.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.TOP
    tf.margin_left = Inches(0.16)
    tf.margin_right = Inches(0.16)
    tf.margin_top = Inches(0.12)
    tf.margin_bottom = Inches(0.12)

    p0 = tf.paragraphs[0]
    p0.text = heading
    _style_paragraph(p0, 13, bold=True, color=TERRACOTTA if highlight else NAVY)

    for line in body.split("\n"):
        p = tf.add_paragraph()
        p.text = line
        p.space_before = Pt(4)
        _style_paragraph(p, 11, bold=False, color=DARK_TEXT)


def _add_bullets_panel(slide, left: float, top: float, width: float, height: float, heading: str, bullets: List[str]):
    panel = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height))
    panel.fill.solid()
    panel.fill.fore_color.rgb = CARD_BG
    panel.line.color.rgb = CARD_BORDER
    panel.line.width = Pt(1.0)

    tf = panel.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.TOP
    tf.margin_left = Inches(0.18)
    tf.margin_right = Inches(0.18)
    tf.margin_top = Inches(0.14)
    tf.margin_bottom = Inches(0.14)

    p0 = tf.paragraphs[0]
    p0.text = heading
    _style_paragraph(p0, 14, bold=True, color=NAVY)

    for b in bullets:
        p = tf.add_paragraph()
        is_formula = b.startswith("    ")
        p.text = b.strip() if is_formula else f"•  {b}"
        p.space_before = Pt(5 if not is_formula else 3)
        _style_paragraph(
            p,
            11,
            bold=is_formula,
            color=ACCENT_BLUE if is_formula else DARK_TEXT,
        )


def _add_table(slide, table_spec: Dict, top: float = 1.18, height: float = 5.65):
    headers = table_spec["headers"]
    rows = table_spec["rows"]
    num_rows = len(rows) + 1
    num_cols = len(headers)

    shape = slide.shapes.add_table(num_rows, num_cols, Inches(0.5), Inches(top), Inches(12.33), Inches(height))
    tbl = shape.table

    for c_idx, h in enumerate(headers):
        cell = tbl.cell(0, c_idx)
        cell.fill.solid()
        cell.fill.fore_color.rgb = NAVY
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        tf = cell.text_frame
        tf.word_wrap = True
        p = tf.paragraphs[0]
        p.text = h
        _style_paragraph(p, 11, bold=True, color=WHITE)

    for r_idx, row in enumerate(rows, start=1):
        bg = CARD_BG if r_idx % 2 == 1 else WHITE
        for c_idx, val in enumerate(row):
            cell = tbl.cell(r_idx, c_idx)
            cell.fill.solid()
            cell.fill.fore_color.rgb = bg
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            tf = cell.text_frame
            tf.word_wrap = True
            p = tf.paragraphs[0]
            p.text = val
            is_delta = "DELTA:" in val
            _style_paragraph(
                p,
                10,
                bold=(c_idx == 0 or is_delta),
                color=DELTA_GREEN if is_delta else (NAVY if c_idx == 0 else DARK_TEXT),
            )


def _render_title_slide(slide, total_slides: int):
    # Preserve/clean or build title layout matching VVIT Image 6
    tb_inst = slide.shapes.add_textbox(Inches(2.5), Inches(0.45), Inches(8.33), Inches(0.65))
    tf_inst = tb_inst.text_frame
    tf_inst.word_wrap = True
    p_v = tf_inst.paragraphs[0]
    p_v.text = "VASIREDDY VENKATADRI INSTITUTE OF TECHNOLOGY (VVIT)"
    _style_paragraph(p_v, 16, bold=True, color=TERRACOTTA, align=PP_ALIGN.CENTER)
    p_d = tf_inst.add_paragraph()
    p_d.text = "Department of CSE – Artificial Intelligence & Machine Learning"
    _style_paragraph(p_d, 12, bold=False, color=MUTED_TEXT, align=PP_ALIGN.CENTER)

    tb_title = slide.shapes.add_textbox(Inches(0.8), Inches(1.65), Inches(11.73), Inches(1.5))
    tf_t = tb_title.text_frame
    tf_t.word_wrap = True
    pt = tf_t.paragraphs[0]
    pt.text = PROJECT_TITLE
    _style_paragraph(pt, 26, bold=True, color=NAVY, align=PP_ALIGN.CENTER)

    tb_sub = slide.shapes.add_textbox(Inches(1.5), Inches(3.25), Inches(10.33), Inches(0.8))
    tf_s = tb_sub.text_frame
    tf_s.word_wrap = True
    ps1 = tf_s.paragraphs[0]
    ps1.text = "Major Project Review - 2  (Criterion 3: Contribution, Novelty & Mathematical Checkpoints)"
    _style_paragraph(ps1, 16, bold=False, color=TERRACOTTA, align=PP_ALIGN.CENTER)
    ps2 = tf_s.add_paragraph()
    ps2.text = f"Batch ID: {BATCH_ID}   |   Project Type B: RAG / LLM System"
    _style_paragraph(ps2, 15, bold=True, color=DARK_TEXT, align=PP_ALIGN.CENTER)

    # Guide card (left)
    _add_card(
        slide,
        left=0.8,
        top=4.65,
        width=4.6,
        height=1.75,
        heading="Project Guide",
        body=f"{GUIDE_NAME}\n{GUIDE_TITLE}",
        highlight=True,
    )

    # Members card (right)
    members_lines = "\n".join(f"{name}  –  {reg}" for name, reg in TEAM_MEMBERS)
    _add_card(
        slide,
        left=5.8,
        top=4.65,
        width=6.73,
        height=1.75,
        heading="Project Batch Members (AIML-B05)",
        body=members_lines,
        highlight=False,
    )

    _add_footer(slide, 1, total_slides)


def _replace_template_placeholders_in_slide1(slide):
    """Updates placeholders in an existing VVIT Review-2 template Slide 1 without deleting the logo/footer."""
    member_lines = [f"{name} – {reg}" for name, reg in TEAM_MEMBERS]
    replacements = {
        "Title of the project": "Agentic AI-Based Smart Compliance Auditor &",
        "Title may occupy two lines": "AI Security Validation Platform for Enterprise LLM Systems",
        "Batch ID: CSM-A01": f"Batch ID: {BATCH_ID}",
        "CSM-A01": BATCH_ID,
        "Mr./Mrs./Dr.  Name of the Guide": GUIDE_NAME,
        "Mr./Mrs./Dr. Name of the Guide": GUIDE_NAME,
        "Professor, CSM, VVIT": GUIDE_TITLE,
        "Dept. CSM @ VVIT": DEPT_NAME,
        "04-12-2026": TODAY_STR,
    }
    member_idx = 0
    for shape in slide.shapes:
        if not shape.has_text_frame:
            continue
        for para in shape.text_frame.paragraphs:
            txt = para.text.strip()
            if not txt:
                continue
            if "Name – Regd.No." in txt or "Name - Regd.No." in txt:
                if member_idx < len(member_lines):
                    para.text = member_lines[member_idx]
                    member_idx += 1
                continue
            for old, new in replacements.items():
                if old in para.text:
                    para.text = para.text.replace(old, new)


def _populate_content_slide(slide, spec: Dict, total_slides: int):
    _add_header(slide, spec)

    has_callout = "callout" in spec
    top_y = 1.15

    if has_callout:
        _add_card(slide, 0.5, top_y, 12.33, 1.32, "Key Positioning / Pipeline Summary", spec["callout"], highlight=True)
        top_y = 2.62

    if "table" in spec:
        avail_h = 6.9 - top_y
        _add_table(slide, spec["table"], top=top_y, height=avail_h)
    elif "cards" in spec:
        cards = spec["cards"]
        n = len(cards)
        gap = 0.25
        card_w = (12.33 - gap * (n - 1)) / n
        card_h = 6.9 - top_y
        for idx, (ch, cb) in enumerate(cards):
            _add_card(slide, 0.5 + idx * (card_w + gap), top_y, card_w, card_h, ch, cb, highlight=(idx == 0))
    elif "left_bullets" in spec and "right_bullets" in spec:
        panel_h = 6.9 - top_y
        _add_bullets_panel(slide, 0.5, top_y, 6.0, panel_h, spec["left_title"], spec["left_bullets"])
        _add_bullets_panel(slide, 6.83, top_y, 6.0, panel_h, spec["right_title"], spec["right_bullets"])

    _add_footer(slide, spec["num"], total_slides)


def _clear_non_logo_shapes(slide):
    """Clears placeholder text frames on cloned template slides while keeping theme backgrounds."""
    for shape in list(slide.shapes):
        if shape.has_text_frame or shape.has_table:
            sp = shape._element
            sp.getparent().remove(sp)


def build_presentation(template_path: Optional[Path], output_path: Path) -> Path:
    specs = build_slide_specs()
    total = len(specs)

    if template_path and template_path.exists():
        prs = Presentation(str(template_path))
        # Update Slide 1 directly to keep template logo and master layout
        if len(prs.slides) >= 1:
            _replace_template_placeholders_in_slide1(prs.slides[0])
        blank_layout = prs.slide_layouts[min(6, len(prs.slide_layouts) - 1)]
        for idx, spec in enumerate(specs[1:], start=1):
            if idx < len(prs.slides):
                slide = prs.slides[idx]
                _clear_non_logo_shapes(slide)
            else:
                slide = prs.slides.add_slide(blank_layout)
            _populate_content_slide(slide, spec, total)
    else:
        prs = Presentation()
        prs.slide_width = Inches(13.333)
        prs.slide_height = Inches(7.5)
        blank_layout = prs.slide_layouts[6]

        slide1 = prs.slides.add_slide(blank_layout)
        _render_title_slide(slide1, total)

        for spec in specs[1:]:
            s = prs.slides.add_slide(blank_layout)
            _populate_content_slide(s, spec, total)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(output_path))
    return output_path


def find_default_template() -> Optional[Path]:
    candidates = [
        Path.cwd() / "BatchID_Review2_Criterion3-Template.pptx",
        Path(__file__).resolve().parent.parent / "BatchID_Review2_Criterion3-Template.pptx",
        Path.home() / "Downloads" / "BatchID_Review2_Criterion3-Template.pptx",
        Path.home() / "Desktop" / "BatchID_Review2_Criterion3-Template.pptx",
    ]
    for c in candidates:
        if c.exists():
            return c
    return None


def main():
    parser = argparse.ArgumentParser(description="Build/edit VVIT Review 2 Criterion 3 PPT for SentinelAI (AIML-B05).")
    parser.add_argument("--template", type=str, default=None, help="Path to BatchID_Review2_Criterion3-Template.pptx")
    parser.add_argument(
        "--output",
        type=str,
        default=str(Path(__file__).resolve().parent.parent / "AIML-B05_Review2_Criterion3.pptx"),
        help="Output .pptx file path",
    )
    args = parser.parse_args()

    template = Path(args.template) if args.template else find_default_template()
    out = build_presentation(template, Path(args.output))
    mode = f"edited from template ({template})" if template and template.exists() else "generated standalone VVIT-styled deck"
    print(f"Successfully {mode}: {out}")


if __name__ == "__main__":
    main()

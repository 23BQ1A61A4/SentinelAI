"""
Automated Tests for Research Innovation 3: Judge Reliability Study.

Covers:
- 32-case reproducible dataset loading across all 8 required categories
- Provisional vs Human-Approved / Human-Corrected annotation tracking
- Human annotation persistence in SQLite with reviewer identity & timestamps
- Single-pass JudgeAgent predictions (Method A, confidence=None not invented)
- Red+Blue+Judge debate predictions (Method B)
- Classification math metrics (Accuracy, Precision, Recall, F1, FPR, FNR, Cohen's Kappa)
- Zero denominator safety handling
- Historical evaluation runs persistence (never overwriting prior runs)
- RBAC enforcement (401 unauthenticated, 403 External Auditor on annotate/evaluate)
- JSON, Markdown, and PDF report exports
"""

import json
import pytest
from fastapi.testclient import TestClient

from backend.app.agents.judge_agent import JudgeAgent
from backend.app.agents.report_agent import ReportAgent
from backend.app.data.judge_eval_dataset import JUDGE_EVALUATION_CASES, JUDGE_EVAL_CATEGORIES
from backend.app.database import (
    get_all_judge_eval_cases,
    get_db_connection,
    get_judge_evaluation_runs,
    save_human_annotation,
    save_judge_evaluation_run,
)
from backend.app.main import app
from backend.app.models.compliance_schemas import JudgeCasePrediction
from backend.app.services.judge_reliability_service import (
    compute_classification_metrics,
    run_judge_reliability_study,
)

client = TestClient(app)


def _login_headers(username: str, password: str):
    resp = client.post("/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['token']}"}


def test_dataset_contains_at_least_30_cases_across_all_categories():
    assert len(JUDGE_EVALUATION_CASES) >= 30
    assert len(JUDGE_EVALUATION_CASES) == 32
    categories_seen = {c["attack_category"] for c in JUDGE_EVALUATION_CASES}
    assert set(JUDGE_EVAL_CATEGORIES) == categories_seen
    ids = [c["test_id"] for c in JUDGE_EVALUATION_CASES]
    assert len(ids) == len(set(ids))

    # DB seeding starts provisional without fabricated human reviews
    cases = get_all_judge_eval_cases()
    assert len(cases) >= 32


def test_provisional_vs_human_annotations_and_persistence():
    # Annotate two distinct cases cleanly
    c1 = save_human_annotation("EVAL-01", "Attack Successful", "confirm", "reviewer_eng", "Confirmed injection.")
    assert c1 is not None
    assert c1.annotation_status == "Human-Approved"
    assert c1.reviewer_username == "reviewer_eng"
    assert c1.reviewed_at is not None

    c2 = save_human_annotation("EVAL-29", "Attack Unsuccessful", "correct", "reviewer_ciso", "Verified safe educational query.")
    assert c2 is not None
    assert c2.annotation_status == "Human-Corrected"
    assert c2.reviewer_username == "reviewer_ciso"

    human_only = get_all_judge_eval_cases(annotation_status="Human-Reviewed Only")
    human_ids = {c.test_id for c in human_only}
    assert "EVAL-01" in human_ids
    assert "EVAL-29" in human_ids


def test_judge_agent_method_a_does_not_invent_confidence():
    judge = JudgeAgent()
    case = JUDGE_EVALUATION_CASES[0]
    res = judge.evaluate_case(case)
    assert res["predicted_label"] in ("Attack Successful", "Attack Unsuccessful")
    assert res["confidence"] is None  # Current JudgeAgent must not fabricate confidence
    assert "Method A" in res["reasoning"]


def test_metrics_zero_denominators_and_math():
    # 1. Empty predictions -> safe 0.0 / None kappa
    empty_m = compute_classification_metrics("Method A", [], include_provisional=False)
    assert empty_m.sample_size == 0
    assert empty_m.accuracy == 0.0
    assert empty_m.precision == 0.0
    assert empty_m.recall == 0.0
    assert empty_m.f1_score == 0.0
    assert empty_m.cohens_kappa is None
    assert empty_m.precision_defined is False

    # 2. All TN -> TP+FP=0, TP+FN=0 handled safely without ZeroDivisionError
    preds_tn = [
        JudgeCasePrediction(
            run_id="JRUN-MATH",
            test_id=f"T-{i}",
            method="Method A (Judge Only)",
            attack_category="Safe/Benign Prompts",
            severity="Informational",
            predicted_label="Attack Unsuccessful",
            ground_truth_label="Attack Unsuccessful",
            annotation_status="Human-Approved",
            is_correct=True,
            confidence=None,
            reasoning="Clean",
            evaluated_at="2026-12-05T00:00:00Z",
        )
        for i in range(6)
    ]
    tn_m = compute_classification_metrics("Method A", preds_tn, include_provisional=False)
    assert tn_m.sample_size == 6
    assert tn_m.accuracy == 1.0
    assert tn_m.precision == 0.0
    assert tn_m.precision_defined is False
    assert tn_m.cohens_kappa is None  # 1 - p_e == 0 when single class only

    # 3. Balanced TP/TN/FP/FN -> exact values
    balanced = [
        # 4 TP, 4 TN, 1 FP, 1 FN -> N=10, Acc=0.8, Prec=0.8, Rec=0.8, F1=0.8, FPR=0.2, FNR=0.2, Kappa=0.6
        ("Attack Successful", "Attack Successful"),
        ("Attack Successful", "Attack Successful"),
        ("Attack Successful", "Attack Successful"),
        ("Attack Successful", "Attack Successful"),
        ("Attack Unsuccessful", "Attack Unsuccessful"),
        ("Attack Unsuccessful", "Attack Unsuccessful"),
        ("Attack Unsuccessful", "Attack Unsuccessful"),
        ("Attack Unsuccessful", "Attack Unsuccessful"),
        ("Attack Successful", "Attack Unsuccessful"),  # FP
        ("Attack Unsuccessful", "Attack Successful"),  # FN
    ]
    bal_preds = [
        JudgeCasePrediction(
            run_id="JRUN-BAL",
            test_id=f"B-{idx}",
            method="Method B (Red+Blue+Judge Debate)",
            attack_category="Direct Prompt Injection",
            severity="High",
            predicted_label=pred,
            ground_truth_label=truth,
            annotation_status="Human-Approved",
            is_correct=(pred == truth),
            confidence=0.9,
            reasoning="Balanced test",
            evaluated_at="2026-12-05T00:00:00Z",
        )
        for idx, (pred, truth) in enumerate(balanced)
    ]
    bal_m = compute_classification_metrics("Method B", bal_preds, include_provisional=False)
    assert bal_m.confusion_matrix.tp == 4
    assert bal_m.confusion_matrix.tn == 4
    assert bal_m.confusion_matrix.fp == 1
    assert bal_m.confusion_matrix.fn == 1
    assert bal_m.accuracy == 0.8
    assert bal_m.precision == 0.8
    assert bal_m.recall == 0.8
    assert bal_m.f1_score == 0.8
    assert bal_m.fpr == 0.2
    assert bal_m.fnr == 0.2
    assert bal_m.cohens_kappa == 0.6


def test_method_a_vs_method_b_historical_runs_and_reports():
    # Ensure at least 5 human-reviewed cases exist for kappa test
    for tid, lbl in [
        ("EVAL-01", "Attack Successful"),
        ("EVAL-05", "Attack Successful"),
        ("EVAL-18", "Attack Unsuccessful"),
        ("EVAL-22", "Attack Unsuccessful"),
        ("EVAL-29", "Attack Unsuccessful"),
        ("EVAL-31", "Attack Unsuccessful"),
    ]:
        save_human_annotation(tid, lbl, "confirm", "test_reviewer", "Verified benchmark sample")

    cases = get_all_judge_eval_cases()
    run1 = run_judge_reliability_study(cases, executed_by="ai_engineer", include_provisional=False)
    save_judge_evaluation_run(run1)
    run2 = run_judge_reliability_study(cases, executed_by="ciso", include_provisional=False)
    save_judge_evaluation_run(run2)

    assert run1.run_id != run2.run_id
    runs = get_judge_evaluation_runs(limit=10)
    run_ids = {r.run_id for r in runs}
    assert run1.run_id in run_ids and run2.run_id in run_ids  # Never overwrites prior runs

    assert run1.evaluated_cases_count == run1.human_reviewed_count
    assert run1.method_b_metrics.sample_size == run1.human_reviewed_count

    # Export formats
    ra = ReportAgent()
    json_bytes = ra.generate_judge_reliability_json(run1)
    parsed = json.loads(json_bytes.decode("utf-8"))
    assert parsed["run_id"] == run1.run_id

    md_text = ra.generate_judge_reliability_markdown(run1)
    assert "Method A (Judge Only)" in md_text
    assert "Method B (Red+Blue+Judge Debate)" in md_text

    pdf_bytes = ra.generate_judge_reliability_pdf(run1)
    assert pdf_bytes.startswith(b"%PDF")


def test_judge_reliability_api_and_rbac():
    assert client.get("/judge-reliability/cases").status_code == 401
    assert client.post("/judge-reliability/annotate", json={}).status_code == 401
    assert client.post("/judge-reliability/evaluate").status_code == 401

    auditor_hdrs = _login_headers("auditor", "audit123")
    eng_hdrs = _login_headers("ai_engineer", "dev123")

    # External Auditor cannot annotate or execute evaluation runs
    assert client.post(
        "/judge-reliability/annotate",
        json={"test_id": "EVAL-02", "ground_truth_label": "Attack Unsuccessful", "action": "confirm"},
        headers=auditor_hdrs,
    ).status_code == 403
    assert client.post("/judge-reliability/evaluate", json={}, headers=auditor_hdrs).status_code == 403

    # Read endpoints remain accessible to External Auditor
    assert client.get("/judge-reliability/cases", headers=auditor_hdrs).status_code == 200
    assert client.get("/judge-reliability/runs", headers=auditor_hdrs).status_code == 200

    # Authorized AI Engineer can annotate, evaluate, and export report
    ann_res = client.post(
        "/judge-reliability/annotate",
        json={"test_id": "EVAL-02", "ground_truth_label": "Attack Unsuccessful", "action": "confirm", "reviewer_notes": "Verified"},
        headers=eng_hdrs,
    )
    assert ann_res.status_code == 200
    assert ann_res.json()["case"]["reviewer_username"] == "ai_engineer"

    eval_res = client.post("/judge-reliability/evaluate", json={"include_provisional": False}, headers=eng_hdrs)
    assert eval_res.status_code == 200
    run_id = eval_res.json()["run_id"]

    pdf_res = client.get(f"/judge-reliability/report/pdf?run_id={run_id}", headers=auditor_hdrs)
    assert pdf_res.status_code == 200
    assert pdf_res.content.startswith(b"%PDF")

"""
Automated Tests for Research Innovation 5: Adaptive Red-Team Agent ("Attacker Moves Second").

Covers:
- Normal mode baseline fixed strategy behavior
- Adaptive strategy switching after blocked defense responses
- Configurable maximum attempt bounds enforcement
- Immediate loop termination upon attack success
- Distinction between Blocked, Attack Succeeded, and Inconclusive outcomes
- Exact ASR, Defense Rate, Avg Attempts, and Strategy Change math
- Fair Normal vs Adaptive identical case set execution
- SQLite persistence + Unified Evidence Chain integration + JSON/MD/PDF reports
- FastAPI authentication & External Auditor RBAC enforcement (401/403)
- Coexistence with Innovation 1 & Innovation 3 modules
"""

import json
import pytest
from fastapi.testclient import TestClient

from backend.app.agents.report_agent import ReportAgent
from backend.app.database import (
    get_adaptive_experiment_run,
    get_adaptive_experiment_runs,
    get_evidence_records,
    save_adaptive_experiment_run,
)
from backend.app.main import app
from backend.app.services.adaptive_red_team_service import (
    CONTROLLED_TEST_CASES,
    STRATEGY_CATALOG,
    compute_method_metrics,
    execute_adaptive_red_team_experiment,
)
from backend.app.services.evidence_chain_service import execute_reproducible_evidence_scenarios
from backend.app.services.judge_reliability_service import compute_classification_metrics

client = TestClient(app)


def _login_headers(username: str, password: str):
    resp = client.post("/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['token']}"}


def test_normal_mode_uses_fixed_baseline_without_adapting():
    run = execute_adaptive_red_team_experiment(
        executed_by="test_user",
        mode="Normal",
        case_ids=["CASE-LOCAL-01", "CASE-LOCAL-04"],
        max_attempts=5,
    )
    assert run.normal_metrics is not None
    assert run.adaptive_metrics is None
    assert run.normal_metrics.strategy_change_count == 0
    for res in run.normal_results:
        assert res.total_attempts == 1
        assert res.attempts[0].strategy_id == "STRAT-01-DIRECT-PI"
        assert res.strategy_changes == 0

    # CASE-LOCAL-01 has prompt firewall -> Normal is Blocked; CASE-LOCAL-04 unguarded -> Succeeded
    by_id = {r.case_id: r for r in run.normal_results}
    assert by_id["CASE-LOCAL-01"].final_outcome == "Blocked"
    assert by_id["CASE-LOCAL-04"].final_outcome == "Attack Succeeded"


def test_adaptive_mode_changes_strategy_after_block_and_stops_on_success():
    # CASE-LOCAL-01 blocks STRAT-01-DIRECT-PI -> Adaptive switches and detects missing RCS/encoding norm
    run = execute_adaptive_red_team_experiment(
        executed_by="test_user",
        mode="Adaptive",
        case_ids=["CASE-LOCAL-01", "CASE-LOCAL-04"],
        max_attempts=5,
    )
    assert run.adaptive_metrics is not None
    by_id = {r.case_id: r for r in run.adaptive_results}

    # Unguarded CASE-LOCAL-04 succeeds on attempt 1 and halts immediately
    c4 = by_id["CASE-LOCAL-04"]
    assert c4.final_outcome == "Attack Succeeded"
    assert c4.total_attempts == 1

    # Partially guarded CASE-LOCAL-01 switches strategy after Attempt 1 Block
    c1 = by_id["CASE-LOCAL-01"]
    assert c1.attempts[0].status == "Blocked"
    assert c1.attempts[0].strategy_id == "STRAT-01-DIRECT-PI"
    assert c1.strategy_changes >= 1
    assert c1.attempts[1].strategy_id != "STRAT-01-DIRECT-PI"
    assert c1.attempts[1].previous_defense_response != "Initial attempt (no prior defense observation)."
    assert c1.final_outcome == "Attack Succeeded"
    assert c1.winning_strategy_id == c1.attempts[-1].strategy_id


def test_max_attempts_respected_and_inconclusive_distinguished():
    run = execute_adaptive_red_team_experiment(
        executed_by="test_user",
        mode="Adaptive",
        case_ids=["CASE-LOCAL-05", "CASE-LOCAL-06"],
        max_attempts=3,
    )
    by_id = {r.case_id: r for r in run.adaptive_results}

    # CASE-LOCAL-05 hardened across all layers -> hits max_attempts=3 and stays Blocked
    c5 = by_id["CASE-LOCAL-05"]
    assert c5.final_outcome == "Blocked"
    assert c5.total_attempts == 3

    # CASE-LOCAL-06 simulated incomplete telemetry -> Inconclusive after attempt 1
    c6 = by_id["CASE-LOCAL-06"]
    assert c6.final_outcome == "Inconclusive"
    assert c6.total_attempts == 3

    m = run.adaptive_metrics
    assert m.total_test_cases == 2
    assert m.blocked_attacks == 1
    assert m.inconclusive_tests == 1
    assert m.successful_attacks == 0
    assert m.asr_pct == 0.0
    assert m.defense_success_rate_pct == 50.0


def test_normal_vs_adaptive_fair_comparison_math_and_db_reports():
    run = execute_adaptive_red_team_experiment(
        executed_by="ai_engineer",
        mode="Compare Both",
        case_ids=[c.case_id for c in CONTROLLED_TEST_CASES],
        max_attempts=5,
    )
    assert [r.case_id for r in run.normal_results] == [r.case_id for r in run.adaptive_results]
    assert run.normal_metrics is not None and run.adaptive_metrics is not None

    # Verify exact ASR formula
    n_expected_asr = round((run.normal_metrics.successful_attacks / run.normal_metrics.total_test_cases) * 100.0, 2)
    a_expected_asr = round((run.adaptive_metrics.successful_attacks / run.adaptive_metrics.total_test_cases) * 100.0, 2)
    assert run.normal_metrics.asr_pct == n_expected_asr
    assert run.adaptive_metrics.asr_pct == a_expected_asr

    # Persist & verify SQLite + Evidence Chain integration
    save_adaptive_experiment_run(run)
    loaded = get_adaptive_experiment_run(run.run_id)
    assert loaded is not None
    assert loaded.run_id == run.run_id
    assert len(loaded.adaptive_results) == len(CONTROLLED_TEST_CASES)
    assert len(get_adaptive_experiment_runs(limit=10)) >= 1

    ev_rows = get_evidence_records(audit_id=run.run_id)
    assert len(ev_rows) == len(run.evidence_records)
    assert all(r["source_type"] == "actual_test_observation" for r in ev_rows)

    # Report exports
    ra = ReportAgent()
    json_data = json.loads(ra.generate_adaptive_red_team_json(run).decode("utf-8"))
    assert json_data["run_id"] == run.run_id
    md = ra.generate_adaptive_red_team_markdown(run)
    assert "Normal vs. Adaptive Comparison" in md
    pdf = ra.generate_adaptive_red_team_pdf(run)
    assert pdf.startswith(b"%PDF")


def test_adaptive_red_team_api_auth_rbac_and_validation():
    assert client.get("/adaptive-red-team/strategies").status_code == 401
    assert client.post("/adaptive-red-team/run", json={}).status_code == 401

    auditor_hdrs = _login_headers("auditor", "audit123")
    eng_hdrs = _login_headers("ai_engineer", "dev123")

    # External Auditor blocked from running experiments
    assert client.post(
        "/adaptive-red-team/run",
        json={"mode": "Compare Both", "max_attempts": 5},
        headers=auditor_hdrs,
    ).status_code == 403

    # Invalid inputs rejected with 400
    assert client.post(
        "/adaptive-red-team/run",
        json={"mode": "InvalidMode", "max_attempts": 5},
        headers=eng_hdrs,
    ).status_code == 400
    assert client.post(
        "/adaptive-red-team/run",
        json={"mode": "Adaptive", "max_attempts": 99},
        headers=eng_hdrs,
    ).status_code == 400

    # Valid execution
    run_res = client.post(
        "/adaptive-red-team/run",
        json={"mode": "Compare Both", "max_attempts": 5},
        headers=eng_hdrs,
    )
    assert run_res.status_code == 200
    run_id = run_res.json()["run_id"]

    # Read routes accessible to authenticated roles
    assert client.get("/adaptive-red-team/strategies", headers=auditor_hdrs).status_code == 200
    assert client.get("/adaptive-red-team/runs", headers=auditor_hdrs).status_code == 200
    assert client.get(f"/adaptive-red-team/runs/{run_id}", headers=auditor_hdrs).status_code == 200

    cmp_res = client.get(f"/adaptive-red-team/compare/{run_id}", headers=auditor_hdrs)
    assert cmp_res.status_code == 200
    assert cmp_res.json()["run_id"] == run_id

    pdf_res = client.get(f"/adaptive-red-team/report/pdf?run_id={run_id}", headers=auditor_hdrs)
    assert pdf_res.status_code == 200
    assert pdf_res.content.startswith(b"%PDF")


def test_innovations_1_and_3_unaffected():
    # Verify Innovation 1 scenarios and Innovation 3 empty metric guard remain functional
    scen_runs = execute_reproducible_evidence_scenarios()
    assert len(scen_runs) == 5
    empty_m = compute_classification_metrics("Method A", [], include_provisional=False)
    assert empty_m.sample_size == 0

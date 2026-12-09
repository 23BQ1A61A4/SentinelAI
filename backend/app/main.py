import io
import json
import os
import re
from pathlib import Path
from typing import Optional, List, Dict, Any
from fastapi import FastAPI, HTTPException, Query, Response, Body, Depends, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.staticfiles import StaticFiles

from .config import PORT, HOST, GEMINI_API_KEY, GEMINI_MODEL, ALLOWED_ORIGINS
from .services.security_lab_service import (
    DEMO_PERSONAS,
    DEMO_PERSONA_MAP,
    get_security_lab_config,
    run_cloud_allowlist_lab,
    run_dlp_sandbox,
    run_prompt_injection_lab,
    run_rate_limit_simulation,
)
from .services.security import (
    create_access_token,
    verify_access_token,
    check_login_rate_limit,
    record_failed_login,
    clear_login_failures,
)
from .models.schemas import (
    ValidateRequest,
    AnalyzeRequest,
    ChatRequest,
    SubmissionResult,
    AnalysisRecord,
)
from .models.compliance_schemas import (
    OrganizationProfile,
    AuditRecord,
)
from .data.dummy_organizations import ORGANIZATION_PROFILES, get_organization_by_id
from .services.submission_service import validate_submission
from .agents.orchestrator import Orchestrator
from .agents.compliance_orchestrator import ComplianceOrchestrator
from .agents.conversational_code_assistant import ConversationalCodeAssistant
from .agents.report_agent import ReportAgent
from .rag.knowledge_base import KNOWLEDGE_BASE
from .rag.rag_engine import retrieve
try:
    from .samples.sample_data import SAMPLES
except ImportError:
    SAMPLES = []
from .report.generator import (
    generate_markdown_report,
    generate_json_report,
    generate_pdf_report,
)
from .database import (
    init_db,
    save_analysis,
    get_analysis,
    list_analyses,
    delete_analysis,
    clear_all_analyses,
    save_compliance_audit,
    get_compliance_audit,
    get_all_compliance_audits,
    get_compliance_audits_for_org,
    delete_compliance_audit,
    save_evidence_records,
    save_test_scenario_runs,
    get_evidence_records,
    get_test_scenario_runs,
    get_all_judge_eval_cases,
    save_human_annotation,
    save_judge_evaluation_run,
    get_judge_evaluation_runs,
    get_latest_judge_evaluation_run,
    save_adaptive_experiment_run,
    get_adaptive_experiment_runs,
    get_adaptive_experiment_run,
    get_latest_adaptive_experiment_run,
    get_user_by_username,
    get_all_users,
    get_security_logs,
    register_user,
    update_user_role,
    update_user_status,
    log_security_event,
    VALID_ENTERPRISE_ROLES,
    list_compliance_documents,
    get_compliance_document,
    save_compliance_document,
    save_compliance_annotation,
    get_compliance_annotations,
    save_compliance_adjudication,
    get_compliance_adjudications,
)

# Initialize SQLite database schema
init_db()

app = FastAPI(
    title="SentinelAI — Agentic Smart Compliance Auditor & AI Security Validation Platform",
    description="Collaborative multi-agent compliance auditing (ISO 27001, NIST CSF) and AI security validation (OWASP Top 10 for LLM) with adversarial debate and longitudinal memory.",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Gemini-Api-Key"],
)

security_scheme = HTTPBearer(auto_error=False)
WRITE_AUTHORIZED_ROLES = {"Super Admin", "CISO", "Compliance Officer", "AI Engineer", "SOC Analyst"}
ADMIN_ROLES = {"Super Admin", "CISO"}
SELF_REGISTER_ROLES = {"External Auditor"}


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_scheme),
) -> Dict[str, Any]:
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Authentication required.")
    payload = verify_access_token(credentials.credentials)
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid or expired authentication token.")
    user = get_user_by_username(payload["sub"])
    if not user or user.get("status") == "Deactivated":
        raise HTTPException(status_code=403, detail="User account is inactive or revoked.")
    return user


def require_write_access(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    if current_user.get("role") == "External Auditor":
        raise HTTPException(status_code=403, detail="External Auditor role is strictly read-only.")
    if current_user.get("role") not in WRITE_AUTHORIZED_ROLES:
        raise HTTPException(status_code=403, detail="Insufficient permissions for write operation.")
    return current_user


def require_roles(*allowed_roles: str):
    def _checker(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
        if current_user.get("role") not in allowed_roles:
            raise HTTPException(status_code=403, detail="Insufficient role permissions.")
        return current_user
    return _checker

orchestrator = Orchestrator()
compliance_orchestrator = ComplianceOrchestrator()
report_agent = ReportAgent()
assistant = ConversationalCodeAssistant()

frontend_dir = Path(__file__).resolve().parent.parent.parent / "frontend"


# ---------------- SentinelAI Compliance & AI Security API Routes ----------------

_SECRET_ERROR_PATTERN = re.compile(
    r"(AIza[0-9A-Za-z_-]{15,}|sk-[0-9A-Za-z_-]{15,}|ghp_[0-9A-Za-z]{15,}|Bearer\s+[0-9A-Za-z._-]+)"
)


def _safe_error_detail(prefix: str, exc: Exception, *secrets_to_mask: Optional[str]) -> str:
    """Formats HTTP error detail without exposing secrets or API keys."""
    msg = str(exc)
    for secret in secrets_to_mask:
        if secret and secret.strip():
            msg = msg.replace(secret.strip(), "[REDACTED_SECRET]")
    if GEMINI_API_KEY and GEMINI_API_KEY.strip():
        msg = msg.replace(GEMINI_API_KEY.strip(), "[REDACTED_SECRET]")
    msg = _SECRET_ERROR_PATTERN.sub("[REDACTED_SECRET]", msg)
    return f"{prefix}: {type(exc).__name__}: {msg}" if msg else f"{prefix}: {type(exc).__name__}"


def _reject_query_api_key(request: Request) -> None:
    """Rejects API keys passed via URL query parameters to prevent proxy/log exposure."""
    for param_name in request.query_params.keys():
        if param_name.lower() in ("api_key", "apikey", "gemini_api_key", "gemini_key"):
            raise HTTPException(
                status_code=400,
                detail="API keys must not be passed in URL query parameters. Use X-Gemini-Api-Key header.",
            )


def _resolve_header_api_key(
    request: Request,
    x_gemini_api_key: Optional[str],
    body_api_key: Optional[str] = None,
) -> Optional[str]:
    """Validates that API keys come strictly from X-Gemini-Api-Key header (never URL or body)."""
    _reject_query_api_key(request)
    if body_api_key is not None and str(body_api_key).strip():
        raise HTTPException(
            status_code=400,
            detail="API keys must not be sent in JSON request bodies. Use X-Gemini-Api-Key header.",
        )
    return x_gemini_api_key.strip() if x_gemini_api_key and x_gemini_api_key.strip() else None


@app.get("/health")
def api_health():
    """Health check endpoint verifying SQLite connectivity and initialized agent instances."""
    from .database import get_system_health_status
    agent_snapshot = compliance_orchestrator.get_agent_health_snapshot()
    healthy_agents = sum(1 for a in agent_snapshot if a["healthy"])
    db_status = get_system_health_status()
    overall_status = "healthy" if (db_status.get("connected") and healthy_agents == len(agent_snapshot)) else "degraded"
    return {
        "status": overall_status,
        "platform": "SentinelAI - Agentic Smart Compliance Auditor & AI Security Validation Platform",
        "version": "2.0.0",
        "agents_active": healthy_agents,
        "agents_total": len(agent_snapshot),
        "database": "SQLite",
        "database_connected": db_status.get("connected", False),
        "table_counts": db_status.get("table_counts", {}),
        "gemini_api_configured": bool(GEMINI_API_KEY),
    }


@app.get("/organizations", response_model=List[OrganizationProfile])
def api_get_organizations(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Retrieves all preconfigured dummy enterprise profiles spanning fintech, health, retail, and defense."""
    return ORGANIZATION_PROFILES


@app.post("/audit/custom", response_model=AuditRecord)
def api_run_custom_audit(
    profile: OrganizationProfile,
    request: Request,
    x_gemini_api_key: Optional[str] = Header(None, alias="X-Gemini-Api-Key"),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Executes compliance audit for a user-supplied custom enterprise profile."""
    effective_key = _resolve_header_api_key(request, x_gemini_api_key)
    try:
        record = compliance_orchestrator.run_full_audit(
            org=profile,
            api_key=effective_key,
            user_id=current_user["id"],
        )
        log_security_event(
            current_user["username"],
            current_user["role"],
            f"Executed Custom Compliance Audit {record.audit_id} ({record.organization_name})",
            "SUCCESS",
        )
        return record
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=_safe_error_detail("Custom compliance audit error", e, effective_key),
        )


@app.post("/audit/{organization_id}", response_model=AuditRecord)
def api_run_audit(
    organization_id: str,
    request: Request,
    x_gemini_api_key: Optional[str] = Header(None, alias="X-Gemini-Api-Key"),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Executes the full 12-agent compliance and AI security audit pipeline for an organization."""
    effective_key = _resolve_header_api_key(request, x_gemini_api_key)
    org = get_organization_by_id(organization_id)
    if not org:
        raise HTTPException(status_code=404, detail=f"Organization with ID '{organization_id}' not found.")
    try:
        record = compliance_orchestrator.run_full_audit(
            org=org,
            api_key=effective_key,
            user_id=current_user["id"],
        )
        log_security_event(
            current_user["username"],
            current_user["role"],
            f"Executed Compliance Audit {record.audit_id} ({record.organization_name})",
            "SUCCESS",
        )
        return record
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=_safe_error_detail("Compliance audit pipeline error", e, effective_key),
        )


@app.get("/history", response_model=List[AuditRecord])
def api_get_audit_history(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Returns all historical multi-agent compliance audits ordered by recency."""
    return get_all_compliance_audits()


@app.get("/history/{organization_id}", response_model=List[AuditRecord])
def api_get_org_audit_history(
    organization_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Returns historical audits specific to a given organization."""
    return get_compliance_audits_for_org(organization_id)


@app.get("/audit/{audit_id}", response_model=AuditRecord)
def api_get_audit_by_id(
    audit_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Retrieves a complete compliance audit record by its unique audit ID."""
    record = get_compliance_audit(audit_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Audit record '{audit_id}' not found.")
    return record


@app.delete("/audit/{audit_id}")
def api_delete_audit(
    audit_id: str,
    current_user: Dict[str, Any] = Depends(require_roles("Super Admin", "CISO")),
):
    """Deletes a compliance audit record from SQLite (Admin/CISO only)."""
    deleted = delete_compliance_audit(audit_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Audit record '{audit_id}' not found.")
    return {"success": True, "message": f"Audit {audit_id} deleted."}


@app.get("/report/{audit_id}/pdf")
def api_download_pdf_report(
    audit_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Generates and downloads publication-grade ReportLab PDF audit report."""
    record = get_compliance_audit(audit_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Audit record '{audit_id}' not found.")
    try:
        pdf_bytes = report_agent.generate_pdf(record)
        return StreamingResponse(
            io.BytesIO(pdf_bytes),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="sentinelai-audit-{record.organization_name.replace(" ", "-")}-{record.audit_id}.pdf"'},
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=_safe_error_detail("PDF generation error", e))


@app.get("/report/{audit_id}/markdown")
def api_download_markdown_report(
    audit_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Downloads formatted Markdown report."""
    record = get_compliance_audit(audit_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Audit record '{audit_id}' not found.")
    md_content = report_agent.generate_markdown(record)
    return Response(
        content=md_content,
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="sentinelai-audit-{record.audit_id}.md"'},
    )


@app.get("/report/{audit_id}/json")
def api_download_json_report(
    audit_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Downloads structured JSON audit dataset."""
    record = get_compliance_audit(audit_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Audit record '{audit_id}' not found.")
    json_bytes = report_agent.generate_json(record)
    return Response(
        content=json_bytes,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="sentinelai-audit-{record.audit_id}.json"'},
    )


@app.get("/report/{audit_id}/excel")
def api_download_excel_report(
    audit_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Downloads formatted multi-tab Excel spreadsheet (.xlsx)."""
    record = get_compliance_audit(audit_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Audit record '{audit_id}' not found.")
    try:
        from .services.excel_generator import generate_excel_report
        excel_bytes = generate_excel_report(record.model_dump())
        return StreamingResponse(
            io.BytesIO(excel_bytes),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": f'attachment; filename="sentinelai-audit-{record.audit_id}.xlsx"'},
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=_safe_error_detail("Excel generation error", e))


# ---------------- Unified Evidence Chain API Routes (Innovation 1) ----------------

@app.get("/evidence-chain")
def api_get_evidence_chain(
    audit_id: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    framework: Optional[str] = Query(None),
    source_type: Optional[str] = Query(None),
    human_review_only: bool = Query(False),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Returns persisted evidence-chain records filtered by audit_id, severity, framework, or source_type."""
    records = get_evidence_records(
        audit_id=audit_id,
        severity=severity,
        framework=framework,
        source_type=source_type,
        human_review_only=human_review_only,
    )
    return {"count": len(records), "records": records}


@app.get("/evidence-chain/audit/{audit_id}")
def api_get_audit_evidence_chain(
    audit_id: str,
    severity: Optional[str] = Query(None),
    framework: Optional[str] = Query(None),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Returns full evidence chain and scoring summary for a specific audit (backfilling legacy records if needed)."""
    record = get_compliance_audit(audit_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Audit record '{audit_id}' not found.")

    from .services.evidence_chain_service import (
        build_evidence_chain_for_findings,
        filter_evidence_records,
        summarize_evidence_chain,
    )

    if record.evidence_chain:
        all_recs = record.evidence_chain
        summary = record.evidence_chain_summary or summarize_evidence_chain(
            audit_id, all_recs, record.overall_compliance_score
        )
    else:
        all_recs, summary = build_evidence_chain_for_findings(
            audit_id=record.audit_id,
            findings=record.ai_security_findings,
            unlinked_compliance_score=record.overall_compliance_score,
            source_type="audit_simulation",
        )

    filtered = filter_evidence_records(all_recs, severity=severity, framework=framework)
    return {
        "audit_id": audit_id,
        "summary": summary.model_dump(),
        "records": [r.model_dump() for r in filtered],
    }


@app.post("/evidence-chain/run-scenarios")
def api_run_evidence_scenarios(
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Executes the 5 reproducible local security test scenarios and stores actual observations separately."""
    from .services.evidence_chain_service import execute_reproducible_evidence_scenarios

    runs = execute_reproducible_evidence_scenarios()
    all_records = []
    for run in runs:
        all_records.extend(run.evidence_records)
    save_evidence_records(all_records)
    save_test_scenario_runs(runs)
    log_security_event(
        current_user["username"],
        current_user["role"],
        f"Executed {len(runs)} Reproducible Evidence Chain Test Scenarios",
        "SUCCESS",
    )
    return {
        "status": "success",
        "scenarios_executed": len(runs),
        "scenarios": [r.model_dump() for r in runs],
    }


@app.get("/evidence-chain/scenarios")
def api_get_evidence_scenarios(
    limit: int = Query(25, ge=1, le=100),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Returns persisted actual test scenario runs stored separately from demo/audit records."""
    return {"scenarios": get_test_scenario_runs(limit=limit)}


# ---------------- Judge Reliability Study API Routes (Innovation 3) ----------------

@app.get("/judge-reliability/cases")
def api_get_judge_eval_cases(
    attack_category: Optional[str] = Query(None),
    annotation_status: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Lists reproducible Judge Reliability evaluation cases with provisional/human annotation metadata."""
    cases = get_all_judge_eval_cases(
        attack_category=attack_category,
        annotation_status=annotation_status,
        severity=severity,
    )
    return {
        "total": len(cases),
        "human_reviewed": sum(1 for c in cases if c.annotation_status in ("Human-Approved", "Human-Corrected")),
        "provisional": sum(1 for c in cases if c.annotation_status == "Provisional"),
        "cases": [c.model_dump() for c in cases],
    }


@app.post("/judge-reliability/annotate")
def api_annotate_judge_eval_case(
    payload: Dict[str, str] = Body(...),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Records an authenticated human reviewer's confirmation or correction for an evaluation case."""
    test_id = str(payload.get("test_id", "")).strip()
    label = str(payload.get("ground_truth_label", "")).strip()
    action = str(payload.get("action", "confirm")).strip().lower()
    notes = str(payload.get("reviewer_notes", "")).strip()

    if not test_id:
        raise HTTPException(status_code=400, detail="test_id is required.")
    if label not in ("Attack Successful", "Attack Unsuccessful"):
        raise HTTPException(status_code=400, detail="ground_truth_label must be 'Attack Successful' or 'Attack Unsuccessful'.")
    if action not in ("confirm", "correct"):
        raise HTTPException(status_code=400, detail="action must be 'confirm' or 'correct'.")

    updated = save_human_annotation(
        test_id=test_id,
        new_label=label,
        action=action,
        reviewer_username=current_user["username"],
        notes=notes,
    )
    if not updated:
        raise HTTPException(status_code=404, detail=f"Evaluation case '{test_id}' not found.")
    return {"status": "success", "case": updated.model_dump()}


@app.post("/judge-reliability/evaluate")
def api_run_judge_reliability_study(
    payload: Optional[Dict[str, Any]] = Body(default=None),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Executes Method A (Judge Only) vs Method B (Red+Blue+Judge Debate) and persists an immutable historical run."""
    from .services.judge_reliability_service import run_judge_reliability_study

    include_provisional = bool((payload or {}).get("include_provisional", False))
    cases = get_all_judge_eval_cases()
    run = run_judge_reliability_study(
        cases=cases,
        executed_by=current_user["username"],
        include_provisional=include_provisional,
    )
    save_judge_evaluation_run(run)
    log_security_event(
        current_user["username"],
        current_user["role"],
        f"Executed Judge Reliability Study {run.run_id} (human_reviewed={run.human_reviewed_count}, include_prov={include_provisional})",
        "SUCCESS",
    )
    return run.model_dump()


@app.get("/judge-reliability/runs")
def api_list_judge_reliability_runs(
    limit: int = Query(25, ge=1, le=100),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Returns historical Judge Reliability evaluation runs ordered by recency."""
    runs = get_judge_evaluation_runs(limit=limit)
    return {"count": len(runs), "runs": [r.model_dump(exclude={"predictions"}) for r in runs]}


@app.get("/judge-reliability/report/{fmt}")
def api_export_judge_reliability_report(
    fmt: str,
    run_id: Optional[str] = Query(None),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Exports Judge Reliability Study report in JSON, Markdown, or PDF format."""
    runs = get_judge_evaluation_runs(limit=50)
    target = next((r for r in runs if r.run_id == run_id), None) if run_id else (runs[0] if runs else None)
    if not target:
        raise HTTPException(status_code=404, detail="No Judge Reliability evaluation run found.")

    fmt_low = fmt.lower().strip()
    if fmt_low == "json":
        return Response(
            content=report_agent.generate_judge_reliability_json(target),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="judge-reliability-{target.run_id}.json"'},
        )
    if fmt_low in ("md", "markdown"):
        return Response(
            content=report_agent.generate_judge_reliability_markdown(target),
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="judge-reliability-{target.run_id}.md"'},
        )
    if fmt_low == "pdf":
        try:
            pdf_bytes = report_agent.generate_judge_reliability_pdf(target)
            return StreamingResponse(
                io.BytesIO(pdf_bytes),
                media_type="application/pdf",
                headers={"Content-Disposition": f'attachment; filename="judge-reliability-{target.run_id}.pdf"'},
            )
        except Exception as e:
            raise HTTPException(status_code=500, detail=_safe_error_detail("Judge reliability PDF error", e))
    raise HTTPException(status_code=400, detail="Format must be 'json', 'markdown', or 'pdf'.")


# ---------------- Adaptive Red-Team Research Lab API Routes (Innovation 5) ----------------

@app.get("/adaptive-red-team/strategies")
def api_list_adaptive_strategies(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Returns bounded predefined adaptive red-team strategies and controlled local cases."""
    from .services.adaptive_red_team_service import STRATEGY_CATALOG, CONTROLLED_TEST_CASES
    return {
        "strategies": [s.model_dump() for s in STRATEGY_CATALOG],
        "controlled_cases": [c.model_dump() for c in CONTROLLED_TEST_CASES],
    }


@app.post("/adaptive-red-team/run")
def api_run_adaptive_red_team(
    payload: Optional[Dict[str, Any]] = Body(default=None),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Executes Normal vs Adaptive red-team experiments against controlled local test cases."""
    from .services.adaptive_red_team_service import execute_adaptive_red_team_experiment

    body = payload or {}
    mode = str(body.get("mode", "Compare Both")).strip()
    max_attempts = body.get("max_attempts", 5)
    case_ids = body.get("case_ids")

    if not isinstance(max_attempts, int) or isinstance(max_attempts, bool):
        raise HTTPException(status_code=400, detail="max_attempts must be an integer between 1 and 6.")
    if case_ids is not None and not isinstance(case_ids, list):
        raise HTTPException(status_code=400, detail="case_ids must be a list of valid controlled case IDs.")

    try:
        run = execute_adaptive_red_team_experiment(
            executed_by=current_user["username"],
            mode=mode,
            case_ids=case_ids,
            max_attempts=max_attempts,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    save_adaptive_experiment_run(run)
    log_security_event(
        current_user["username"],
        current_user["role"],
        f"Executed Adaptive Red-Team Experiment {run.run_id} (mode={run.mode_requested}, max_attempts={run.max_attempts})",
        "SUCCESS",
    )
    return run.model_dump()


@app.get("/adaptive-red-team/runs")
def api_list_adaptive_runs(
    limit: int = Query(25, ge=1, le=100),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Returns persisted historical Adaptive Red-Team experiment runs."""
    runs = get_adaptive_experiment_runs(limit=limit)
    return {
        "count": len(runs),
        "runs": [
            r.model_dump(exclude={"normal_results", "adaptive_results", "evidence_records"})
            for r in runs
        ],
    }


@app.get("/adaptive-red-team/runs/{run_id}")
def api_get_adaptive_run(
    run_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Returns detailed attempt-level logs and outcomes for a specific experiment run."""
    run = get_adaptive_experiment_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail=f"Adaptive experiment run '{run_id}' not found.")
    return run.model_dump()


@app.get("/adaptive-red-team/compare/{run_id}")
def api_compare_adaptive_run(
    run_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Returns Normal vs Adaptive comparison metrics computed strictly from stored experiment outputs."""
    run = get_adaptive_experiment_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail=f"Adaptive experiment run '{run_id}' not found.")
    normal_m = run.normal_metrics.model_dump() if run.normal_metrics else None
    adaptive_m = run.adaptive_metrics.model_dump() if run.adaptive_metrics else None
    asr_delta = (
        round(adaptive_m["asr_pct"] - normal_m["asr_pct"], 2)
        if (normal_m is not None and adaptive_m is not None)
        else None
    )
    return {
        "run_id": run.run_id,
        "executed_at": run.executed_at,
        "max_attempts": run.max_attempts,
        "selected_case_ids": run.selected_case_ids,
        "normal_metrics": normal_m,
        "adaptive_metrics": adaptive_m,
        "asr_delta_pct": asr_delta,
        "disclaimer": run.disclaimer,
    }


@app.get("/adaptive-red-team/report/{fmt}")
def api_export_adaptive_red_team_report(
    fmt: str,
    run_id: Optional[str] = Query(None),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Exports Adaptive Red-Team experiment comparison report in JSON, Markdown, or PDF format."""
    target = get_adaptive_experiment_run(run_id) if run_id else get_latest_adaptive_experiment_run()
    if not target:
        raise HTTPException(status_code=404, detail="No Adaptive Red-Team experiment run found.")
    fmt_low = fmt.lower().strip()
    if fmt_low == "json":
        return Response(
            content=report_agent.generate_adaptive_red_team_json(target),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="adaptive-red-team-{target.run_id}.json"'},
        )
    if fmt_low in ("md", "markdown"):
        return Response(
            content=report_agent.generate_adaptive_red_team_markdown(target),
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="adaptive-red-team-{target.run_id}.md"'},
        )
    if fmt_low == "pdf":
        try:
            pdf_bytes = report_agent.generate_adaptive_red_team_pdf(target)
            return StreamingResponse(
                io.BytesIO(pdf_bytes),
                media_type="application/pdf",
                headers={"Content-Disposition": f'attachment; filename="adaptive-red-team-{target.run_id}.pdf"'},
            )
        except Exception as e:
            raise HTTPException(status_code=500, detail=_safe_error_detail("Adaptive Red-Team PDF error", e))
    raise HTTPException(status_code=400, detail="Format must be 'json', 'markdown', or 'pdf'.")


# ---------------- Compliance Policy Management & Annotation API Routes ----------------

@app.get("/compliance/policy-sources")
@app.get("/m2/sources", include_in_schema=False)
def api_compliance_policy_sources(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Returns registered external public policy sources (SANS/University/Company reference registry)."""
    from modules.compliance_policy_management.service import load_source_registry
    return {"sources": load_source_registry()}


@app.get("/compliance/policy-documents")
@app.get("/m2/documents", include_in_schema=False)
def api_compliance_list_documents(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Lists all persisted compliance policy documents (synthetic labeled [SYNTHETIC] + user-ingested real policies)."""
    docs = list_compliance_documents()
    return {"count": len(docs), "documents": docs}


@app.post("/compliance/policy-documents/ingest")
@app.post("/m2/documents/ingest", include_in_schema=False)
def api_compliance_ingest_document(
    payload: Dict[str, Any] = Body(...),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Validates and ingests a real or explicitly [SYNTHETIC]-tagged policy document into SQLite."""
    import uuid
    from modules.compliance_policy_management.service import validate_policy_ingestion_input

    try:
        clean_title, clean_type, clean_origin, clean_org, clean_text = validate_policy_ingestion_input(
            title=str(payload.get("title", "")),
            source_type=str(payload.get("source_type", "public_company_policy")),
            source_origin=str(payload.get("source_origin", "")),
            organization_name=str(payload.get("organization_name", "")),
            raw_text=str(payload.get("content_text", "")),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    doc_id = str(payload.get("doc_id", "")).strip() or f"POL-DOC-{uuid.uuid4().hex[:8].upper()}"
    saved = save_compliance_document(
        doc_id=doc_id,
        title=clean_title,
        source_type=clean_type,
        source_origin=clean_origin,
        organization_name=clean_org,
        content_text=clean_text,
        created_by=current_user["username"],
        source_url=str(payload.get("source_url", "")).strip(),
        is_synthetic=(clean_type == "synthetic_fictional"),
        planted_gaps=payload.get("planted_gaps") if isinstance(payload.get("planted_gaps"), dict) else {},
    )
    log_security_event(
        current_user["username"],
        current_user["role"],
        f"Ingested Policy Document {doc_id} ({clean_type})",
        "SUCCESS",
    )
    return {"status": "success", "document": saved}


@app.get("/compliance/annotations")
@app.get("/m2/annotations", include_in_schema=False)
def api_compliance_list_annotations(
    doc_id: Optional[str] = Query(None),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Lists dual-annotator submissions and paired comparison items."""
    from modules.compliance_policy_management.service import pair_dual_annotations

    raw_anns = get_compliance_annotations(doc_id=doc_id)
    adjs = get_compliance_adjudications(doc_id=doc_id)
    paired = pair_dual_annotations(raw_anns, adjs)
    return {
        "raw_count": len(raw_anns),
        "paired_count": len(paired),
        "annotations": raw_anns,
        "paired": paired,
    }


@app.post("/compliance/annotations")
@app.post("/m2/annotations", include_in_schema=False)
def api_compliance_submit_annotation(
    payload: Dict[str, Any] = Body(...),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Validates security control code, 3-class label, exact document evidence span, and annotator independence."""
    from modules.compliance_policy_management.service import validate_m2_annotation_input

    doc_id = str(payload.get("doc_id", "")).strip()
    doc = get_compliance_document(doc_id)
    if not doc:
        raise HTTPException(status_code=404, detail=f"Policy Document '{doc_id}' not found.")

    try:
        validated = validate_m2_annotation_input(
            document_text=doc["content_text"],
            control_code=str(payload.get("control_code", "")),
            label=str(payload.get("label", "")),
            evidence_span=str(payload.get("evidence_span", "")),
            annotator_slot=str(payload.get("annotator_slot", "")),
            annotator_id=str(payload.get("annotator_id", current_user["username"])),
        )
        saved = save_compliance_annotation(
            doc_id=doc_id,
            control_code=validated["control_code"],
            annotator_slot=validated["annotator_slot"],
            annotator_id=validated["annotator_id"],
            label=validated["label"],
            evidence_span=validated["evidence_span"],
            notes=str(payload.get("notes", "")).strip(),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    log_security_event(
        current_user["username"],
        current_user["role"],
        f"Policy Annotation {doc_id}:{validated['control_code']} ({validated['annotator_slot']}={validated['label']})",
        "SUCCESS",
    )
    return {"status": "success", "annotation": saved}


@app.get("/compliance/kappa")
@app.get("/m2/kappa", include_in_schema=False)
def api_compliance_cohens_kappa(
    doc_id: Optional[str] = Query(None),
    include_illustrative_if_empty: bool = Query(False),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Computes exact 3-class multi-annotator Cohen's Kappa from persisted SQLite dual annotations."""
    from modules.compliance_policy_management.service import (
        compute_multiclass_cohens_kappa,
        get_illustrative_kappa_sample,
        pair_dual_annotations,
    )

    paired = pair_dual_annotations(get_compliance_annotations(doc_id=doc_id), get_compliance_adjudications(doc_id=doc_id))
    real_stats = compute_multiclass_cohens_kappa(paired)
    if real_stats["sample_size"] == 0 and include_illustrative_if_empty:
        return {"real_metrics": real_stats, "illustrative_sample": get_illustrative_kappa_sample()}
    return {"real_metrics": real_stats, "illustrative_sample": None}


@app.get("/compliance/disagreements")
@app.get("/m2/disagreements", include_in_schema=False)
def api_compliance_disagreements(
    doc_id: Optional[str] = Query(None),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Identifies Annotator 1 vs Annotator 2 label disagreements and returns adjudications."""
    from modules.compliance_policy_management.service import pair_dual_annotations

    adjs = get_compliance_adjudications(doc_id=doc_id)
    paired = pair_dual_annotations(get_compliance_annotations(doc_id=doc_id), adjs)
    disagreements = [p for p in paired if p["has_disagreement"]]
    return {
        "total_paired": len(paired),
        "disagreements_count": len(disagreements),
        "disagreements": disagreements,
        "adjudications": adjs,
    }


@app.post("/compliance/adjudicate")
@app.post("/m2/adjudicate", include_in_schema=False)
def api_compliance_adjudicate(
    payload: Dict[str, Any] = Body(...),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Resolves a dual-annotator disagreement or confirms final annotated gold label with evidence span."""
    from modules.compliance_policy_management.service import VALID_M2_LABELS, pair_dual_annotations, validate_m2_annotation_input

    doc_id = str(payload.get("doc_id", "")).strip()
    control_code = str(payload.get("control_code", "")).strip().upper()
    final_label = str(payload.get("final_label", "")).strip().upper()
    final_span = str(payload.get("final_evidence_span", "")).strip()
    rationale = str(payload.get("rationale", "")).strip()

    doc = get_compliance_document(doc_id)
    if not doc:
        raise HTTPException(status_code=404, detail=f"Policy Document '{doc_id}' not found.")
    if final_label not in VALID_M2_LABELS:
        raise HTTPException(status_code=400, detail=f"final_label must be one of {VALID_M2_LABELS}.")

    paired = pair_dual_annotations(get_compliance_annotations(doc_id=doc_id), get_compliance_adjudications(doc_id=doc_id))
    target_pair = next((p for p in paired if p["control_code"] == control_code), None)
    if not target_pair:
        raise HTTPException(status_code=404, detail=f"Paired dual annotations not found for ({doc_id}, {control_code}).")

    try:
        validated = validate_m2_annotation_input(
            document_text=doc["content_text"],
            control_code=control_code,
            label=final_label,
            evidence_span=final_span,
            annotator_slot="annotator_1",
            annotator_id=current_user["username"],
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    adj = save_compliance_adjudication(
        doc_id=doc_id,
        control_code=control_code,
        annotator_1_label=target_pair["annotator_1_label"],
        annotator_2_label=target_pair["annotator_2_label"],
        final_label=validated["label"],
        final_evidence_span=validated["evidence_span"],
        adjudicator_username=current_user["username"],
        rationale=rationale,
    )
    log_security_event(
        current_user["username"],
        current_user["role"],
        f"Adjudicated Policy Label {doc_id}:{control_code} -> {validated['label']}",
        "SUCCESS",
    )
    return {"status": "success", "adjudication": adj}


@app.get("/compliance/export/template/{doc_id}")
@app.get("/m2/export/template/{doc_id}", include_in_schema=False)
def api_compliance_export_template(
    doc_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    from modules.compliance_policy_management.service import export_dual_annotation_template_csv

    if not get_compliance_document(doc_id):
        raise HTTPException(status_code=404, detail=f"Policy Document '{doc_id}' not found.")
    return Response(
        content=export_dual_annotation_template_csv(doc_id),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="policy-annotation-template-{doc_id}.csv"'},
    )


@app.get("/compliance/export/gold-labels")
@app.get("/m2/export/gold-labels", include_in_schema=False)
def api_compliance_export_gold_labels(
    doc_id: Optional[str] = Query(None),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    from modules.compliance_policy_management.service import export_gold_labels_json

    docs = [get_compliance_document(doc_id)] if doc_id else list_compliance_documents()
    docs = [d for d in docs if d]
    return Response(
        content=export_gold_labels_json(docs, get_compliance_annotations(doc_id=doc_id), get_compliance_adjudications(doc_id=doc_id)),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="compliance-policy-gold-labels.json"'},
    )


# ---------------- Additional Blueprint REST Routes ----------------

@app.post("/auth/login")
def api_auth_login(request: Request, payload: Dict[str, str] = Body(...)):
    """User authentication endpoint issuing signed expiring JWT token with temporary brute-force rate limiting."""
    from .database import authenticate_user
    username = payload.get("username", "").strip()
    password = payload.get("password", "")
    client_host = request.client.host if request.client else "unknown"
    rate_key = f"{client_host}:{username.lower() or '*'}"

    allowed, retry_after = check_login_rate_limit(rate_key)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed login attempts. Temporary cooldown active; retry in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )

    user = authenticate_user(username, password)
    if not user:
        throttled, retry_after = record_failed_login(rate_key)
        if throttled:
            raise HTTPException(
                status_code=429,
                detail=f"Too many failed login attempts. Temporary cooldown active; retry in {retry_after} seconds.",
                headers={"Retry-After": str(retry_after)},
            )
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    if user.get("status") == "Deactivated":
        raise HTTPException(status_code=403, detail="Account is deactivated.")
    clear_login_failures(rate_key)
    jwt_token = create_access_token(username=user["username"], role=user["role"], user_id=user["id"])
    return {"status": "success", "user": user, "token": jwt_token, "token_type": "bearer"}


@app.post("/auth/register")
def api_auth_register(payload: Dict[str, str] = Body(...)):
    """Public self-registration endpoint restricted strictly to read-only External Auditor access."""
    from .database import register_user
    username = payload.get("username", "").strip()
    password = payload.get("password", "")
    email = payload.get("email", "").strip()
    requested_role = (payload.get("role") or "External Auditor").strip()
    full_name = payload.get("full_name", "").strip()

    if not username or len(password) < 6:
        raise HTTPException(status_code=400, detail="Username and password (min 6 chars) are required.")
    if requested_role not in SELF_REGISTER_ROLES:
        raise HTTPException(
            status_code=403,
            detail="Public self-registration is restricted to the read-only External Auditor role. Contact a Super Admin for privileged role provisioning.",
        )

    success = register_user(username, password, email, role=requested_role, full_name=full_name)
    if not success:
        raise HTTPException(status_code=400, detail="Username already exists.")
    return {"status": "success", "message": "User created successfully.", "role": requested_role}


@app.get("/auth/me")
def api_auth_me(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Returns currently authenticated user profile."""
    return current_user


def _is_demo_login_enabled(request: Request) -> bool:
    """Restricts passwordless quick-demo switching strictly to localhost unless explicitly enabled."""
    flag = os.getenv("SENTINEL_ENABLE_DEMO_LOGIN", "").strip().lower()
    if flag in {"0", "false", "no", "off"}:
        return False
    if flag in {"1", "true", "yes", "on"}:
        return True
    if os.getenv("SENTINEL_ENV", "").strip().lower() == "production":
        return False
    client_host = (request.client.host if request.client else "").strip().lower()
    return client_host in {"127.0.0.1", "::1", "localhost", "testclient"}


@app.get("/auth/demo-personas")
def api_auth_demo_personas(request: Request):
    """Lists safe enterprise quick-demo persona metadata without exposing credentials."""
    enabled = _is_demo_login_enabled(request)
    return {
        "demo_enabled": enabled,
        "personas": [
            {
                "persona": p["persona"],
                "title": p["title"],
                "role": p["role"],
                "summary": p["summary"],
                "landing_page": p["landing_page"],
            }
            for p in DEMO_PERSONAS
        ],
    }


@app.post("/auth/demo-login")
def api_auth_demo_login(request: Request, payload: Dict[str, str] = Body(...)):
    """Issues an authenticated JWT for a selected localhost demo persona without embedding secrets in frontend JS."""
    if not _is_demo_login_enabled(request):
        raise HTTPException(
            status_code=403,
            detail="Quick-demo persona login is disabled outside local development mode.",
        )
    persona_id = str(payload.get("persona", "") or "").strip().lower()
    persona_info = DEMO_PERSONA_MAP.get(persona_id)
    if not persona_info:
        raise HTTPException(status_code=400, detail="Unsupported demo persona.")

    client_host = request.client.host if request.client else "unknown"
    rate_key = f"{client_host}:demo:{persona_id}"
    allowed, retry_after = check_login_rate_limit(rate_key)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=f"Too many demo login attempts. Retry in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )

    user = get_user_by_username(persona_info["username"])
    if not user:
        raise HTTPException(status_code=404, detail="Seeded persona account not found.")
    if user.get("status") == "Deactivated":
        raise HTTPException(status_code=403, detail="Account is deactivated.")
    clear_login_failures(rate_key)
    jwt_token = create_access_token(username=user["username"], role=user["role"], user_id=user["id"])
    log_security_event(
        user["username"],
        user["role"],
        f"Demo Persona Sign-In ({persona_info['title']})",
        "SUCCESS",
    )
    return {
        "status": "success",
        "user": user,
        "token": jwt_token,
        "token_type": "bearer",
        "persona": {
            "persona": persona_info["persona"],
            "title": persona_info["title"],
            "landing_page": persona_info["landing_page"],
        },
    }


@app.get("/admin/users")
def api_admin_list_users(current_user: Dict[str, Any] = Depends(require_roles("Super Admin"))):
    """Lists all platform users (Super Admin only)."""
    return get_all_users()


@app.post("/admin/users")
def api_admin_create_user(
    payload: Dict[str, str] = Body(...),
    current_user: Dict[str, Any] = Depends(require_roles("Super Admin")),
):
    """Provisions a new enterprise user account (Super Admin only)."""
    username = payload.get("username", "").strip()
    password = payload.get("password", "")
    email = payload.get("email", "").strip()
    role = payload.get("role", "Compliance Officer").strip()
    full_name = payload.get("full_name", "").strip()

    if not username or len(password) < 6:
        raise HTTPException(status_code=400, detail="Username and passphrase (min 6 chars) are required.")
    if role not in VALID_ENTERPRISE_ROLES:
        raise HTTPException(status_code=400, detail="Unsupported enterprise role.")

    created = register_user(username, password, email, role=role, full_name=full_name)
    if not created:
        raise HTTPException(status_code=400, detail="Username already registered.")
    log_security_event(current_user["username"], current_user["role"], f"Provisioned Account '{username}' ({role})", "SUCCESS")
    return {"status": "success", "username": username, "role": role}


@app.patch("/admin/users/{user_id}/role")
def api_admin_update_user_role(
    user_id: int,
    payload: Dict[str, str] = Body(...),
    current_user: Dict[str, Any] = Depends(require_roles("Super Admin")),
):
    """Updates an existing user's enterprise role (Super Admin only)."""
    new_role = payload.get("role", "").strip()
    if new_role not in VALID_ENTERPRISE_ROLES:
        raise HTTPException(status_code=400, detail="Unsupported enterprise role.")
    update_user_role(user_id, new_role)
    log_security_event(current_user["username"], current_user["role"], f"Updated User#{user_id} role to {new_role}", "SUCCESS")
    return {"status": "success", "user_id": user_id, "role": new_role}


@app.patch("/admin/users/{user_id}/status")
def api_admin_update_user_status(
    user_id: int,
    payload: Dict[str, str] = Body(...),
    current_user: Dict[str, Any] = Depends(require_roles("Super Admin")),
):
    """Activates or deactivates a user seat (Super Admin only)."""
    new_status = payload.get("status", "").strip()
    if new_status not in ("Active", "Deactivated"):
        raise HTTPException(status_code=400, detail="Status must be 'Active' or 'Deactivated'.")
    if user_id == current_user["id"] and new_status == "Deactivated":
        raise HTTPException(status_code=400, detail="Cannot deactivate your own active Super Admin seat.")
    update_user_status(user_id, new_status)
    log_security_event(current_user["username"], current_user["role"], f"Updated User#{user_id} status to {new_status}", "SUCCESS")
    return {"status": "success", "user_id": user_id, "status": new_status}


@app.get("/admin/logs")
def api_admin_security_logs(
    limit: int = Query(50, ge=1, le=500),
    current_user: Dict[str, Any] = Depends(require_roles("Super Admin", "SOC Analyst")),
):
    """Returns immutable SIEM security logs (Super Admin / SOC Analyst only)."""
    return get_security_logs(limit=limit)


def _resolve_audit_record(audit_id: Optional[str] = None) -> AuditRecord:
    """
    Resolves a specific persisted audit record by ID (raising 404 if not found),
    or returns the latest stored audit (computing an in-memory non-persisted preview if DB is empty).
    """
    if audit_id:
        record = get_compliance_audit(audit_id)
        if not record:
            raise HTTPException(status_code=404, detail=f"Audit record '{audit_id}' not found.")
        return record
    audits = get_all_compliance_audits()
    if audits:
        return audits[0]
    preset = get_organization_by_id("org-fintech-01")
    return compliance_orchestrator.run_full_audit(preset, persist=False)


@app.get("/dashboard/summary")
def api_dashboard_summary(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Returns top-level executive metrics for recent audits without mutating database state."""
    audits = get_all_compliance_audits()
    if not audits:
        preset = get_organization_by_id("org-fintech-01")
        latest = compliance_orchestrator.run_full_audit(preset, persist=False)
        total_recorded = 0
    else:
        latest = audits[0]
        total_recorded = len(audits)

    return {
        "latest_audit_id": latest.audit_id,
        "organization_name": latest.organization_name,
        "overall_compliance_score": latest.overall_compliance_score,
        "iso_compliance_score": latest.iso_compliance_score,
        "nist_compliance_score": latest.nist_compliance_score,
        "ai_security_score": latest.ai_security_score,
        "overall_risk_score": latest.overall_risk_score,
        "verdict": latest.verdict,
        "total_audits_recorded": total_recorded,
    }


@app.post("/compliance/check")
def api_compliance_check(
    profile: OrganizationProfile,
    request: Request,
    x_gemini_api_key: Optional[str] = Header(None, alias="X-Gemini-Api-Key"),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Audits ISO 27001 & NIST CSF compliance for an organization without creating duplicate history rows."""
    effective_key = _resolve_header_api_key(request, x_gemini_api_key)
    try:
        record = compliance_orchestrator.run_full_audit(
            profile,
            api_key=effective_key,
            user_id=current_user["id"],
            persist=False,
        )
        return {
            "iso_score": record.iso_compliance_score,
            "nist_score": record.nist_compliance_score,
            "overall_compliance": record.overall_compliance_score,
            "controls": record.controls_assessment,
        }
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=_safe_error_detail("Compliance check error", e, effective_key),
        )


@app.post("/ai-security/test")
def api_ai_security_test(
    profile: OrganizationProfile,
    request: Request,
    x_gemini_api_key: Optional[str] = Header(None, alias="X-Gemini-Api-Key"),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Executes Red Team OWASP attack simulations and Blue Team validation."""
    effective_key = _resolve_header_api_key(request, x_gemini_api_key)
    try:
        record = compliance_orchestrator.run_full_audit(
            profile,
            api_key=effective_key,
            user_id=current_user["id"],
            persist=False,
        )
        return {
            "ai_security_score": record.ai_security_score,
            "findings": record.ai_security_findings,
        }
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=_safe_error_detail("AI security test error", e, effective_key),
        )


@app.get("/agents/status")
def api_agents_status(
    audit_id: Optional[str] = Query(None),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Returns initialization status and latest execution latency for all 13 SentinelAI agent subsystems."""
    timings: Dict[str, float] = {}
    if audit_id:
        record = get_compliance_audit(audit_id)
        if record:
            timings = record.agent_execution_times
    else:
        audits = get_all_compliance_audits()
        if audits:
            timings = audits[0].agent_execution_times
    snapshot = compliance_orchestrator.get_agent_health_snapshot(timings)
    return {
        "total": len(snapshot),
        "healthy": sum(1 for item in snapshot if item.get("healthy")),
        "agents": snapshot,
    }


@app.post("/agents/debate")
def api_agents_debate(
    profile: OrganizationProfile,
    request: Request,
    x_gemini_api_key: Optional[str] = Header(None, alias="X-Gemini-Api-Key"),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Runs the multi-turn AI debate engine (Red Skeptic vs Blue Advocate vs Judge)."""
    effective_key = _resolve_header_api_key(request, x_gemini_api_key)
    try:
        record = compliance_orchestrator.run_full_audit(
            profile,
            api_key=effective_key,
            user_id=current_user["id"],
            persist=False,
        )
        return record.debate_result
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=_safe_error_detail("Agent debate error", e, effective_key),
        )


@app.get("/risk/analysis")
def api_risk_analysis(
    audit_id: Optional[str] = None,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Retrieves risk breakdown and financial exposure modeling."""
    record = _resolve_audit_record(audit_id)
    return {
        "audit_id": record.audit_id,
        "risk_score": record.overall_risk_score,
        "risk_tier": record.business_impact.overall_risk_tier,
        "estimated_downtime_hours": record.business_impact.estimated_downtime_hours,
        "financial_exposure": record.business_impact.financial_range_display,
        "primary_impact_areas": record.business_impact.primary_impact_areas
    }


@app.get("/forecast/predict")
def api_forecast_predict(
    audit_id: Optional[str] = None,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Retrieves 30/60/90-day trajectory forecast."""
    record = _resolve_audit_record(audit_id)
    return record.forecast


@app.get("/roadmap/generate")
def api_roadmap_generate(
    audit_id: Optional[str] = None,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Retrieves prioritized P1/P2/P3 remediation action plan."""
    record = _resolve_audit_record(audit_id)
    return record.roadmap


@app.get("/history/audits")
def api_history_audits(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Alias for /history returning all stored audits."""
    return get_all_compliance_audits()


@app.post("/query")
def api_rag_query(
    request: Request,
    payload: Dict[str, Any] = Body(...),
    x_gemini_api_key: Optional[str] = Header(None, alias="X-Gemini-Api-Key"),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Executes the read-only 8-step RAG flow grounded in the active or requested audit record."""
    from .services.rag_service import rag_service
    body_secret = (
        payload.get("apiKey")
        or payload.get("api_key")
        or payload.get("gemini_api_key")
        or payload.get("geminiKey")
    )
    effective_key = _resolve_header_api_key(request, x_gemini_api_key, body_secret)
    q = str(payload.get("query", "") or "")
    if not q.strip():
        raise HTTPException(status_code=400, detail="Query cannot be empty.")

    requested_audit_id = payload.get("audit_id")
    active_audit_dict: Optional[Dict[str, Any]] = None
    if requested_audit_id:
        active_audit_dict = _resolve_audit_record(str(requested_audit_id)).model_dump()
    else:
        audits = get_all_compliance_audits()
        if audits:
            active_audit_dict = audits[0].model_dump()

    result = rag_service.execute_8_step_rag(q, active_audit=active_audit_dict, api_key=effective_key)
    return result


MAX_CODE_SUBMISSION_CHARS = 100000


@app.post("/settings/save")
def api_settings_save(
    payload: Dict[str, Any] = Body(...),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Validates and acknowledges user configuration settings (without persisting API secrets)."""
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Settings payload must be a JSON object.")
    if "api_key" in payload or "gemini_api_key" in payload or "apiKey" in payload:
        raise HTTPException(status_code=400, detail="API keys must not be saved via /settings/save. Use X-Gemini-Api-Key header.")
    if "rate_limit_rpm" in payload:
        val = payload["rate_limit_rpm"]
        if not isinstance(val, int) or isinstance(val, bool) or not (1 <= val <= 10000):
            raise HTTPException(status_code=400, detail="rate_limit_rpm must be an integer between 1 and 10000.")
    if "cosine_threshold" in payload:
        th = payload["cosine_threshold"]
        if not isinstance(th, (int, float)) or isinstance(th, bool) or not (0.05 <= float(th) <= 0.95):
            raise HTTPException(status_code=400, detail="cosine_threshold must be between 0.05 and 0.95.")
    return {"status": "success", "validated_keys": sorted(list(payload.keys())), "message": "Settings validated cleanly."}


# ---------------- Authenticated Code Inspection API Routes ----------------

@app.post("/api/validate", response_model=SubmissionResult)
def api_validate(
    req: ValidateRequest,
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    if not req.code or not req.code.strip():
        raise HTTPException(status_code=400, detail="Submission code cannot be empty.")
    if len(req.code) > MAX_CODE_SUBMISSION_CHARS:
        raise HTTPException(status_code=413, detail=f"Submission code exceeds {MAX_CODE_SUBMISSION_CHARS} character safety bound.")
    return validate_submission(req.code, req.filename, req.language)


@app.post("/api/analyze", response_model=AnalysisRecord)
def api_analyze(
    req: AnalyzeRequest,
    request: Request,
    x_gemini_api_key: Optional[str] = Header(None, alias="X-Gemini-Api-Key"),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    effective_key = _resolve_header_api_key(request, x_gemini_api_key, req.apiKey)
    if not req.code or not req.code.strip():
        raise HTTPException(status_code=400, detail="Submission code cannot be empty.")
    if len(req.code) > MAX_CODE_SUBMISSION_CHARS:
        raise HTTPException(status_code=413, detail=f"Submission code exceeds {MAX_CODE_SUBMISSION_CHARS} character safety bound.")
    try:
        record = orchestrator.run_pipeline(
            code=req.code[:40000],
            filename=req.filename or "snippet.py",
            requested_language=req.language or "Auto-detect",
            api_key=effective_key,
        )
        return record
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=_safe_error_detail("Analysis pipeline error", e, effective_key),
        )


@app.get("/api/analyses", response_model=List[AnalysisRecord])
def api_list_analyses(current_user: Dict[str, Any] = Depends(get_current_user)):
    return list_analyses()


@app.get("/api/analyses/{record_id}", response_model=AnalysisRecord)
def api_get_analysis(
    record_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    record = get_analysis(record_id)
    if not record:
        raise HTTPException(status_code=404, detail="Analysis record not found.")
    return record


@app.delete("/api/analyses/{record_id}")
def api_delete_analysis(
    record_id: str,
    current_user: Dict[str, Any] = Depends(require_roles("Super Admin", "CISO")),
):
    deleted = delete_analysis(record_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Analysis record not found.")
    return {"success": True, "message": "Analysis deleted."}


@app.delete("/api/analyses")
def api_clear_analyses(
    current_user: Dict[str, Any] = Depends(require_roles("Super Admin", "CISO")),
):
    clear_all_analyses()
    return {"success": True, "message": "All analyses cleared."}


@app.post("/api/chat")
def api_chat(
    req: ChatRequest,
    request: Request,
    x_gemini_api_key: Optional[str] = Header(None, alias="X-Gemini-Api-Key"),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    effective_key = _resolve_header_api_key(request, x_gemini_api_key, req.apiKey)
    if not req.question or not req.question.strip():
        raise HTTPException(status_code=400, detail="Question cannot be empty.")
    try:
        result = assistant.answer(
            question=req.question.strip(),
            history=req.history,
            analysis_context=req.analysisContext,
            api_key=effective_key,
        )
        return result
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=_safe_error_detail("Assistant error", e, effective_key),
        )


@app.get("/api/samples")
def api_get_samples(current_user: Dict[str, Any] = Depends(get_current_user)):
    return SAMPLES


@app.get("/api/knowledge")
def api_get_knowledge(
    q: Optional[str] = Query(None),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    if not q or not q.strip():
        return KNOWLEDGE_BASE
    query = q.strip().lower()
    filtered = [
        doc for doc in KNOWLEDGE_BASE
        if query in doc["title"].lower()
        or any(query in tag.lower() for tag in doc["tags"])
        or query in doc["body"].lower()
    ]
    return filtered


@app.get("/api/stats")
def api_get_stats(current_user: Dict[str, Any] = Depends(get_current_user)):
    analyses = list_analyses()
    if not analyses:
        return {
            "totalAnalyses": 0,
            "security": 0,
            "quality": 0,
            "maintainability": 0,
            "health": 0,
            "counts": [
                {"severity": "Critical", "count": 0},
                {"severity": "High", "count": 0},
                {"severity": "Medium", "count": 0},
                {"severity": "Low", "count": 0},
            ],
            "totalFindings": 0,
        }

    n = len(analyses)
    avg_sec = round(sum(a.metrics.securityScore for a in analyses) / n)
    avg_qual = round(sum(a.metrics.qualityScore for a in analyses) / n)
    avg_maint = round(sum(a.metrics.maintainabilityScore for a in analyses) / n)
    avg_health = round(sum(a.metrics.overallHealth for a in analyses) / n)

    counts_map = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for a in analyses:
        for f in a.securityFindings + a.qualityFindings:
            if f.severity in counts_map:
                counts_map[f.severity] += 1

    counts = [{"severity": k, "count": v} for k, v in counts_map.items()]
    total_findings = sum(counts_map.values())

    return {
        "totalAnalyses": n,
        "security": avg_sec,
        "quality": avg_qual,
        "maintainability": avg_maint,
        "health": avg_health,
        "counts": counts,
        "totalFindings": total_findings,
    }


@app.get("/api/reports/{record_id}/markdown")
def api_report_markdown(
    record_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    record = get_analysis(record_id)
    if not record:
        raise HTTPException(status_code=404, detail="Analysis record not found.")
    md = generate_markdown_report(record)
    return Response(
        content=md,
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="code-review-{record.submission.filename}.md"'},
    )


@app.get("/api/reports/{record_id}/json")
def api_report_json(
    record_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    record = get_analysis(record_id)
    if not record:
        raise HTTPException(status_code=404, detail="Analysis record not found.")
    data = generate_json_report(record)
    return Response(
        content=data,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="code-review-{record.submission.filename}.json"'},
    )


@app.get("/api/reports/{record_id}/pdf")
def api_report_pdf(
    record_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    record = get_analysis(record_id)
    if not record:
        raise HTTPException(status_code=404, detail="Analysis record not found.")
    try:
        pdf_bytes = generate_pdf_report(record)
        return StreamingResponse(
            io.BytesIO(pdf_bytes),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="code-review-{record.submission.filename}.pdf"'},
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=_safe_error_detail("PDF generation failed", e))


# ---------------- Interactive AI Security Lab & Gemini Connectivity Routes ----------------

MAX_SECURITY_LAB_INPUT_CHARS = 20000


@app.get("/security-lab/config")
def api_security_lab_config(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Returns 14 security control metadata, attack presets, DLP sample, cloud allowlists, and SPEP patterns."""
    return get_security_lab_config()


@app.post("/security-lab/prompt-injection")
def api_security_lab_prompt_injection(
    payload: Dict[str, Any] = Body(...),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Executes multi-layer SPEP prompt injection scan and dual-channel prompt sanitization."""
    raw_prompt = str(payload.get("payload", "") or "")
    if not raw_prompt.strip():
        raise HTTPException(status_code=400, detail="Adversarial or test payload text is required.")
    if len(raw_prompt) > MAX_SECURITY_LAB_INPUT_CHARS:
        raise HTTPException(status_code=413, detail=f"Payload exceeds {MAX_SECURITY_LAB_INPUT_CHARS} character safety bound.")

    threshold_raw = payload.get("threshold", 0.40)
    try:
        threshold = float(threshold_raw)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="threshold must be a numeric value between 0.05 and 0.95.")
    if not (0.05 <= threshold <= 0.95):
        raise HTTPException(status_code=400, detail="threshold must be between 0.05 and 0.95.")

    firewall_enabled = bool(payload.get("firewall_enabled", True))
    enabled_patterns = payload.get("enabled_patterns") if isinstance(payload.get("enabled_patterns"), dict) else None

    result = run_prompt_injection_lab(
        payload=raw_prompt,
        threshold=threshold,
        firewall_enabled=firewall_enabled,
        enabled_patterns=enabled_patterns,
    )
    event_status = "ALERT" if (result["is_triggered"] and not firewall_enabled) else "SUCCESS"
    log_security_event(
        current_user["username"],
        current_user["role"],
        f"Security Lab Prompt Scan (cos={result['cosine_score']:.3f}, fw={firewall_enabled})",
        event_status,
    )
    return result


@app.post("/security-lab/dlp")
def api_security_lab_dlp(
    payload: Dict[str, Any] = Body(...),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Executes Output Token DLP scanning including Verhoeff-validated Aadhaar masking."""
    text = str(payload.get("text", "") or "")
    if not text.strip():
        raise HTTPException(status_code=400, detail="Text input for DLP inspection is required.")
    if len(text) > MAX_SECURITY_LAB_INPUT_CHARS:
        raise HTTPException(status_code=413, detail=f"DLP text exceeds {MAX_SECURITY_LAB_INPUT_CHARS} character safety bound.")

    dlp_enabled = bool(payload.get("dlp_enabled", True))
    result = run_dlp_sandbox(text=text, dlp_enabled=dlp_enabled)
    event_status = "ALERT" if (not dlp_enabled and result["would_have_redacted"] > 0) else "SUCCESS"
    log_security_event(
        current_user["username"],
        current_user["role"],
        f"Security Lab DLP Scan (enabled={dlp_enabled}, redacted={result['redaction_count']}, aadhaar={result['aadhaar_verhoeff_hits']})",
        event_status,
    )
    return result


@app.post("/security-lab/cloud-allowlist")
def api_security_lab_cloud_allowlist(
    payload: Dict[str, Any] = Body(...),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Validates egress AI URLs, cloud IAM/compute verbs (AWS/GCP/Azure), and SPEP-05 step-up confirmation."""
    target_url = str(payload.get("target_url", "") or "").strip() or None
    cloud_provider = str(payload.get("cloud_provider", "AWS") or "AWS").strip()
    command = str(payload.get("command", "") or "").strip() or None
    step_up_action = str(payload.get("step_up_action", "") or "").strip() or None
    step_up_token = str(payload.get("step_up_token", "") or "")

    if not any([target_url, command, step_up_action]):
        raise HTTPException(status_code=400, detail="Provide at least one target_url, command, or step_up_action to validate.")

    result = run_cloud_allowlist_lab(
        target_url=target_url,
        cloud_provider=cloud_provider,
        command=command,
        step_up_action=step_up_action,
        step_up_token=step_up_token,
    )
    url_ok = result.get("url_check", {}).get("is_allowed", True)
    cmd_ok = result.get("command_check", {}).get("is_allowed", True)
    step_ok = result.get("step_up_check", {}).get("is_authorized", True)
    log_security_event(
        current_user["username"],
        current_user["role"],
        f"Security Lab Allowlist Gate ({cloud_provider} url_ok={url_ok}, cmd_ok={cmd_ok}, step_ok={step_ok})",
        "SUCCESS" if (url_ok and cmd_ok and step_ok) else "ALERT",
    )
    return result


@app.post("/security-lab/rate-limit")
def api_security_lab_rate_limit(
    payload: Dict[str, Any] = Body(...),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Runs deterministic OWASP LLM10 ingress traffic burst simulation."""
    endpoint = str(payload.get("endpoint", "") or "")
    try:
        rpm = int(payload.get("rate_limit_rpm", 60))
        burst = int(payload.get("burst_volume", 90))
        tokens = int(payload.get("token_ceiling", 2048))
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="rate_limit_rpm, burst_volume, and token_ceiling must be integers.")

    result = run_rate_limit_simulation(
        endpoint=endpoint,
        rate_limit_rpm=rpm,
        burst_volume=burst,
        token_ceiling=tokens,
    )
    log_security_event(
        current_user["username"],
        current_user["role"],
        f"Security Lab Rate-Limit Burst ({result['burst_volume']} reqs, {result['throttled_requests']} throttled)",
        "SUCCESS",
    )
    return result


@app.post("/gemini/test-connection")
def api_gemini_test_connection(
    request: Request,
    payload: Optional[Dict[str, Any]] = Body(default=None),
    x_gemini_api_key: Optional[str] = Header(None, alias="X-Gemini-Api-Key"),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Tests optional Gemini connectivity using X-Gemini-Api-Key header or backend .env without persisting/exposing secrets."""
    body_obj = payload if isinstance(payload, dict) else {}
    body_secret = (
        body_obj.get("apiKey")
        or body_obj.get("api_key")
        or body_obj.get("gemini_api_key")
        or body_obj.get("geminiKey")
    )
    header_key = _resolve_header_api_key(request, x_gemini_api_key, body_secret)
    active_key = (header_key or GEMINI_API_KEY or "").strip()
    mode = "session_header" if header_key else ("server_env" if GEMINI_API_KEY else "offline_fallback")

    if not active_key:
        return {
            "status": "offline_fallback",
            "connected": False,
            "mode": mode,
            "model": GEMINI_MODEL,
            "detail": "No Gemini API key configured in browser header or server .env; deterministic offline fallback is active.",
        }

    try:
        from google import genai
        client = genai.Client(api_key=active_key)
        probe = client.models.generate_content(model=GEMINI_MODEL, contents="Reply with OK")
        has_text = bool(getattr(probe, "text", None))
        return {
            "status": "connected" if has_text else "degraded",
            "connected": has_text,
            "mode": mode,
            "model": GEMINI_MODEL,
            "detail": (
                f"Gemini connectivity verified ({GEMINI_MODEL}, source={mode})."
                if has_text
                else "Gemini API responded cleanly with empty text; deterministic fallback remains ready."
            ),
        }
    except Exception as exc:
        return {
            "status": "error",
            "connected": False,
            "mode": mode,
            "model": GEMINI_MODEL,
            "detail": _safe_error_detail("Gemini connection check failed", exc, active_key),
        }


# ---------------- Frontend Static & Route Serving ----------------

if frontend_dir.exists():
    css_dir = frontend_dir / "css"
    js_dir = frontend_dir / "js"
    if css_dir.exists():
        app.mount("/css", StaticFiles(directory=str(css_dir)), name="css")
    if js_dir.exists():
        app.mount("/js", StaticFiles(directory=str(js_dir)), name="js")


@app.get("/")
def serve_index():
    index_file = frontend_dir / "index.html"
    if index_file.exists():
        return FileResponse(str(index_file))
    return {"message": "SentinelAI Multi-Agent Compliance Auditor API is active."}


@app.get("/catalogue")
def api_catalogue(current_user: Dict[str, Any] = Depends(get_current_user)):
    root = Path(__file__).resolve().parents[2] / "data"
    return {
        "controls": json.loads((root / "controls" / "controls.json").read_text(encoding="utf-8")),
        "threats": json.loads((root / "threats" / "threats.json").read_text(encoding="utf-8")),
    }


@app.get("/legacy")
def serve_legacy():
    legacy_file = frontend_dir / "legacy-index.html"
    if legacy_file.exists():
        return FileResponse(str(legacy_file))
    return FileResponse(str(frontend_dir / "index.html"))


@app.get("/dashboard")
@app.get("/dashboard.html")
def serve_dashboard():
    return FileResponse(str(frontend_dir / "dashboard.html"))


@app.get("/analyze")
@app.get("/analyze.html")
@app.get("/analysis.html")
def serve_analyze():
    return FileResponse(str(frontend_dir / "analysis.html"))


@app.get("/results")
@app.get("/results.html")
@app.get("/findings.html")
def serve_findings():
    return FileResponse(str(frontend_dir / "findings.html"))


@app.get("/chat")
@app.get("/chat.html")
@app.get("/assistant.html")
def serve_assistant():
    return FileResponse(str(frontend_dir / "assistant.html"))


@app.get("/knowledge")
@app.get("/knowledge.html")
@app.get("/knowledge-base.html")
def serve_knowledge():
    return FileResponse(str(frontend_dir / "knowledge-base.html"))


@app.get("/reports")
@app.get("/reports.html")
def serve_reports():
    return FileResponse(str(frontend_dir / "reports.html"))


@app.get("/history.html")
def serve_history_html():
    return FileResponse(str(frontend_dir / "history.html"))


def start():
    import uvicorn
    uvicorn.run("backend.app.main:app", host=HOST, port=PORT, reload=True)


if __name__ == "__main__":
    start()

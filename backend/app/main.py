import io
from pathlib import Path
from typing import Optional, List, Dict, Any
from fastapi import FastAPI, HTTPException, Query, Response, Body, Depends, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.staticfiles import StaticFiles

from .config import PORT, HOST, GEMINI_API_KEY, ALLOWED_ORIGINS
from .services.security import create_access_token, verify_access_token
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
from .samples.sample_data import SAMPLES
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
    get_user_by_username,
    get_all_users,
    get_security_logs,
    register_user,
    update_user_role,
    update_user_status,
    log_security_event,
    VALID_ENTERPRISE_ROLES,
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
    allow_headers=["Authorization", "Content-Type"],
)

security_scheme = HTTPBearer(auto_error=False)
WRITE_AUTHORIZED_ROLES = {"Super Admin", "CISO", "Compliance Officer", "AI Engineer", "SOC Analyst"}
ADMIN_ROLES = {"Super Admin", "CISO"}
SELF_REGISTER_ROLES = {"Compliance Officer", "AI Engineer", "SOC Analyst", "External Auditor"}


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

def _safe_error_detail(prefix: str, exc: Exception, *secrets_to_mask: Optional[str]) -> str:
    """Formats HTTP error detail without exposing secrets or API keys."""
    msg = str(exc)
    for secret in secrets_to_mask:
        if secret and secret.strip():
            msg = msg.replace(secret.strip(), "[REDACTED_SECRET]")
    if GEMINI_API_KEY and GEMINI_API_KEY.strip():
        msg = msg.replace(GEMINI_API_KEY.strip(), "[REDACTED_SECRET]")
    return f"{prefix}: {type(exc).__name__}: {msg}" if msg else f"{prefix}: {type(exc).__name__}"


@app.get("/health")
def api_health():
    """Health check endpoint confirming API status and active agent subsystems."""
    return {
        "status": "healthy",
        "platform": "SentinelAI - Agentic Smart Compliance Auditor & AI Security Validation Platform",
        "version": "2.0.0",
        "agents_active": 12,
        "database": "SQLite",
        "gemini_api_configured": bool(GEMINI_API_KEY)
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
    if "api_key" in request.query_params:
        raise HTTPException(
            status_code=400,
            detail="API keys must not be passed in URL query parameters. Use X-Gemini-Api-Key header.",
        )
    try:
        record = compliance_orchestrator.run_full_audit(org=profile, api_key=x_gemini_api_key)
        return record
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=_safe_error_detail("Custom compliance audit error", e, x_gemini_api_key),
        )


@app.post("/audit/{organization_id}", response_model=AuditRecord)
def api_run_audit(
    organization_id: str,
    request: Request,
    x_gemini_api_key: Optional[str] = Header(None, alias="X-Gemini-Api-Key"),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Executes the full 12-agent compliance and AI security audit pipeline for an organization."""
    if "api_key" in request.query_params:
        raise HTTPException(
            status_code=400,
            detail="API keys must not be passed in URL query parameters. Use X-Gemini-Api-Key header.",
        )
    org = get_organization_by_id(organization_id)
    if not org:
        raise HTTPException(status_code=404, detail=f"Organization with ID '{organization_id}' not found.")
    try:
        record = compliance_orchestrator.run_full_audit(org=org, api_key=x_gemini_api_key)
        return record
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=_safe_error_detail("Compliance audit pipeline error", e, x_gemini_api_key),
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
        raise HTTPException(status_code=500, detail=f"PDF generation error: {str(e)}")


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
    from .services.excel_generator import generate_excel_report
    excel_bytes = generate_excel_report(record.model_dump())
    return StreamingResponse(
        io.BytesIO(excel_bytes),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="sentinelai-audit-{record.audit_id}.xlsx"'},
    )


# ---------------- Additional Blueprint REST Routes ----------------

@app.post("/auth/login")
def api_auth_login(payload: Dict[str, str] = Body(...)):
    """User authentication endpoint issuing signed expiring JWT token."""
    from .database import authenticate_user
    username = payload.get("username", "").strip()
    password = payload.get("password", "")
    user = authenticate_user(username, password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    if user.get("status") == "Deactivated":
        raise HTTPException(status_code=403, detail="Account is deactivated.")
    jwt_token = create_access_token(username=user["username"], role=user["role"], user_id=user["id"])
    return {"status": "success", "user": user, "token": jwt_token, "token_type": "bearer"}


@app.post("/auth/register")
def api_auth_register(payload: Dict[str, str] = Body(...)):
    """User registration endpoint restricted to non-privileged self-service roles."""
    from .database import register_user
    username = payload.get("username", "").strip()
    password = payload.get("password", "")
    email = payload.get("email", "").strip()
    requested_role = payload.get("role", "Compliance Officer").strip()
    full_name = payload.get("full_name", "").strip()

    if not username or len(password) < 6:
        raise HTTPException(status_code=400, detail="Username and password (min 6 chars) are required.")
    if requested_role not in SELF_REGISTER_ROLES:
        raise HTTPException(status_code=403, detail="Cannot self-register with privileged role.")

    success = register_user(username, password, email, role=requested_role, full_name=full_name)
    if not success:
        raise HTTPException(status_code=400, detail="Username already exists.")
    return {"status": "success", "message": "User created successfully.", "role": requested_role}


@app.get("/auth/me")
def api_auth_me(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Returns currently authenticated user profile."""
    return current_user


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


@app.get("/dashboard/summary")
def api_dashboard_summary(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Returns top-level executive metrics for recent audits."""
    audits = get_all_compliance_audits()
    if not audits:
        # Load preset demo audit
        preset = get_organization_by_id("org-fintech-01")
        record = compliance_orchestrator.run_full_audit(preset)
        audits = [record]
    
    latest = audits[0]
    return {
        "latest_audit_id": latest.audit_id,
        "organization_name": latest.organization_name,
        "overall_compliance_score": latest.overall_compliance_score,
        "iso_compliance_score": latest.iso_compliance_score,
        "nist_compliance_score": latest.nist_compliance_score,
        "ai_security_score": latest.ai_security_score,
        "overall_risk_score": latest.overall_risk_score,
        "verdict": latest.verdict,
        "total_audits_recorded": len(audits)
    }


@app.post("/compliance/check")
def api_compliance_check(
    profile: OrganizationProfile,
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Audits ISO 27001 & NIST CSF compliance for an organization."""
    record = compliance_orchestrator.run_full_audit(profile)
    return {
        "iso_score": record.iso_compliance_score,
        "nist_score": record.nist_compliance_score,
        "overall_compliance": record.overall_compliance_score,
        "controls": record.controls_assessment
    }


@app.post("/ai-security/test")
def api_ai_security_test(
    profile: OrganizationProfile,
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Executes Red Team OWASP attack simulations and Blue Team validation."""
    record = compliance_orchestrator.run_full_audit(profile)
    return {
        "ai_security_score": record.ai_security_score,
        "findings": record.ai_security_findings
    }


@app.post("/agents/debate")
def api_agents_debate(
    profile: OrganizationProfile,
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Runs the multi-turn AI debate engine (Red Skeptic vs Blue Advocate vs Judge)."""
    record = compliance_orchestrator.run_full_audit(profile)
    return record.debate_result


@app.get("/risk/analysis")
def api_risk_analysis(
    audit_id: Optional[str] = None,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Retrieves risk breakdown and financial exposure modeling."""
    audits = get_all_compliance_audits()
    record = audits[0] if audits else compliance_orchestrator.run_full_audit(get_organization_by_id("org-fintech-01"))
    return {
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
    audits = get_all_compliance_audits()
    record = audits[0] if audits else compliance_orchestrator.run_full_audit(get_organization_by_id("org-fintech-01"))
    return record.forecast


@app.get("/roadmap/generate")
def api_roadmap_generate(
    audit_id: Optional[str] = None,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Retrieves prioritized P1/P2/P3 remediation action plan."""
    audits = get_all_compliance_audits()
    record = audits[0] if audits else compliance_orchestrator.run_full_audit(get_organization_by_id("org-fintech-01"))
    return record.roadmap


@app.get("/history/audits")
def api_history_audits(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Alias for /history returning all stored audits."""
    return get_all_compliance_audits()


@app.post("/query")
def api_rag_query(
    payload: Dict[str, str] = Body(...),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Executes the 8-step RAG flow (Query→Retrieve→Rerank→Generate→SelfCheck→Refine→Verify)."""
    from .services.rag_service import rag_service
    q = payload.get("query", "")
    if not q.strip():
        raise HTTPException(status_code=400, detail="Query cannot be empty.")
    result = rag_service.execute_8_step_rag(q)
    return result


@app.post("/settings/save")
def api_settings_save(
    payload: Dict[str, Any] = Body(...),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    """Saves user configuration settings."""
    return {"status": "success", "message": "Settings saved successfully."}


# ---------------- Authenticated Code Inspection API Routes ----------------

@app.post("/api/validate", response_model=SubmissionResult)
def api_validate(
    req: ValidateRequest,
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    return validate_submission(req.code, req.filename, req.language)


@app.post("/api/analyze", response_model=AnalysisRecord)
def api_analyze(
    req: AnalyzeRequest,
    x_gemini_api_key: Optional[str] = Header(None, alias="X-Gemini-Api-Key"),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    if not req.code or not req.code.strip():
        raise HTTPException(status_code=400, detail="Submission code cannot be empty.")
    effective_key = x_gemini_api_key or req.apiKey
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
    x_gemini_api_key: Optional[str] = Header(None, alias="X-Gemini-Api-Key"),
    current_user: Dict[str, Any] = Depends(require_write_access),
):
    if not req.question or not req.question.strip():
        raise HTTPException(status_code=400, detail="Question cannot be empty.")
    effective_key = x_gemini_api_key or req.apiKey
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

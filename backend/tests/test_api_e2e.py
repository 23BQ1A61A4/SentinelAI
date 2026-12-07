import pytest
from fastapi.testclient import TestClient
from backend.app.main import app
from backend.app.samples.sample_data import SAMPLES

client = TestClient(app)
banking_sample = next(s for s in SAMPLES if s["id"] == "python-banking")
clean_sample = next(s for s in SAMPLES if s["id"] == "python-clean")
java_sample = next(s for s in SAMPLES if s["id"] == "java-login")


@pytest.fixture(scope="module")
def auth_headers():
    res = client.post("/auth/login", json={"username": "ai_engineer", "password": "dev123"})
    assert res.status_code == 200
    token = res.json()["token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="module")
def auditor_headers():
    res = client.post("/auth/login", json={"username": "auditor", "password": "audit123"})
    assert res.status_code == 200
    token = res.json()["token"]
    return {"Authorization": f"Bearer {token}"}


def test_api_endpoints_reject_unauthenticated_and_enforce_rbac(auditor_headers):
    assert client.post("/api/validate", json={"code": "x=1"}).status_code == 401
    assert client.post("/api/analyze", json={"code": "x=1"}).status_code == 401
    assert client.get("/api/analyses").status_code == 401
    assert client.post("/api/chat", json={"question": "SQLi?"}).status_code == 401
    assert client.get("/api/stats").status_code == 401

    assert client.post("/api/validate", json={"code": "x=1"}, headers=auditor_headers).status_code == 403
    assert client.post("/api/analyze", json={"code": "x=1"}, headers=auditor_headers).status_code == 403
    assert client.post("/api/chat", json={"question": "SQLi?"}, headers=auditor_headers).status_code == 403


def test_api_validate_endpoint(auth_headers):
    res = client.post("/api/validate", json={
        "code": banking_sample["code"],
        "filename": banking_sample["filename"],
        "language": "Auto-detect",
    }, headers=auth_headers)
    assert res.status_code == 200
    data = res.json()
    assert data["language"] == "Python"
    assert data["syntaxValid"] is True


def test_api_analyze_banking_sample(auth_headers, auditor_headers):
    res = client.post("/api/analyze", json={
        "code": banking_sample["code"],
        "filename": banking_sample["filename"],
        "language": "Python",
    }, headers=auth_headers)
    assert res.status_code == 200
    record = res.json()
    assert record["submission"]["filename"] == "banking_service.py"
    assert len(record["securityFindings"]) > 0
    assert record["summary"]["verdict"] in ("Block", "Request changes")
    assert "metrics" in record
    assert record["metrics"]["securityScore"] < 100

    # Test fetching the analysis
    record_id = record["id"]
    assert client.get(f"/api/analyses/{record_id}").status_code == 401
    get_res = client.get(f"/api/analyses/{record_id}", headers=auth_headers)
    assert get_res.status_code == 200

    # Authorized read-only auditor can download report, but cannot delete
    assert client.get(f"/api/reports/{record_id}/pdf").status_code == 401
    pdf_res = client.get(f"/api/reports/{record_id}/pdf", headers=auditor_headers)
    assert pdf_res.status_code == 200
    assert pdf_res.content.startswith(b"%PDF")
    assert client.delete(f"/api/analyses/{record_id}", headers=auth_headers).status_code == 403


def test_api_analyze_clean_sample(auth_headers):
    res = client.post("/api/analyze", json={
        "code": clean_sample["code"],
        "filename": clean_sample["filename"],
        "language": "Python",
    }, headers=auth_headers)
    assert res.status_code == 200
    record = res.json()
    assert len(record["securityFindings"]) == 0
    assert record["metrics"]["securityScore"] == 100
    assert record["summary"]["verdict"] == "Approve"


def test_api_analyze_java_sample(auth_headers):
    res = client.post("/api/analyze", json={
        "code": java_sample["code"],
        "filename": java_sample["filename"],
        "language": "Java",
    }, headers=auth_headers)
    assert res.status_code == 200
    record = res.json()
    assert record["submission"]["language"] == "Java"
    assert len(record["securityFindings"]) > 0


def test_api_chat_endpoint(auth_headers):
    res = client.post("/api/chat", json={
        "question": "What is SQL injection?",
        "history": [],
    }, headers=auth_headers)
    assert res.status_code == 200
    data = res.json()
    assert "answer" in data
    assert "citations" in data
    assert len(data["citations"]) > 0


def test_api_stats_endpoint(auth_headers):
    res = client.get("/api/stats", headers=auth_headers)
    assert res.status_code == 200
    stats = res.json()
    assert "totalAnalyses" in stats
    assert "security" in stats


def test_api_endpoints_reject_api_key_in_query_or_body(auth_headers):
    secret_val = "AIzaFakeSecretTestKey1234567890"

    q_analyze = client.post(
        f"/api/analyze?api_key={secret_val}",
        json={"code": clean_sample["code"], "filename": clean_sample["filename"], "language": "Python"},
        headers=auth_headers,
    )
    assert q_analyze.status_code == 400
    assert secret_val not in q_analyze.text

    q_chat = client.post(
        f"/api/chat?apikey={secret_val}",
        json={"question": "What is SQL injection?", "history": []},
        headers=auth_headers,
    )
    assert q_chat.status_code == 400
    assert secret_val not in q_chat.text

    b_analyze = client.post(
        "/api/analyze",
        json={"code": clean_sample["code"], "filename": clean_sample["filename"], "language": "Python", "apiKey": secret_val},
        headers=auth_headers,
    )
    assert b_analyze.status_code == 400
    assert secret_val not in b_analyze.text

    b_chat = client.post(
        "/api/chat",
        json={"question": "What is SQL injection?", "history": [], "apiKey": secret_val},
        headers=auth_headers,
    )
    assert b_chat.status_code == 400
    assert secret_val not in b_chat.text

    hdr_chat = client.post(
        "/api/chat",
        json={"question": "What is SQL injection?", "history": []},
        headers={**auth_headers, "X-Gemini-Api-Key": secret_val},
    )
    assert hdr_chat.status_code == 200
    assert secret_val not in hdr_chat.text

    # /query must match /api/analyze and /api/chat API key rejection rules
    q_rag = client.post(
        f"/query?api_key={secret_val}",
        json={"query": "ISO 27001 controls"},
        headers=auth_headers,
    )
    assert q_rag.status_code == 400
    assert secret_val not in q_rag.text

    for body_field in ("apiKey", "api_key", "gemini_api_key"):
        b_rag = client.post(
            "/query",
            json={"query": "ISO 27001 controls", body_field: secret_val},
            headers=auth_headers,
        )
        assert b_rag.status_code == 400
        assert secret_val not in b_rag.text

    hdr_rag = client.post(
        "/query",
        json={"query": "ISO 27001 controls"},
        headers={**auth_headers, "X-Gemini-Api-Key": secret_val},
    )
    assert hdr_rag.status_code == 200
    assert secret_val not in hdr_rag.text


def test_html_routes_and_jwt_frontend_scripts_serving():
    routes = [
        "/",
        "/dashboard.html",
        "/analysis.html",
        "/findings.html",
        "/assistant.html",
        "/knowledge-base.html",
        "/reports.html",
        "/history.html",
    ]
    for r in routes:
        res = client.get(r)
        assert res.status_code == 200, f"Route {r} failed with status {res.status_code}"
        assert len(res.content) > 100
        if r != "/":
            assert "/js/app.js" in res.text

    app_js = client.get("/js/app.js")
    assert app_js.status_code == 200
    assert "ensureAuthenticated" in app_js.text
    assert "authFetch" in app_js.text
    assert "downloadAuthenticatedReport" in app_js.text

    for js_route in [
        "/js/dashboard.js",
        "/js/analysis.js",
        "/js/findings.js",
        "/js/assistant.js",
        "/js/history.js",
        "/js/reports.js",
        "/js/knowledge.js",
    ]:
        js_res = client.get(js_route)
        assert js_res.status_code == 200
        assert "ensureAuthenticated" in js_res.text or "authFetch" in js_res.text

    analysis_js = client.get("/js/analysis.js").text
    assert "X-Gemini-Api-Key" in analysis_js
    assistant_js = client.get("/js/assistant.js").text
    assert "X-Gemini-Api-Key" in assistant_js
    reports_js = client.get("/js/reports.js").text
    assert "downloadAuthenticatedReport" in reports_js
    assert 'href="/api/reports/' not in reports_js


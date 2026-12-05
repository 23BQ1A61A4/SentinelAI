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


def test_html_routes_serving():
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


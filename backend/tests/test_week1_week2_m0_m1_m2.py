"""
Integration and unit verification tests for SentinelAI's RAG Utility,
Security Control Catalogue & Threat Mapping, and Compliance Policy Annotation features.
"""

import csv
import io
import json
from pathlib import Path
from fastapi.testclient import TestClient

from backend.app.database import (
    get_db_connection,
    list_compliance_documents,
    save_compliance_adjudication,
    save_compliance_annotation,
    save_compliance_document,
)
from backend.app.main import app
from backend.app.services.security import reset_all_login_rate_limits
from modules.m0_foundation.mini_rag import MiniRAGApp, main as mini_rag_main, run_mini_rag_query
from modules.m1_control_catalogue.validator import run_validation, validate_m1_catalogue
from modules.m2_compliance_corpus.service import (
    VALID_M2_LABELS,
    VALID_M2_SOURCE_TYPES,
    compute_multiclass_cohens_kappa,
    export_dual_annotation_template_csv,
    export_gold_labels_json,
    get_illustrative_kappa_sample,
    load_m1_controls,
    load_source_registry,
    load_synthetic_policies,
    pair_dual_annotations,
    validate_m2_annotation_input,
    validate_policy_ingestion_input,
)

client = TestClient(app)


def _login_headers(username: str, password: str) -> dict:
    reset_all_login_rate_limits()
    resp = client.post("/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['token']}"}


def _cleanup_test_doc(doc_id: str) -> None:
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("DELETE FROM compliance_adjudications WHERE doc_id = ?", (doc_id,))
    cur.execute("DELETE FROM compliance_annotations WHERE doc_id = ?", (doc_id,))
    cur.execute("DELETE FROM compliance_policy_documents WHERE doc_id = ?", (doc_id,))
    conn.commit()
    conn.close()


# ---------------- Standalone Retrieval-Augmented Generation (RAG) ----------------

def test_m0_standalone_mini_rag_query_and_cli(capsys):
    app_inst = MiniRAGApp(default_top_k=3)
    stats = app_inst.get_stats()
    assert stats["module"] == "Retrieval-Augmented Generation (RAG) System"
    assert stats["documents"] >= 1
    assert stats["chunks"] >= 1
    assert stats["tfidf_dimensions"] >= 1

    res = run_mini_rag_query("What are SQL injection prevention controls?", top_k=3, api_key="")
    assert res["engine"] == "deterministic_tfidf_mini_rag"
    assert res["retrieved_count"] >= 1
    assert len(res["citations"]) >= 1
    assert isinstance(res["answer"], str) and len(res["answer"]) > 10

    try:
        app_inst.query("   ")
        raise AssertionError("Empty query must raise ValueError")
    except ValueError:
        pass

    assert mini_rag_main(["--stats"]) == 0
    captured_stats = json.loads(capsys.readouterr().out)
    assert captured_stats["documents"] == stats["documents"]

    assert mini_rag_main(["--query", "access control MFA", "--top-k", "2", "--json"]) == 0
    captured_query = json.loads(capsys.readouterr().out)
    assert captured_query["top_k_requested"] == 2
    assert captured_query["retrieved_count"] >= 1


# ---------------- Security Control Catalogue & Threat Mapping ----------------

def test_m1_catalogue_csf20_m2m_csv_and_100pct_questionnaire():
    result = validate_m1_catalogue()
    assert result["errors"] == []
    assert result["warnings"] == []
    assert result["controls_count"] == 14
    assert result["csf_2_0_mapped_count"] == 14
    assert result["threats_count"] == 10
    assert result["mapped_threats_count"] == 10
    assert result["iso_olir_rows"] >= 14
    assert result["m2m_edges_count"] == 32
    assert result["questionnaire_count"] >= 14
    assert result["total_possible_score"] == 145
    assert result["coverage_pct"] == 100.0
    assert run_validation() == 0

    controls = load_m1_controls()
    ir5 = [c for c in controls if c["code"] == "IR-5"]
    assert len(ir5) == 1
    assert ir5[0]["nist_csf_2_0_subcategory"].strip() != ""

    m1_dir = Path(__file__).resolve().parents[2] / "modules" / "m1_control_catalogue"
    with open(m1_dir / "questionnaire.json", "r", encoding="utf-8") as f:
        q_items = json.load(f)
    assert any(q["control_code"] == "IR-5" and q["question_id"] == "Q-IR-03" for q in q_items)

    with open(m1_dir / "threat_control_many_to_many.csv", "r", encoding="utf-8") as f:
        m2m_rows = list(csv.DictReader(f))
    assert len(m2m_rows) == 32
    assert any(r.get("edge_id") == "M2M-30" for r in m2m_rows)


# ---------------- Compliance Policy Corpus & Multi-Class Kappa ----------------

def test_m2_sources_and_synthetic_policies_honestly_labeled():
    sources = load_source_registry()
    assert len(sources) >= 5
    for src in sources:
        assert src.get("collection_status") == "external_reference_only_not_fetched"

    synth = load_synthetic_policies()
    assert len(synth) == 3
    for pol in synth:
        assert "[SYNTHETIC]" in pol["title"]
        assert pol["source_type"] == "synthetic_fictional"
        assert pol["is_synthetic"] is True
        assert isinstance(pol.get("planted_gaps"), dict) and len(pol["planted_gaps"]) >= 1

    seeded_docs = list_compliance_documents()
    seeded_ids = {d["doc_id"] for d in seeded_docs}
    assert {"SYNTH-POL-01", "SYNTH-POL-02", "SYNTH-POL-03"}.issubset(seeded_ids)


def test_m2_validation_duplication_guard_and_3class_cohens_kappa():
    sample_text = (
        "All staff must enforce least privilege access control across IAM roles. "
        "Multi-factor authentication is mandatory for remote administrative access."
    )
    t, s_type, orig, org, txt = validate_policy_ingestion_input(
        "Test Enterprise IAM Policy",
        VALID_M2_SOURCE_TYPES[2],
        "internal_policy_doc.txt",
        "TestOrg",
        sample_text,
    )
    assert t == "Test Enterprise IAM Policy"
    assert s_type == "public_company_policy"
    assert orig == "internal_policy_doc.txt"
    assert org == "TestOrg"
    assert len(txt) >= 50

    valid_ann = validate_m2_annotation_input(
        document_text=sample_text,
        control_code="AC-6",
        label="FULLY COVERED",
        evidence_span="enforce least privilege access control across IAM roles",
        annotator_slot="annotator_1",
        annotator_id="alice",
    )
    assert valid_ann["label"] == "FULLY COVERED"

    # Reject hallucinated / non-matching evidence span
    try:
        validate_m2_annotation_input(
            document_text=sample_text,
            control_code="AC-6",
            label="FULLY COVERED",
            evidence_span="This sentence does not appear anywhere in the document",
            annotator_slot="annotator_2",
            annotator_id="bob",
        )
        raise AssertionError("Mismatched evidence span must raise ValueError")
    except ValueError:
        pass

    # Empty paired input produces honest None kappa
    empty_kappa = compute_multiclass_cohens_kappa([])
    assert empty_kappa["sample_size"] == 0
    assert empty_kappa["cohens_kappa"] is None

    # Exact 3x3 Cohen's Kappa verification against hand calculation
    # Pairs: 2x (FC,FC), 1x (PC,PC), 1x (NC,NC), 1x (FC,PC) -> N=5
    # Po = 4/5 = 0.80
    # Row marginals: FC=3/5, PC=1/5, NC=1/5
    # Col marginals: FC=2/5, PC=2/5, NC=1/5
    # Pe = (6 + 2 + 1) / 25 = 9/25 = 0.36
    # Kappa = (0.80 - 0.36) / (1 - 0.36) = 0.44 / 0.64 = 0.6875
    paired = [
        {"annotator_1_label": "FULLY COVERED", "annotator_2_label": "FULLY COVERED"},
        {"annotator_1_label": "FULLY COVERED", "annotator_2_label": "FULLY COVERED"},
        {"annotator_1_label": "PARTIALLY COVERED", "annotator_2_label": "PARTIALLY COVERED"},
        {"annotator_1_label": "NOT COVERED", "annotator_2_label": "NOT COVERED"},
        {"annotator_1_label": "FULLY COVERED", "annotator_2_label": "PARTIALLY COVERED"},
    ]
    res = compute_multiclass_cohens_kappa(paired)
    assert res["sample_size"] == 5
    assert res["observed_agreement_po"] == 0.8
    assert res["expected_agreement_pe"] == 0.36
    assert res["cohens_kappa"] == 0.6875
    assert res["is_illustrative_sample"] is False

    illus = get_illustrative_kappa_sample()
    assert illus["is_illustrative_sample"] is True
    assert "NOT REAL HUMAN ANNOTATIONS" in illus["disclaimer"]


def test_m2_independent_annotator_constraint_adjudication_and_exports():
    test_doc_id = "M2-TEST-UNIT-001"
    doc_text = (
        "Section 1: Role-based least privilege (AC-6) is enforced for every identity. "
        "Section 2: Incident logging lacks centralized correlation or escalation."
    )
    try:
        save_compliance_document(
            doc_id=test_doc_id,
            title="Unit Test Security Charter",
            source_type="public_company_policy",
            source_origin="unit_test_charter.md",
            organization_name="TestUnitOrg",
            content_text=doc_text,
            created_by="test_runner",
            is_synthetic=False,
        )
        save_compliance_annotation(
            doc_id=test_doc_id,
            control_code="AC-6",
            annotator_slot="annotator_1",
            annotator_id="reviewer_one",
            label="FULLY COVERED",
            evidence_span="Role-based least privilege (AC-6) is enforced for every identity",
        )
        # Same annotator ID submitting annotator_2 must fail
        try:
            save_compliance_annotation(
                doc_id=test_doc_id,
                control_code="AC-6",
                annotator_slot="annotator_2",
                annotator_id="reviewer_one",
                label="PARTIALLY COVERED",
                evidence_span="Role-based least privilege (AC-6) is enforced for every identity",
            )
            raise AssertionError("Self-pairing annotator_1 == annotator_2 must raise ValueError")
        except ValueError:
            pass

        # Independent second annotator succeeds with disagreement
        save_compliance_annotation(
            doc_id=test_doc_id,
            control_code="AC-6",
            annotator_slot="annotator_2",
            annotator_id="reviewer_two",
            label="PARTIALLY COVERED",
            evidence_span="Role-based least privilege (AC-6) is enforced for every identity",
        )
        adj = save_compliance_adjudication(
            doc_id=test_doc_id,
            control_code="AC-6",
            annotator_1_label="FULLY COVERED",
            annotator_2_label="PARTIALLY COVERED",
            final_label="FULLY COVERED",
            final_evidence_span="Role-based least privilege (AC-6) is enforced for every identity",
            adjudicator_username="compliance_officer",
            rationale="Explicit policy mandate confirmed.",
        )
        assert adj["final_label"] == "FULLY COVERED"

        tpl_csv = export_dual_annotation_template_csv(test_doc_id).decode("utf-8")
        rows = list(csv.reader(io.StringIO(tpl_csv)))
        assert len(rows) == 15  # 1 header + 14 M1 controls

        gold_json = json.loads(export_gold_labels_json([], [], []).decode("utf-8"))
        assert gold_json["module"] == "Compliance Policy Management & Evidence Annotation"
        assert set(VALID_M2_LABELS) == {"FULLY COVERED", "PARTIALLY COVERED", "NOT COVERED"}
    finally:
        _cleanup_test_doc(test_doc_id)


# ---------------- Compliance Policy Management FastAPI Endpoints & RBAC ----------------

def test_compliance_policy_api_endpoints_and_rbac():
    test_doc_id = "POL-TEST-API-001"
    doc_text = (
        "All administrative accounts must authenticate with phishing-resistant MFA (IA-2). "
        "Prompt inputs are sanitized prior to model invocation and monitored continuously."
    )
    try:
        # Unauthenticated blocked
        assert client.get("/compliance/policy-sources").status_code == 401

        auditor_hdrs = _login_headers("auditor", "audit123")
        admin_hdrs = _login_headers("ciso", "ciso123")

        assert client.get("/compliance/policy-sources", headers=auditor_hdrs).status_code == 200
        docs_r = client.get("/compliance/policy-documents", headers=auditor_hdrs)
        assert docs_r.status_code == 200
        assert docs_r.json()["count"] >= 3
        # Legacy alias compatibility check
        assert client.get("/m2/documents", headers=auditor_hdrs).status_code == 200

        # External Auditor cannot mutate policy corpus
        denied = client.post(
            "/compliance/policy-documents/ingest",
            headers=auditor_hdrs,
            json={
                "doc_id": test_doc_id,
                "title": "Should Be Forbidden",
                "source_type": "public_company_policy",
                "source_origin": "denied.txt",
                "organization_name": "AuditorOrg",
                "content_text": doc_text,
            },
        )
        assert denied.status_code == 403

        # Write-permitted role ingests policy, submits dual annotations, adjudicates, and exports
        ing = client.post(
            "/compliance/policy-documents/ingest",
            headers=admin_hdrs,
            json={
                "doc_id": test_doc_id,
                "title": "API Ingested IAM Policy",
                "source_type": "public_company_policy",
                "source_origin": "api_policy.txt",
                "organization_name": "EnterpriseAPI",
                "content_text": doc_text,
            },
        )
        assert ing.status_code == 200
        assert ing.json()["document"]["doc_id"] == test_doc_id

        a1 = client.post(
            "/compliance/annotations",
            headers=admin_hdrs,
            json={
                "doc_id": test_doc_id,
                "control_code": "IA-2",
                "annotator_slot": "annotator_1",
                "annotator_id": "human_a1",
                "label": "FULLY COVERED",
                "evidence_span": "authenticate with phishing-resistant MFA (IA-2)",
            },
        )
        assert a1.status_code == 200

        # Duplicate annotator ID rejected with HTTP 400
        dup = client.post(
            "/compliance/annotations",
            headers=admin_hdrs,
            json={
                "doc_id": test_doc_id,
                "control_code": "IA-2",
                "annotator_slot": "annotator_2",
                "annotator_id": "human_a1",
                "label": "PARTIALLY COVERED",
                "evidence_span": "authenticate with phishing-resistant MFA (IA-2)",
            },
        )
        assert dup.status_code == 400

        a2 = client.post(
            "/compliance/annotations",
            headers=admin_hdrs,
            json={
                "doc_id": test_doc_id,
                "control_code": "IA-2",
                "annotator_slot": "annotator_2",
                "annotator_id": "human_a2",
                "label": "PARTIALLY COVERED",
                "evidence_span": "authenticate with phishing-resistant MFA (IA-2)",
            },
        )
        assert a2.status_code == 200

        dis_r = client.get(f"/compliance/disagreements?doc_id={test_doc_id}", headers=auditor_hdrs)
        assert dis_r.status_code == 200
        assert dis_r.json()["disagreements_count"] == 1

        adj_r = client.post(
            "/compliance/adjudicate",
            headers=admin_hdrs,
            json={
                "doc_id": test_doc_id,
                "control_code": "IA-2",
                "final_label": "FULLY COVERED",
                "final_evidence_span": "authenticate with phishing-resistant MFA (IA-2)",
                "rationale": "Phishing-resistant MFA explicitly required.",
            },
        )
        assert adj_r.status_code == 200
        assert adj_r.json()["adjudication"]["final_label"] == "FULLY COVERED"

        k_r = client.get(f"/compliance/kappa?doc_id={test_doc_id}", headers=auditor_hdrs)
        assert k_r.status_code == 200
        assert k_r.json()["real_metrics"]["sample_size"] == 1

        tpl_r = client.get(f"/compliance/export/template/{test_doc_id}", headers=auditor_hdrs)
        assert tpl_r.status_code == 200
        assert "text/csv" in tpl_r.headers["content-type"]

        gold_r = client.get(f"/compliance/export/gold-labels?doc_id={test_doc_id}", headers=auditor_hdrs)
        assert gold_r.status_code == 200
        gold_payload = json.loads(gold_r.content.decode("utf-8"))
        assert gold_payload["documents_count"] == 1
        assert gold_payload["adjudications_count"] == 1
    finally:
        _cleanup_test_doc(test_doc_id)


# ---------------- Migration, Integrity, FK/Indexes & RBAC Regressions ----------------

def test_legacy_migration_runs_once_preserves_timestamps_and_does_not_resurrect(tmp_path, monkeypatch):
    import sqlite3
    from backend.app import database as db_mod

    tmp_db = tmp_path / "migration_test.db"
    conn = sqlite3.connect(str(tmp_db))
    # Create legacy m2_* tables with pre-existing records and original timestamps
    conn.execute("""
        CREATE TABLE m2_policy_documents (
            doc_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            source_type TEXT NOT NULL,
            source_origin TEXT NOT NULL,
            organization_name TEXT NOT NULL,
            source_url TEXT DEFAULT '',
            is_synthetic INTEGER NOT NULL DEFAULT 0,
            content_text TEXT NOT NULL,
            planted_gaps_json TEXT DEFAULT '{}',
            created_by TEXT NOT NULL DEFAULT 'system',
            created_at TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE m2_annotations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            doc_id TEXT NOT NULL,
            control_code TEXT NOT NULL,
            annotator_slot TEXT NOT NULL,
            annotator_id TEXT NOT NULL,
            label TEXT NOT NULL,
            evidence_span TEXT NOT NULL,
            notes TEXT DEFAULT '',
            submitted_at TEXT NOT NULL,
            UNIQUE(doc_id, control_code, annotator_slot)
        )
    """)
    conn.execute("""
        CREATE TABLE m2_adjudications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            doc_id TEXT NOT NULL,
            control_code TEXT NOT NULL,
            annotator_1_label TEXT NOT NULL,
            annotator_2_label TEXT NOT NULL,
            final_label TEXT NOT NULL,
            final_evidence_span TEXT NOT NULL,
            adjudicator_username TEXT NOT NULL,
            rationale TEXT DEFAULT '',
            adjudicated_at TEXT NOT NULL,
            UNIQUE(doc_id, control_code)
        )
    """)
    conn.execute(
        """INSERT INTO m2_policy_documents VALUES (
            'LEG-DOC-1', 'Legacy Policy', 'public_company_policy', 'legacy.txt', 'LegacyCorp',
            '', 0, 'Legacy text requiring least privilege access controls across systems.', '{}',
            'legacy_user', '2025-05-01T10:00:00Z'
        )"""
    )
    conn.execute(
        """INSERT INTO m2_annotations (doc_id, control_code, annotator_slot, annotator_id, label, evidence_span, notes, submitted_at)
           VALUES ('LEG-DOC-1', 'AC-6', 'annotator_1', 'alice', 'FULLY COVERED', 'least privilege access controls', '', '2025-05-02T10:00:00Z')"""
    )
    conn.execute(
        """INSERT INTO m2_annotations (doc_id, control_code, annotator_slot, annotator_id, label, evidence_span, notes, submitted_at)
           VALUES ('LEG-DOC-1', 'AC-6', 'annotator_2', 'bob', 'PARTIALLY COVERED', 'least privilege access controls', '', '2025-05-02T11:00:00Z')"""
    )
    conn.execute(
        """INSERT INTO m2_adjudications (doc_id, control_code, annotator_1_label, annotator_2_label, final_label, final_evidence_span, adjudicator_username, rationale, adjudicated_at)
           VALUES ('LEG-DOC-1', 'AC-6', 'FULLY COVERED', 'PARTIALLY COVERED', 'FULLY COVERED', 'least privilege access controls', 'compliance', 'Confirmed', '2025-05-03T12:00:00Z')"""
    )
    conn.commit()
    conn.close()

    monkeypatch.setattr(db_mod, "DATABASE_PATH", str(tmp_db))
    db_mod.init_db()
    # Execute a second time — must be idempotent
    db_mod.init_db()

    integrity = db_mod.get_compliance_integrity_status()
    mig_ids = [m["migration_id"] for m in integrity["migrations"]]
    assert "compliance_corpus_m2_v1" in mig_ids
    assert mig_ids.count("compliance_corpus_m2_v1") == 1
    assert integrity["foreign_keys_active"]["compliance_annotations"] is True
    assert integrity["foreign_keys_active"]["compliance_adjudications"] is True
    assert "idx_compliance_policy_docs_sort" in integrity["indexes"]
    assert "idx_compliance_annotations_doc_ctrl" in integrity["indexes"]
    assert "idx_compliance_adjudications_doc_ctrl" in integrity["indexes"]

    migrated_doc = db_mod.get_compliance_document("LEG-DOC-1")
    assert migrated_doc is not None
    assert migrated_doc["created_at"] == "2025-05-01T10:00:00Z"

    # Deleting from compliance_adjudications + subsequent init_db() / read must NOT resurrect from m2_*
    c2 = db_mod.get_db_connection()
    c2.execute("DELETE FROM compliance_adjudications WHERE doc_id = 'LEG-DOC-1'")
    c2.commit()
    # Legacy m2_* data remains intact
    leg_cnt = c2.execute("SELECT COUNT(*) FROM m2_adjudications WHERE doc_id = 'LEG-DOC-1'").fetchone()[0]
    assert leg_cnt == 1
    c2.close()

    assert db_mod.get_compliance_adjudications("LEG-DOC-1") == []


def test_migration_rollback_on_missing_required_legacy_column(tmp_path, monkeypatch):
    import sqlite3
    import pytest
    from backend.app import database as db_mod

    bad_db = tmp_path / "bad_migration.db"
    conn = sqlite3.connect(str(bad_db))
    # Invalid legacy table missing required 'content_text' column
    conn.execute("CREATE TABLE m2_policy_documents (doc_id TEXT PRIMARY KEY, title TEXT NOT NULL)")
    conn.execute("INSERT INTO m2_policy_documents VALUES ('BAD-1', 'Broken Legacy Row')")
    conn.commit()
    conn.close()

    monkeypatch.setattr(db_mod, "DATABASE_PATH", str(bad_db))
    with pytest.raises(RuntimeError):
        db_mod.init_db()

    verify_conn = sqlite3.connect(str(bad_db))
    applied = verify_conn.execute(
        "SELECT 1 FROM schema_migrations WHERE migration_id = 'compliance_corpus_m2_v1'"
    ).fetchall()
    copied = verify_conn.execute("SELECT COUNT(*) FROM compliance_policy_documents").fetchone()[0]
    verify_conn.close()
    assert applied == []
    assert copied == 0


def test_foreign_key_enforcement_and_orphan_preservation(tmp_path, monkeypatch):
    import sqlite3
    import pytest
    from backend.app import database as db_mod

    fk_db = tmp_path / "fk_test.db"
    monkeypatch.setattr(db_mod, "DATABASE_PATH", str(fk_db))
    db_mod.init_db()

    # Direct write referencing nonexistent doc_id must fail under FK enforcement
    with pytest.raises(sqlite3.IntegrityError):
        db_mod.save_compliance_annotation(
            doc_id="NONEXISTENT-DOC",
            control_code="AC-6",
            annotator_slot="annotator_1",
            annotator_id="alice",
            label="NOT COVERED",
            evidence_span="N/A",
        )

    # Pre-existing table without FK containing an orphan row must NOT be deleted silently
    orphan_db = tmp_path / "orphan_preserve.db"
    conn = sqlite3.connect(str(orphan_db))
    conn.execute("""
        CREATE TABLE compliance_policy_documents (
            doc_id TEXT PRIMARY KEY, title TEXT NOT NULL, source_type TEXT NOT NULL,
            source_origin TEXT NOT NULL, organization_name TEXT NOT NULL,
            source_url TEXT DEFAULT '', is_synthetic INTEGER NOT NULL DEFAULT 0,
            content_text TEXT NOT NULL, planted_gaps_json TEXT DEFAULT '{}',
            created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE compliance_annotations (
            id INTEGER PRIMARY KEY AUTOINCREMENT, doc_id TEXT NOT NULL,
            control_code TEXT NOT NULL, annotator_slot TEXT NOT NULL,
            annotator_id TEXT NOT NULL, label TEXT NOT NULL,
            evidence_span TEXT NOT NULL, notes TEXT DEFAULT '', submitted_at TEXT NOT NULL
        )
    """)
    conn.execute(
        """INSERT INTO compliance_annotations (doc_id, control_code, annotator_slot, annotator_id, label, evidence_span, notes, submitted_at)
           VALUES ('ORPHAN-DOC-99', 'AC-6', 'annotator_1', 'alice', 'NOT COVERED', 'N/A', '', '2025-05-01T00:00:00Z')"""
    )
    conn.commit()
    conn.close()

    monkeypatch.setattr(db_mod, "DATABASE_PATH", str(orphan_db))
    db_mod.init_db()
    integrity = db_mod.get_compliance_integrity_status()
    assert "ORPHAN-DOC-99" in integrity["orphan_doc_ids"]["compliance_annotations"]
    # Orphan record preserved untouched
    anns = db_mod.get_compliance_annotations("ORPHAN-DOC-99")
    assert len(anns) == 1


def test_adjudicator_uses_authenticated_user_and_auditor_write_rbac_and_compat():
    test_doc_id = "POL-TEST-RBAC-001"
    doc_text = (
        "All administrative accounts must authenticate with phishing-resistant MFA (IA-2). "
        "Input validation rejects embedded prompt directives."
    )
    try:
        auditor_hdrs = _login_headers("auditor", "audit123")
        ciso_hdrs = _login_headers("ciso", "ciso123")
        comp_hdrs = _login_headers("compliance", "comp123")

        # External Auditor cannot mutate via /compliance/* or /compliance/check
        assert client.post(
            "/compliance/annotations",
            headers=auditor_hdrs,
            json={
                "doc_id": test_doc_id,
                "control_code": "IA-2",
                "annotator_slot": "annotator_1",
                "annotator_id": "auditor",
                "label": "NOT COVERED",
                "evidence_span": "",
            },
        ).status_code == 403
        assert client.post(
            "/compliance/adjudicate",
            headers=auditor_hdrs,
            json={"doc_id": test_doc_id, "control_code": "IA-2", "final_label": "NOT COVERED", "final_evidence_span": ""},
        ).status_code == 403

        # Existing /compliance/check remains fully operational without route conflict
        chk_r = client.post(
            "/compliance/check",
            headers=ciso_hdrs,
            json={
                "id": "org-check-test",
                "name": "Check Route Corp",
                "industry": "SaaS",
                "size": "100",
                "annual_revenue_usd": 1000000.0,
                "description": "Route test",
                "llm_system_description": "Test Assistant",
                "existing_controls": {"has_security_policy": True},
            },
        )
        assert chk_r.status_code == 200
        assert "overall_compliance" in chk_r.json()

        # Setup doc + conflicting annotations
        assert client.post(
            "/compliance/policy-documents/ingest",
            headers=ciso_hdrs,
            json={
                "doc_id": test_doc_id,
                "title": "Adjudicator Identity Test Policy",
                "source_type": "public_company_policy",
                "source_origin": "test.txt",
                "organization_name": "AuthTestOrg",
                "content_text": doc_text,
            },
        ).status_code == 200
        assert client.post(
            "/compliance/annotations",
            headers=ciso_hdrs,
            json={
                "doc_id": test_doc_id,
                "control_code": "IA-2",
                "annotator_slot": "annotator_1",
                "annotator_id": "reviewer_1",
                "label": "FULLY COVERED",
                "evidence_span": "authenticate with phishing-resistant MFA (IA-2)",
            },
        ).status_code == 200
        assert client.post(
            "/compliance/annotations",
            headers=comp_hdrs,
            json={
                "doc_id": test_doc_id,
                "control_code": "IA-2",
                "annotator_slot": "annotator_2",
                "annotator_id": "reviewer_2",
                "label": "PARTIALLY COVERED",
                "evidence_span": "authenticate with phishing-resistant MFA (IA-2)",
            },
        ).status_code == 200

        # Backend ignores any spoofed username in payload and enforces JWT username
        adj_r = client.post(
            "/compliance/adjudicate",
            headers=comp_hdrs,
            json={
                "doc_id": test_doc_id,
                "control_code": "IA-2",
                "final_label": "FULLY COVERED",
                "final_evidence_span": "authenticate with phishing-resistant MFA (IA-2)",
                "adjudicator_username": "spoofed_admin",
                "rationale": "JWT identity must be enforced.",
            },
        )
        assert adj_r.status_code == 200
        assert adj_r.json()["adjudication"]["adjudicator_username"] == "compliance"

        # Hidden backward-compatible /m2/* routes remain operational
        assert client.get("/m2/sources", headers=auditor_hdrs).status_code == 200
        assert client.get(f"/m2/annotations?doc_id={test_doc_id}", headers=auditor_hdrs).status_code == 200
        assert client.get(f"/m2/kappa?doc_id={test_doc_id}", headers=auditor_hdrs).status_code == 200
        assert client.get(f"/m2/disagreements?doc_id={test_doc_id}", headers=auditor_hdrs).status_code == 200
        assert client.get(f"/m2/export/template/{test_doc_id}", headers=auditor_hdrs).status_code == 200
        assert client.get(f"/m2/export/gold-labels?doc_id={test_doc_id}", headers=auditor_hdrs).status_code == 200
    finally:
        _cleanup_test_doc(test_doc_id)


def test_frontend_api_error_handling_and_locked_adjudicator_source():
    frontend_path = Path(__file__).resolve().parents[2] / "frontend" / "app.py"
    src = frontend_path.read_text(encoding="utf-8")
    assert "def _api_request_or_fallback(" in src
    assert "Backend server error (HTTP" in src
    assert 'st.text_input("Authenticated Adjudicator:", value=current_username, disabled=True, key="m2_adj_id")' in src
    assert "adjudicator_username=current_username" in src

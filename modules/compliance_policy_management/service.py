"""
SentinelAI — Compliance Policy Management & Evidence Annotation Service.

Provides:
1. Public policy source registry (honest metadata without fabricating external files).
2. Real policy document ingestion & validation.
3. Synthetic fictional policy corpus explicitly marked [SYNTHETIC] with planted gaps.
4. Control-wise 3-class coverage labels: FULLY COVERED, PARTIALLY COVERED, NOT COVERED.
5. Exact evidence-span validation against policy text.
6. Independent two-annotator workflow (no self-pairing).
7. Multi-class 3x3 Cohen's Kappa agreement calculation.
8. Disagreement detection & adjudicator reconciliation workflow.
"""

import csv
import io
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

VALID_COVERAGE_LABELS = ("FULLY COVERED", "PARTIALLY COVERED", "NOT COVERED")
VALID_POLICY_SOURCE_TYPES = (
    "public_sans_template",
    "public_university_policy",
    "public_company_policy",
    "synthetic_fictional",
)
VALID_ANNOTATOR_SLOTS = ("annotator_1", "annotator_2")

# Backward-compatible symbol aliases
VALID_M2_LABELS = VALID_COVERAGE_LABELS
VALID_M2_SOURCE_TYPES = VALID_POLICY_SOURCE_TYPES

_MODULE_DIR = Path(__file__).resolve().parent
_CONTROLS_PATH = _MODULE_DIR.parent / "security_control_catalogue" / "controls.json"
_SOURCE_REGISTRY_PATH = _MODULE_DIR / "source_registry.json"
_SYNTHETIC_POLICIES_PATH = _MODULE_DIR / "synthetic_policies.json"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_catalogue_controls() -> List[Dict[str, Any]]:
    if not _CONTROLS_PATH.exists():
        return []
    with open(_CONTROLS_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def load_catalogue_control_codes() -> List[str]:
    return [c["code"] for c in load_catalogue_controls() if c.get("code")]


load_m1_controls = load_catalogue_controls
load_m1_control_codes = load_catalogue_control_codes


def load_source_registry() -> List[Dict[str, Any]]:
    if not _SOURCE_REGISTRY_PATH.exists():
        return []
    with open(_SOURCE_REGISTRY_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def load_synthetic_policies() -> List[Dict[str, Any]]:
    if not _SYNTHETIC_POLICIES_PATH.exists():
        return []
    with open(_SYNTHETIC_POLICIES_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def _normalize_ws(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip().lower())


def validate_policy_ingestion_input(
    title: str,
    source_type: str,
    source_origin: str,
    organization_name: str,
    raw_text: str,
) -> Tuple[str, str, str, str, str]:
    clean_title = (title or "").strip()
    clean_type = (source_type or "").strip()
    clean_origin = (source_origin or "").strip()
    clean_org = (organization_name or "").strip()
    clean_text = (raw_text or "").strip()

    if len(clean_title) < 3:
        raise ValueError("Document title must be at least 3 characters.")
    if clean_type not in VALID_POLICY_SOURCE_TYPES:
        raise ValueError(f"source_type must be one of {VALID_POLICY_SOURCE_TYPES}.")
    if not clean_origin:
        raise ValueError("source_origin (attribution/source description) is required.")
    if not clean_org:
        raise ValueError("organization_name is required.")
    if len(clean_text) < 50:
        raise ValueError("Policy document text must be at least 50 characters.")
    if len(clean_text) > 200000:
        raise ValueError("Policy document text exceeds 200,000 character safety bound.")

    if clean_type == "synthetic_fictional" and "[SYNTHETIC]" not in clean_title.upper():
        clean_title = f"[SYNTHETIC] {clean_title}"

    return clean_title, clean_type, clean_origin, clean_org, clean_text


def validate_annotation_input(
    document_text: str,
    control_code: str,
    label: str,
    evidence_span: str,
    annotator_slot: str,
    annotator_id: str,
) -> Dict[str, str]:
    clean_code = (control_code or "").strip().upper()
    valid_codes = {c.upper() for c in load_catalogue_control_codes()}
    if clean_code not in valid_codes:
        raise ValueError(f"Unknown security control code '{control_code}'. Expected one of {sorted(valid_codes)}.")

    clean_label = (label or "").strip().upper()
    if clean_label not in VALID_COVERAGE_LABELS:
        raise ValueError(f"Label must be one of {VALID_COVERAGE_LABELS}.")

    clean_slot = (annotator_slot or "").strip().lower()
    if clean_slot not in VALID_ANNOTATOR_SLOTS:
        raise ValueError(f"annotator_slot must be one of {VALID_ANNOTATOR_SLOTS}.")

    clean_annotator = (annotator_id or "").strip()
    if len(clean_annotator) < 2:
        raise ValueError("annotator_id must be at least 2 characters.")

    clean_span = (evidence_span or "").strip()
    if clean_label in ("FULLY COVERED", "PARTIALLY COVERED"):
        if len(clean_span) < 10:
            raise ValueError(
                f"Evidence span (min 10 chars quoted from document) is mandatory for '{clean_label}'."
            )
        if _normalize_ws(clean_span) not in _normalize_ws(document_text):
            raise ValueError(
                "Evidence span must match an exact passage in the policy document text (case/whitespace normalized)."
            )
    else:
        if not clean_span:
            clean_span = "N/A — Control requirement absent from policy text."

    return {
        "control_code": clean_code,
        "label": clean_label,
        "evidence_span": clean_span,
        "annotator_slot": clean_slot,
        "annotator_id": clean_annotator,
    }


validate_m2_annotation_input = validate_annotation_input


def pair_dual_annotations(
    annotations: List[Dict[str, Any]],
    adjudications: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """
    Groups annotations by (doc_id, control_code) and returns paired items where
    both annotator_1 and annotator_2 have independently submitted labels.
    """
    adj_map = {
        (a["doc_id"], a["control_code"]): a for a in (adjudications or [])
    }
    grouped: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for row in annotations:
        key = (row["doc_id"], row["control_code"])
        entry = grouped.setdefault(key, {"doc_id": row["doc_id"], "control_code": row["control_code"]})
        entry[row["annotator_slot"]] = row

    paired: List[Dict[str, Any]] = []
    for key, entry in sorted(grouped.items()):
        a1 = entry.get("annotator_1")
        a2 = entry.get("annotator_2")
        if a1 and a2:
            adj = adj_map.get(key)
            disagreement = a1["label"] != a2["label"]
            paired.append({
                "doc_id": entry["doc_id"],
                "control_code": entry["control_code"],
                "annotator_1_id": a1["annotator_id"],
                "annotator_1_label": a1["label"],
                "annotator_1_span": a1["evidence_span"],
                "annotator_2_id": a2["annotator_id"],
                "annotator_2_label": a2["label"],
                "annotator_2_span": a2["evidence_span"],
                "has_disagreement": disagreement,
                "adjudication_status": "Resolved" if adj else ("Pending Adjudication" if disagreement else "Consensus"),
                "final_label": adj["final_label"] if adj else (a1["label"] if not disagreement else None),
                "adjudicator_username": adj["adjudicator_username"] if adj else None,
            })
    return paired


def compute_multiclass_cohens_kappa(
    paired_records: List[Dict[str, Any]],
    labels: Tuple[str, ...] = VALID_COVERAGE_LABELS,
) -> Dict[str, Any]:
    """
    Computes exact 3-class Cohen's Kappa over paired independent annotations
    (Annotator 1 vs Annotator 2) across FULLY COVERED, PARTIALLY COVERED, NOT COVERED.
    """
    n = len(paired_records)
    matrix: Dict[str, Dict[str, int]] = {
        r_lbl: {c_lbl: 0 for c_lbl in labels} for r_lbl in labels
    }

    for rec in paired_records:
        l1 = rec.get("annotator_1_label")
        l2 = rec.get("annotator_2_label")
        if l1 in matrix and l2 in matrix[l1]:
            matrix[l1][l2] += 1

    if n == 0:
        return {
            "sample_size": 0,
            "labels": list(labels),
            "confusion_matrix": matrix,
            "agreement_count": 0,
            "disagreement_count": 0,
            "observed_agreement_po": 0.0,
            "expected_agreement_pe": 0.0,
            "cohens_kappa": None,
            "interpretation": "No paired dual-annotator records yet.",
            "is_illustrative_sample": False,
        }

    agree_count = sum(matrix[lbl][lbl] for lbl in labels)
    disagree_count = n - agree_count
    p_o = agree_count / n

    p_e = 0.0
    for lbl in labels:
        row_marg = sum(matrix[lbl][c] for c in labels) / n
        col_marg = sum(matrix[r][lbl] for r in labels) / n
        p_e += row_marg * col_marg

    kappa: Optional[float] = None
    if (1.0 - p_e) > 1e-9:
        kappa = round((p_o - p_e) / (1.0 - p_e), 4)

    if kappa is None:
        interp = "Undefined (1 - p_e == 0: single-label agreement distribution)"
    elif kappa >= 0.81:
        interp = "Almost Perfect Agreement"
    elif kappa >= 0.61:
        interp = "Substantial Agreement"
    elif kappa >= 0.41:
        interp = "Moderate Agreement"
    elif kappa >= 0.21:
        interp = "Fair Agreement"
    else:
        interp = "Slight / Poor Agreement"

    return {
        "sample_size": n,
        "labels": list(labels),
        "confusion_matrix": matrix,
        "agreement_count": agree_count,
        "disagreement_count": disagree_count,
        "observed_agreement_po": round(p_o, 4),
        "expected_agreement_pe": round(p_e, 4),
        "cohens_kappa": kappa,
        "interpretation": interp,
        "is_illustrative_sample": False,
    }


def get_illustrative_kappa_sample() -> Dict[str, Any]:
    """
    Provides a clearly flagged illustrative calculation workflow using synthetic
    walkthrough pairs ONLY when real dual-annotator submissions do not yet exist.
    Never presented as real human evaluation results.
    """
    sample_pairs = [
        {"annotator_1_label": "FULLY COVERED", "annotator_2_label": "FULLY COVERED"},
        {"annotator_1_label": "FULLY COVERED", "annotator_2_label": "FULLY COVERED"},
        {"annotator_1_label": "FULLY COVERED", "annotator_2_label": "PARTIALLY COVERED"},
        {"annotator_1_label": "PARTIALLY COVERED", "annotator_2_label": "PARTIALLY COVERED"},
        {"annotator_1_label": "PARTIALLY COVERED", "annotator_2_label": "NOT COVERED"},
        {"annotator_1_label": "NOT COVERED", "annotator_2_label": "NOT COVERED"},
        {"annotator_1_label": "NOT COVERED", "annotator_2_label": "NOT COVERED"},
        {"annotator_1_label": "FULLY COVERED", "annotator_2_label": "FULLY COVERED"},
        {"annotator_1_label": "PARTIALLY COVERED", "annotator_2_label": "PARTIALLY COVERED"},
        {"annotator_1_label": "NOT COVERED", "annotator_2_label": "NOT COVERED"},
    ]
    stats = compute_multiclass_cohens_kappa(sample_pairs)
    stats["is_illustrative_sample"] = True
    stats["disclaimer"] = (
        "SAMPLE ILLUSTRATIVE WORKFLOW DATA ONLY — NOT REAL HUMAN ANNOTATIONS OR PROJECT RESULTS. "
        "Submit independent Annotator 1 and Annotator 2 labels to compute real project Cohen's Kappa."
    )
    return stats


_FORMULA_TRIGGER_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _sanitize_csv_cell(value: Any) -> Any:
    """Neutralizes spreadsheet formula injection (CWE-1236) for string cells while preserving numbers."""
    if isinstance(value, str):
        cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", value)
        if cleaned and (
            cleaned.startswith(_FORMULA_TRIGGER_PREFIXES)
            or cleaned.lstrip(" ").startswith(("=", "+", "-", "@"))
        ):
            return f"'{cleaned}"
        return cleaned
    return value


def export_dual_annotation_template_csv(doc_id: str) -> bytes:
    """Exports a blank CSV template across all 14 NIST SP 800-53 catalogue controls for offline human annotators."""
    controls = load_catalogue_controls()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "doc_id",
        "control_code",
        "control_title",
        "annotator_slot (annotator_1|annotator_2)",
        "annotator_id",
        "label (FULLY COVERED|PARTIALLY COVERED|NOT COVERED)",
        "evidence_span (exact quote from policy)",
        "notes",
    ])
    safe_doc_id = _sanitize_csv_cell(doc_id)
    for c in controls:
        writer.writerow([safe_doc_id, _sanitize_csv_cell(c["code"]), _sanitize_csv_cell(c["title"]), "", "", "", "", ""])
    return buf.getvalue().encode("utf-8")


def export_gold_labels_json(
    documents: List[Dict[str, Any]],
    annotations: List[Dict[str, Any]],
    adjudications: List[Dict[str, Any]],
) -> bytes:
    paired = pair_dual_annotations(annotations, adjudications)
    kappa = compute_multiclass_cohens_kappa(paired)
    payload = {
        "module": "Compliance Policy Management & Evidence Annotation",
        "exported_at": utc_now_iso(),
        "documents_count": len(documents),
        "raw_annotations_count": len(annotations),
        "paired_items_count": len(paired),
        "adjudications_count": len(adjudications),
        "cohens_kappa_summary": kappa,
        "documents": documents,
        "paired_annotations": paired,
        "adjudications": adjudications,
    }
    return json.dumps(payload, indent=2).encode("utf-8")

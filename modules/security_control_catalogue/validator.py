"""
SentinelAI — Security Control Catalogue & Threat Mapping Validator
Validates JSON/CSV schemas, referential integrity, NIST CSF 2.0 subcategory mappings,
normalized many-to-many edge tables, and 100% questionnaire coverage for
NIST SP 800-53 Rev. 5, ISO/IEC 27001:2022, and OWASP Top 10 for LLM (2025).
"""

import csv
import json
from pathlib import Path
from typing import Any, Dict, List


def validate_control_catalogue() -> Dict[str, Any]:
    """Programmatic validator returning structured counts, errors, and warnings."""
    base_dir = Path(__file__).resolve().parent

    controls_json_path = base_dir / "controls.json"
    controls_csv_path = base_dir / "controls.csv"
    iso_nist_path = base_dir / "iso_nist_mapping.csv"
    threats_json_path = base_dir / "threats.json"
    mapping_json_path = base_dir / "threat_control_mapping.json"
    m2m_csv_path = base_dir / "threat_control_many_to_many.csv"
    questionnaire_json_path = base_dir / "questionnaire.json"

    errors: List[str] = []
    warnings: List[str] = []

    if not controls_json_path.exists():
        errors.append(f"Missing file: {controls_json_path.name}")
        return {"errors": errors, "warnings": warnings, "coverage_pct": 0.0}

    with open(controls_json_path, "r", encoding="utf-8") as f:
        controls_data = json.load(f)

    control_codes = set()
    control_ids = set()
    csf_2_0_count = 0
    for c in controls_data:
        control_codes.add(c["code"])
        control_ids.add(c["control_id"])
        if str(c.get("nist_csf_2_0_subcategory", "")).strip():
            csf_2_0_count += 1
        else:
            errors.append(f"Control {c['control_id']} missing nist_csf_2_0_subcategory.")

    if controls_csv_path.exists():
        with open(controls_csv_path, "r", encoding="utf-8") as f:
            csv_controls = list(csv.DictReader(f))
        if len(csv_controls) != len(controls_data):
            errors.append(
                f"Parity mismatch: controls.json has {len(controls_data)}, controls.csv has {len(csv_controls)}"
            )
        for row in csv_controls:
            if not str(row.get("nist_csf_2_0_subcategory", "")).strip():
                errors.append(f"controls.csv row {row.get('control_id')} missing nist_csf_2_0_subcategory.")
    else:
        errors.append("Missing controls.csv")

    if not threats_json_path.exists():
        errors.append(f"Missing file: {threats_json_path.name}")
        return {"errors": errors, "warnings": warnings, "coverage_pct": 0.0}

    with open(threats_json_path, "r", encoding="utf-8") as f:
        threats_data = json.load(f)
    threat_ids = {t["threat_id"] for t in threats_data}

    if not mapping_json_path.exists():
        errors.append(f"Missing file: {mapping_json_path.name}")
        return {"errors": errors, "warnings": warnings, "coverage_pct": 0.0}

    with open(mapping_json_path, "r", encoding="utf-8") as f:
        mapping_data = json.load(f)

    mapped_threats = set()
    expected_m2m_edges = set()
    for m in mapping_data:
        tid = m["threat_id"]
        if tid not in threat_ids:
            errors.append(f"Mapping references unknown Threat ID: {tid}")
        mapped_threats.add(tid)
        for pc in m.get("primary_nist_controls", []):
            if pc not in control_ids:
                errors.append(f"Mapping references unknown primary NIST Control: {pc}")
            expected_m2m_edges.add((tid, pc, "primary"))
        for sc in m.get("secondary_nist_controls", []):
            if sc not in control_ids:
                errors.append(f"Mapping references unknown secondary NIST Control: {sc}")
            expected_m2m_edges.add((tid, sc, "secondary"))

    iso_rows_count = 0
    if iso_nist_path.exists():
        with open(iso_nist_path, "r", encoding="utf-8") as f:
            iso_rows = list(csv.DictReader(f))
        iso_rows_count = len(iso_rows)
        for row in iso_rows:
            if row["nist_control_code"] not in control_codes:
                errors.append(f"ISO mapping references code not in primary catalogue: {row['nist_control_code']}")
    else:
        errors.append("Missing iso_nist_mapping.csv")

    m2m_rows_count = 0
    if m2m_csv_path.exists():
        with open(m2m_csv_path, "r", encoding="utf-8") as f:
            m2m_rows = list(csv.DictReader(f))
        m2m_rows_count = len(m2m_rows)
        seen_edges = set()
        for row in m2m_rows:
            tid = row.get("threat_id", "")
            cid = row.get("control_id", "")
            tier = row.get("mapping_tier", "")
            if tid not in threat_ids:
                errors.append(f"M2M CSV references unknown Threat ID: {tid}")
            if cid not in control_ids:
                errors.append(f"M2M CSV references unknown Control ID: {cid}")
            seen_edges.add((tid, cid, tier))
        if seen_edges != expected_m2m_edges:
            errors.append(
                f"M2M CSV edge set mismatch: expected {len(expected_m2m_edges)} edges, saw {len(seen_edges)}."
            )
    else:
        errors.append("Missing threat_control_many_to_many.csv")

    coverage_pct = 0.0
    q_count = 0
    total_possible_score = 0
    if questionnaire_json_path.exists():
        with open(questionnaire_json_path, "r", encoding="utf-8") as f:
            q_data = json.load(f)
        q_count = len(q_data)
        covered_codes = set()
        for q in q_data:
            c_code = q["control_code"]
            covered_codes.add(c_code)
            total_possible_score += q["scoring_weights"].get("Yes", 10)
            if c_code not in control_codes:
                errors.append(f"Questionnaire references unknown control code: {c_code}")
        coverage_pct = (len(covered_codes) / max(len(control_codes), 1)) * 100.0
        missing_codes = sorted(control_codes - covered_codes)
        if missing_codes:
            errors.append(f"Questionnaire missing control coverage for: {', '.join(missing_codes)}")
    else:
        errors.append("Missing questionnaire.json")

    return {
        "controls_count": len(controls_data),
        "csf_2_0_mapped_count": csf_2_0_count,
        "threats_count": len(threats_data),
        "mapped_threats_count": len(mapped_threats),
        "iso_olir_rows": iso_rows_count,
        "m2m_edges_count": m2m_rows_count,
        "questionnaire_count": q_count,
        "total_possible_score": total_possible_score,
        "coverage_pct": round(coverage_pct, 2),
        "errors": errors,
        "warnings": warnings,
    }


validate_m1_catalogue = validate_control_catalogue


def run_validation() -> int:
    print("=" * 75)
    print("   SENTINELAI: CONTROL CATALOGUE & THREAT MAPPING INTEGRITY VALIDATOR")
    print("=" * 75)

    res = validate_control_catalogue()
    print(f"[Controls] {res['controls_count']} controls ({res['csf_2_0_mapped_count']} with NIST CSF 2.0 subcategories)")
    print(f"[Threats] {res['threats_count']} OWASP LLM 2025 threats ({res['mapped_threats_count']} mapped)")
    print(f"[ISO OLIR Crosswalk] {res['iso_olir_rows']} ISO/IEC 27001:2022 crosswalk relationships")
    print(f"[Many-to-Many CSV] {res['m2m_edges_count']} normalized threat-to-control edges")
    print(f"[Questionnaire] {res['questionnaire_count']} questions | Coverage: {res['coverage_pct']:.1f}% | Max Score: {res['total_possible_score']}")

    print("\n" + "=" * 75)
    print("                           VALIDATION SUMMARY")
    print("=" * 75)

    errors = res["errors"]
    warnings = res["warnings"]
    if not errors and not warnings:
        print("VALIDATION PASSED: 0 errors, 0 warnings, 100.0% control questionnaire coverage.")
        return 0
    if errors:
        print(f"ERRORS ({len(errors)}):")
        for e in errors:
            print(f"   - {e}")
    if warnings:
        print(f"WARNINGS ({len(warnings)}):")
        for w in warnings:
            print(f"   - {w}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(run_validation())

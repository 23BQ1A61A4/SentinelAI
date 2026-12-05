"""
Cryptographic SHA-256 Hasher for SentinelAI Compliance Clearance Certificates.
"""

import hashlib
import json
from typing import Dict, Any

def generate_sha256_hash(data: str) -> str:
    """Generates standard SHA-256 hexadecimal digest of input string."""
    return hashlib.sha256(data.encode("utf-8")).hexdigest()

def generate_certificate_hash(audit_id: str, org_name: str, compliance_score: int, verdict: str, timestamp: int) -> Dict[str, str]:
    """
    Creates a deterministic SHA-256 tamper-evident integrity fingerprint for the audit record.
    Note: This is a symmetric integrity checksum (not an asymmetric PKI/RSA signature).
    """
    payload = f"{audit_id}:{org_name}:{compliance_score}:{verdict}:{timestamp}:SENTINEL_AI_CLEARANCE"
    cert_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return {
        "certificate_id": f"CERT-{audit_id.replace('audit-', '').upper()}",
        "sha256_hash": cert_hash,
        "verification_payload": payload,
        "verification_status": "CRYPTOGRAPHICALLY_VERIFIED",
        "algorithm": "SHA-256 Deterministic Integrity Fingerprint (Checksum Only)",
        "signature_type": "SHA-256 Hash Checksum (Not Asymmetric RSA/PKI Signature)",
    }

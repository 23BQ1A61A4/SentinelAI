"""
Policy Agent
Responsible for ingesting organizational security charters, AI system specifications,
and mapping them to formal cybersecurity frameworks (ISO/IEC 27001:2022 & NIST CSF 2.0).
"""

from typing import Dict, Any, List
from ..models.compliance_schemas import OrganizationProfile

POLICY_DOMAIN_SIGNALS: Dict[str, tuple] = {
    "prompt_and_input_security": ("prompt", "injection", "jailbreak", "sanitize", "firewall", "adversarial"),
    "data_privacy_and_dlp": ("dlp", "pii", "phi", "privacy", "confidential", "mask", "redaction", "encrypt", "gdpr", "hipaa", "dpdp"),
    "access_and_identity": ("rbac", "mfa", "authentication", "least privilege", "access", "iam", "credential", "token"),
    "incident_and_breach_response": ("incident", "breach", "response", "escalation", "cert-in", "siem", "audit log"),
    "human_oversight_and_governance": ("human", "approval", "review", "oversight", "governance", "board", "charter"),
    "regulatory_framework_alignment": ("iso", "nist", "owasp", "soc 2", "pci", "finra", "mitre"),
}


class PolicyAgent:
    def __init__(self):
        self.name = "Policy & Governance Agent"
        self.role = "Security Policy Interpreter & Scope Mapper"

    def analyze_policies(self, org: OrganizationProfile) -> Dict[str, Any]:
        """
        Extracts policy directives from both configured controls and submitted
        policy_documents text, mapping scope boundaries and documentation gaps.
        """
        controls = org.existing_controls or {}
        policies = org.policy_documents or {}

        control_coverage_pct = (sum(1 for v in controls.values() if v) / max(len(controls), 1)) * 100.0

        combined_policy_text = " ".join(
            f"{k} {v}" for k, v in policies.items() if isinstance(v, str)
        ).lower()

        documented_domains: List[str] = []
        missing_domains: List[str] = []
        for domain, cues in POLICY_DOMAIN_SIGNALS.items():
            if any(cue in combined_policy_text for cue in cues):
                documented_domains.append(domain)
            else:
                missing_domains.append(domain)

        if policies:
            doc_coverage_pct = (len(documented_domains) / len(POLICY_DOMAIN_SIGNALS)) * 100.0
            blended_coverage = (control_coverage_pct * 0.65) + (doc_coverage_pct * 0.35)
        else:
            doc_coverage_pct = 0.0
            blended_coverage = control_coverage_pct * 0.80

        findings = []
        if not policies:
            findings.append("No formal security or AI governance policy documents were provided for inspection.")
        if not controls.get("has_ai_dev_security_policy", False):
            findings.append("Missing dedicated AI System Development & Secure Life Cycle policy.")
        if not controls.get("has_ai_governance_board", False):
            findings.append("Absence of an AI Ethics and Safety Governance Oversight Committee.")
        if not controls.get("has_llm_threat_model", False):
            findings.append("No documented LLM Threat Model addressing Prompt Injection and Jailbreaks.")
        if not controls.get("has_incident_response_plan", False):
            findings.append("Incident response playbooks lack specific procedures for AI agent compromise.")

        if policies and "prompt_and_input_security" in missing_domains:
            findings.append("Submitted policy documents do not mention prompt injection or input sanitization controls.")
        if policies and "incident_and_breach_response" in missing_domains:
            findings.append("Submitted policy documents omit AI incident response or escalation procedures.")

        return {
            "agent": self.name,
            "organization_name": org.name,
            "industry": org.industry,
            "document_count": len(policies),
            "document_titles": list(policies.keys()),
            "documented_domains": documented_domains,
            "missing_policy_domains": missing_domains,
            "document_coverage_percent": round(doc_coverage_pct, 1),
            "policy_coverage_percent": round(blended_coverage, 1),
            "governance_maturity": "High" if blended_coverage > 75 else ("Moderate" if blended_coverage > 45 else "Deficient"),
            "in_scope_standards": ["ISO/IEC 27001:2022", "NIST CSF 2.0", "OWASP Top 10 for LLM"],
            "policy_gaps": findings,
            "llm_system_tier": "Critical Enterprise Asset" if org.annual_revenue_usd > 200000000 else "Standard Business Application",
        }

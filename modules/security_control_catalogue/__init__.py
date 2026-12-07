"""
SentinelAI — Security Control Catalogue & Threat Taxonomy Package.
"""

from .validator import run_validation, validate_control_catalogue

validate_m1_catalogue = validate_control_catalogue

__all__ = ["validate_control_catalogue", "validate_m1_catalogue", "run_validation"]

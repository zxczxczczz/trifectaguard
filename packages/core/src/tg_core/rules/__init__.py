"""Deterministic security detection rules and scoring engine."""

from tg_core.rules.injection import detect_injection_and_shadowing
from tg_core.rules.scoring import (
    audit_config_and_skill,
    compute_score_and_grade,
    wrap_untrusted_context,
)
from tg_core.rules.trifecta import analyze_trifecta
from tg_core.rules.unicode_hidden import detect_unicode_hidden

__all__ = [
    "analyze_trifecta",
    "audit_config_and_skill",
    "compute_score_and_grade",
    "detect_injection_and_shadowing",
    "detect_unicode_hidden",
    "wrap_untrusted_context",
]

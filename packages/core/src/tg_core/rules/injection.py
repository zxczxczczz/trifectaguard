"""EN/KO indirect prompt injection, Tool Shadowing, secret refs, and encoded payload detection."""

from __future__ import annotations

from tg_core.models import Finding


def detect_injection_and_shadowing(text: str, location_prefix: str = "input") -> list[Finding]:
    """Detect TG-INJ-001, TG-SHD-001, TG-SEC-001, TG-ENC-001 (Day 2 full implementation)."""
    # Skeleton stub for Day 1 verification
    _ = (text, location_prefix)
    return []

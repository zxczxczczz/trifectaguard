"""Zero-width Unicode, BiDi control character, and hidden HTML detection (TG-UNI-001)."""

from __future__ import annotations

from tg_core.models import Finding


def detect_unicode_hidden(text: str, location_prefix: str = "input") -> list[Finding]:
    """Detect zero-width, BiDi, and hidden HTML instructions (Day 2 full implementation)."""
    # Skeleton stub for Day 1 verification
    _ = (text, location_prefix)
    return []

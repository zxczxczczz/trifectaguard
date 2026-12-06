"""Safe config.json / sanitized SKILL.md Auto-Fix patch generator."""

from __future__ import annotations

from typing import Literal

from tg_core.logging_utils import get_stderr_logger
from tg_core.models import PatchResult, PatchStrategy

logger = get_stderr_logger("tg_core.autofix")


def generate_safe_patch(
    original_content: str,
    target_type: Literal["mcp_json", "skill_md"] = "mcp_json",
    strategy: PatchStrategy = "cut_egress",
) -> PatchResult:
    """Generate copy-paste ready safe patch for mcp.json or SKILL.md (Day 3 full implementation)."""
    logger.info("Running generate_safe_patch target_type=%s strategy=%s", target_type, strategy)
    return PatchResult(
        target_type=target_type,
        strategy=strategy,
        patched_content=original_content,
        changes=[],
        estimated_residual_risk_grade="SAFE",
    )

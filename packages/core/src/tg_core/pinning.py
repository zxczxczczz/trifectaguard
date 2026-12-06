"""Normalized SHA-256 Lockfile generation and Rug Pull diff verification."""

from __future__ import annotations

import hashlib
import json

from tg_core.logging_utils import get_stderr_logger
from tg_core.models import LockfileSnapshot, MCPToolDefinition, PinningDiffResult

logger = get_stderr_logger("tg_core.pinning")


def hash_tool_definition(tool: MCPToolDefinition) -> str:
    """Compute canonical SHA-256 hash of an MCPToolDefinition."""
    canonical = json.dumps(
        tool.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def create_lockfile_snapshot(tools: list[MCPToolDefinition]) -> LockfileSnapshot:
    """Generate a SHA-256 lockfile snapshot for a list of MCP tools."""
    return LockfileSnapshot(tools={t.name: hash_tool_definition(t) for t in tools})


def verify_tool_pinning(
    baseline_lockfile_json: str,
    current_config_or_tools_json: str,
) -> PinningDiffResult:
    """Compare baseline lockfile snapshot against current MCP config/tools (Day 3 full implementation)."""
    logger.info("Running verify_tool_pinning skeleton")
    _ = (baseline_lockfile_json, current_config_or_tools_json)
    return PinningDiffResult(
        status="UNCHANGED",
        changed_tools=[],
        new_injection_detected=False,
        korean_summary="스켈레톤 응답: Lockfile 비교 엔진 준비 완료 (Day 3 상세 Diff 구현 예정).",
    )

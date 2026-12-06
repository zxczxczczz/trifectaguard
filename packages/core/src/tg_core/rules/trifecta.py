"""Lethal Trifecta 3-axis (Private / Untrusted / Egress) tagging and attack path builder."""

from __future__ import annotations

from tg_core.models import AttackPath, Finding, MCPToolDefinition, TrifectaAxes
from tg_policy import PolicyConfig, load_default_policy


def analyze_trifecta(
    tools: list[MCPToolDefinition],
    policy: PolicyConfig | None = None,
) -> tuple[TrifectaAxes, list[AttackPath], list[Finding]]:
    """Tag tools across 3 axes and detect Lethal Trifecta completion (Day 2 full implementation)."""
    _ = (tools, policy or load_default_policy())
    return TrifectaAxes(), [], []

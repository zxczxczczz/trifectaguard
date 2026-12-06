"""TrifectaGuard core package (Phase 1-3 shared pure Python security engine)."""

from tg_core.autofix import generate_safe_patch
from tg_core.models import (
    AttackPath,
    AuditReport,
    Finding,
    LockfileSnapshot,
    MCPToolDefinition,
    PatchResult,
    PinningDiffResult,
    SimulationResult,
    TaintDecision,
    TaintState,
    TrifectaAxes,
)
from tg_core.pinning import verify_tool_pinning
from tg_core.rules.scoring import audit_config_and_skill
from tg_core.simulator import simulate_trifecta_attack
from tg_core.taint_engine import TaintEngine

__all__ = [
    "AttackPath",
    "AuditReport",
    "Finding",
    "LockfileSnapshot",
    "MCPToolDefinition",
    "PatchResult",
    "PinningDiffResult",
    "SimulationResult",
    "TaintDecision",
    "TaintEngine",
    "TaintState",
    "TrifectaAxes",
    "audit_config_and_skill",
    "generate_safe_patch",
    "simulate_trifecta_attack",
    "verify_tool_pinning",
]

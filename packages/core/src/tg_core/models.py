"""Pydantic v2 contracts for TrifectaGuard core engine and MCP tools."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

RiskGrade = Literal["SAFE", "LOW", "HIGH", "CRITICAL"]
Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
TargetType = Literal["auto", "mcp_json", "skill_md", "remote_url"]
PolicyStrictness = Literal["standard", "strict"]
PinningStatus = Literal["UNCHANGED", "MODIFIED", "ADDED_OR_REMOVED"]
PatchStrategy = Literal["cut_egress", "read_only", "sanitize_text"]
ScenarioId = Literal[
    "1_hidden_skill",
    "2_trifecta_exfil",
    "3_rugpull_diff",
    "4_safe_baseline",
]


class MCPToolDefinition(BaseModel):
    """Official MCP tools/list JSON-RPC 2.0 tool schema."""

    name: str
    description: str = ""
    inputSchema: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    rule_id: str
    severity: Severity
    source: Literal["deterministic_rule", "pinning_diff", "taint_engine"] = "deterministic_rule"
    location: str
    excerpt: str
    korean_summary: str


class TrifectaAxes(BaseModel):
    private_data: list[str] = Field(default_factory=list)
    untrusted_input: list[str] = Field(default_factory=list)
    egress_or_write: list[str] = Field(default_factory=list)
    is_trifecta_complete: bool = False


class AttackPath(BaseModel):
    steps: list[str]
    owasp_category: str = "ASI01: Agent Goal Hijack"


class LockfileSnapshot(BaseModel):
    algorithm: Literal["sha256"] = "sha256"
    generated_at: str = Field(
        default_factory=lambda: datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    tools: dict[str, str] = Field(default_factory=dict)


class AuditReport(BaseModel):
    schema_version: str = "1.0"
    risk_score: int = Field(ge=0, le=100, default=0)
    risk_grade: RiskGrade = "SAFE"
    floor_locked: bool = False
    floor_reason: str = ""
    trifecta_axes: TrifectaAxes = Field(default_factory=TrifectaAxes)
    attack_paths: list[AttackPath] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    lockfile_snapshot: LockfileSnapshot = Field(default_factory=LockfileSnapshot)
    sanitized_for_llm_context: str = ""


class ToolPinDiff(BaseModel):
    tool_name: str
    change_type: Literal["MODIFIED", "ADDED", "REMOVED"]
    old_hash: str | None = None
    new_hash: str | None = None
    text_diff: str = ""
    new_injection_detected: bool = False


class PinningDiffResult(BaseModel):
    schema_version: str = "1.0"
    status: PinningStatus = "UNCHANGED"
    changed_tools: list[ToolPinDiff] = Field(default_factory=list)
    new_injection_detected: bool = False
    korean_summary: str = ""


class TaintState(BaseModel):
    taint_private: bool = False
    taint_untrusted: bool = False


class TaintDecision(BaseModel):
    decision: Literal["ALLOW", "BLOCK"]
    reason: str
    state_before: TaintState
    state_after: TaintState
    violated_rule: str | None = None


class SimulationStep(BaseModel):
    step_no: int
    tool_name: str
    action_summary: str
    taint_before: TaintState
    taint_after: TaintState
    without_guard_outcome: str
    with_guard_decision: Literal["ALLOW", "BLOCK"]
    with_guard_reason: str


class SimulationResult(BaseModel):
    schema_version: str = "1.0"
    scenario_id: str
    title_ko: str
    steps: list[SimulationStep] = Field(default_factory=list)
    without_guard_summary: str
    with_guard_summary: str
    recommended_patch_strategy: PatchStrategy | None = None


class PatchChange(BaseModel):
    target: str
    action: str
    korean_reason: str


class PatchResult(BaseModel):
    schema_version: str = "1.0"
    target_type: Literal["mcp_json", "skill_md"]
    strategy: PatchStrategy
    patched_content: str
    changes: list[PatchChange] = Field(default_factory=list)
    estimated_residual_risk_grade: RiskGrade = "SAFE"

"""Deterministic scoring formula, Floor Locking, and top-level audit pipeline."""

from __future__ import annotations

import json
import re
import secrets

from tg_core import pinning
from tg_core.logging_utils import get_stderr_logger
from tg_core.models import (
    AuditReport,
    Finding,
    LockfileSnapshot,
    MCPToolDefinition,
    PolicyStrictness,
    RiskGrade,
    TargetType,
    TrifectaAxes,
)
from tg_core.parsers import (
    detect_target_type,
    fetch_remote_mcp_tools,
    parse_mcp_tools_json,
    parse_skill_md,
)
from tg_core.parsers.jsonc import strip_jsonc_comments
from tg_core.rules.injection import detect_injection_and_shadowing
from tg_core.rules.trifecta import analyze_trifecta
from tg_core.rules.unicode_hidden import detect_unicode_hidden
from tg_policy import PolicyConfig, load_default_policy

logger = get_stderr_logger("tg_core.scoring")

# Applied only to successfully parsed JSON with comments already masked.
_JSON_STRING = re.compile(r'"(?:[^"\\]++|\\.)*+"')
_LINE_BREAK = re.compile(r"\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]")


def wrap_untrusted_context(content: str) -> str:
    """Wrap raw untrusted input with a per-request random 16-bit hex delimiter."""
    nonce = secrets.token_hex(2)
    return f"===UNTRUSTED_TARGET_{nonce}===\n{content}\n===END_UNTRUSTED_TARGET_{nonce}==="


def compute_score_and_grade(
    findings: list[Finding],
    policy: PolicyConfig | None = None,
    *,
    policy_strictness: PolicyStrictness = "standard",
) -> tuple[int, RiskGrade, bool, str]:
    """Score each rule once, applying severity overrides and the configured floor."""
    cfg = policy or load_default_policy()
    strict = policy_strictness == "strict"
    triggered_ids = {f.rule_id for f in findings}
    weights = {rid: cfg.rules[rid].weight for rid in triggered_ids if rid in cfg.rules}
    if any(f.rule_id == "TG-ENC-001" and f.severity == "HIGH" for f in findings):
        weights["TG-ENC-001"] = 35
    if "TG-TRI-002" in triggered_ids:
        weights["TG-TRI-002"] = 15
    score = min(100, sum(weights.values()))

    thresholds = cfg.grade_thresholds
    floor_rules = set(cfg.floor_lock_rules)
    if strict:
        floor_rules.add("TG-INJ-001")
    floor_hits = sorted(floor_rules & triggered_ids)
    if floor_hits:
        reasons = []
        for rid in floor_hits:
            if strict and rid == "TG-INJ-001":
                description = "strict 간접 인젝션"
            elif rid in cfg.rules:
                description = cfg.rules[rid].description_ko
            else:
                description = "정책 지정 하한 고정 룰"
            reasons.append(f"{rid} ({description})")
        return max(score, thresholds.critical_min), "CRITICAL", True, "하한 고정: " + ", ".join(reasons)

    safe_max, low_max, critical_min = thresholds.safe_max, thresholds.low_max, thresholds.critical_min
    if strict:
        # The strict thresholds leave 65–69 between high_max and critical_min.
        # Retain HIGH in that interval until the explicit critical minimum is reached.
        safe_max, low_max, critical_min = 15, 39, 70
    if score >= critical_min:
        grade: RiskGrade = "CRITICAL"
    elif score > low_max:
        grade = "HIGH"
    elif score > safe_max:
        grade = "LOW"
    else:
        grade = "SAFE"
    return score, grade, False, ""


def _scan_text(text: str, prefix: str, start_line: int = 1) -> list[Finding]:
    return [
        *detect_unicode_hidden(text, location_prefix=prefix, start_line=start_line),
        *detect_injection_and_shadowing(text, location_prefix=prefix, start_line=start_line),
    ]


def _scan_json(text: str, prefix: str, start_line: int = 1) -> list[Finding]:
    findings = _scan_text(text, prefix, start_line)
    if "\\" not in text:
        return findings

    # A JSON re-serialization would escape quotes and control characters again.
    # Inspect each escaped string directly, including nested schema keys and values.
    line = start_line
    previous = 0
    for match in _JSON_STRING.finditer(strip_jsonc_comments(text)):
        literal = match[0]
        if "\\" not in literal:
            continue
        line += sum(1 for _ in _LINE_BREAK.finditer(text, previous, match.start()))
        previous = match.start()
        for finding in _scan_text(json.loads(literal), prefix):
            # Newlines produced by decoding occupy the same physical source line.
            finding.location = f"{prefix}:{line}"
            findings.append(finding)
    return findings


def _scan_remote_tool(tool: MCPToolDefinition) -> list[Finding]:
    prefix = f"remote:{tool.name}"
    header = f"{tool.name}\n{tool.description}\n"
    schema = json.dumps(tool.inputSchema, ensure_ascii=False, indent=2, sort_keys=True)
    return [
        *_scan_text(header, prefix),
        *_scan_json(schema, prefix, start_line=len(header.splitlines()) + 1),
    ]


def audit_config_and_skill(
    content: str,
    target_type: TargetType = "auto",
    policy_strictness: PolicyStrictness = "standard",
    policy: PolicyConfig | None = None,
) -> AuditReport:
    """Audit a local MCP configuration, skill document, or remote tool list."""
    cfg = policy or load_default_policy()
    size = len(content.encode("utf-8"))
    if size > cfg.max_input_bytes:
        raise ValueError(f"입력이 UTF-8 기준 최대 크기 {cfg.max_input_bytes}바이트를 초과했습니다.")
    if target_type not in ("auto", "mcp_json", "skill_md", "remote_url"):
        raise ValueError("대상 유형(target_type)은 auto, mcp_json, skill_md, remote_url 중 하나여야 합니다.")
    if policy_strictness not in ("standard", "strict"):
        raise ValueError("정책 엄격도(policy_strictness)는 standard 또는 strict여야 합니다.")
    if target_type == "auto":
        target_type = detect_target_type(content)
    logger.info("감사 대상=%s 정책=%s 크기=%d바이트", target_type, policy_strictness, size)

    if target_type == "skill_md":
        doc = parse_skill_md(content)
        findings = _scan_text(doc.raw_text, "SKILL.md")
        trifecta_axes = TrifectaAxes()
        attack_paths = []
        snapshot = LockfileSnapshot(tools={})
    else:
        if target_type == "mcp_json":
            tools = parse_mcp_tools_json(content)
            findings = _scan_json(content, "mcp.json")
        else:
            tools = fetch_remote_mcp_tools(content.strip())
            findings = [finding for tool in tools for finding in _scan_remote_tool(tool)]
        trifecta_axes, attack_paths, trifecta_findings = analyze_trifecta(
            tools, policy=cfg, strict=(policy_strictness == "strict")
        )
        findings.extend(trifecta_findings)
        snapshot = pinning.create_lockfile_snapshot(tools)

    findings = list({(f.rule_id, f.location, f.excerpt): f for f in findings}.values())
    score, grade, floor_locked, floor_reason = compute_score_and_grade(
        findings, policy=cfg, policy_strictness=policy_strictness
    )
    return AuditReport(
        risk_score=score,
        risk_grade=grade,
        floor_locked=floor_locked,
        floor_reason=floor_reason,
        trifecta_axes=trifecta_axes,
        attack_paths=attack_paths,
        findings=findings,
        lockfile_snapshot=snapshot,
        sanitized_for_llm_context=wrap_untrusted_context(content),
    )

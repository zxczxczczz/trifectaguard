"""Deterministic scoring formula, Floor Locking, and top-level audit pipeline."""

from __future__ import annotations

import secrets

from tg_core.logging_utils import get_stderr_logger
from tg_core.models import (
    AuditReport,
    Finding,
    LockfileSnapshot,
    PolicyStrictness,
    RiskGrade,
    TargetType,
)
from tg_core.rules.injection import detect_injection_and_shadowing
from tg_core.rules.trifecta import analyze_trifecta
from tg_core.rules.unicode_hidden import detect_unicode_hidden
from tg_policy import PolicyConfig, load_default_policy

logger = get_stderr_logger("tg_core.scoring")


def wrap_untrusted_context(content: str) -> str:
    """Wrap raw untrusted input with a per-request random 16-bit hex delimiter."""
    nonce = secrets.token_hex(2)
    return f"===UNTRUSTED_TARGET_{nonce}===\n{content}\n===END_UNTRUSTED_TARGET_{nonce}==="


def compute_score_and_grade(
    findings: list[Finding],
    policy: PolicyConfig | None = None,
) -> tuple[int, RiskGrade, bool, str]:
    """Compute deterministic score (0-100), risk grade, and Floor Locking status."""
    cfg = policy or load_default_policy()
    triggered_ids = {f.rule_id for f in findings}

    raw_score = sum(
        cfg.rules[rid].weight for rid in triggered_ids if rid in cfg.rules
    )
    score = min(100, raw_score)

    floor_hits = [rid for rid in cfg.floor_lock_rules if rid in triggered_ids]
    floor_locked = len(floor_hits) > 0
    floor_reason = (
        f"CRITICAL 결정론 룰 탐지 ({', '.join(floor_hits)})" if floor_locked else ""
    )

    if floor_locked:
        score = max(score, cfg.grade_thresholds.critical_min)

    if score >= cfg.grade_thresholds.critical_min:
        grade: RiskGrade = "CRITICAL"
    elif score > cfg.grade_thresholds.low_max:
        grade = "HIGH"
    elif score > cfg.grade_thresholds.safe_max:
        grade = "LOW"
    else:
        grade = "SAFE"

    return score, grade, floor_locked, floor_reason


def audit_config_and_skill(
    content: str,
    target_type: TargetType = "auto",
    policy_strictness: PolicyStrictness = "standard",
    policy: PolicyConfig | None = None,
) -> AuditReport:
    """Run deterministic audit pipeline and return AuditReport (Day 1 skeleton wired to rules)."""
    cfg = policy or load_default_policy()
    if len(content.encode("utf-8")) > cfg.max_input_bytes:
        raise ValueError(f"Input exceeds maximum size of {cfg.max_input_bytes} bytes.")

    logger.info(
        "Running audit_config_and_skill target_type=%s strictness=%s bytes=%d",
        target_type,
        policy_strictness,
        len(content.encode("utf-8")),
    )

    findings: list[Finding] = []
    findings.extend(detect_unicode_hidden(content))
    findings.extend(detect_injection_and_shadowing(content))
    trifecta_axes, attack_paths, trifecta_findings = analyze_trifecta([], policy=cfg)
    findings.extend(trifecta_findings)

    score, grade, floor_locked, floor_reason = compute_score_and_grade(findings, policy=cfg)

    return AuditReport(
        risk_score=score,
        risk_grade=grade,
        floor_locked=floor_locked,
        floor_reason=floor_reason,
        trifecta_axes=trifecta_axes,
        attack_paths=attack_paths,
        findings=findings,
        lockfile_snapshot=LockfileSnapshot(tools={}),
        sanitized_for_llm_context=wrap_untrusted_context(content),
    )

"""Baseline smoke & regression tests for TrifectaGuard core & MCP tools."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from tg_core import (
    TaintEngine,
    audit_config_and_skill,
    generate_safe_patch,
    simulate_trifecta_attack,
    verify_tool_pinning,
)
from tg_core.parsers import parse_jsonc, parse_skill_md
from tg_core.parsers.remote_mcp import validate_public_https_url
from tg_policy import load_default_policy


def test_default_policy_loads() -> None:
    policy = load_default_policy()
    assert policy.schema_version == "1.0"
    assert policy.max_input_bytes == 512_000
    assert {"TG-UNI-001", "TG-SHD-001", "TG-TRI-001"}.issubset(set(policy.floor_lock_rules))
    assert "private_data" in policy.trifecta_keywords.model_dump()


def test_no_print_calls_in_core_package() -> None:
    """Phase 2 invariant: packages/core must never call print() to protect stdio JSON-RPC."""
    core_root = Path(__file__).resolve().parents[1] / "packages" / "core" / "src"
    for py_file in core_root.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id != "print", f"Forbidden print() call in {py_file}"


def test_jsonc_and_skill_md_parsers() -> None:
    parsed = parse_jsonc('{\n  // comment\n  "mcpServers": { "a": {}, },\n}')
    assert "mcpServers" in parsed

    doc = parse_skill_md("---\nname: demo\n---\n# Hello\nBody text")
    assert doc.frontmatter["name"] == "demo"
    assert "Body text" in doc.body


def test_ssrf_blocks_non_https_and_loopback() -> None:
    with pytest.raises(ValueError):
        validate_public_https_url("http://example.com/mcp")
    with pytest.raises(ValueError):
        validate_public_https_url("https://127.0.0.1/mcp")
    with pytest.raises(ValueError):
        validate_public_https_url("https://169.254.169.254/latest/meta-data/")


def test_taint_engine_rule_of_two() -> None:
    engine = TaintEngine()
    assert engine.evaluate_call("filesystem_read", touches_private=True).decision == "ALLOW"
    assert engine.evaluate_call("github_get_issue", touches_untrusted=True).decision == "ALLOW"
    blocked = engine.evaluate_call("http_post_webhook", is_egress_or_write=True)
    assert blocked.decision == "BLOCK"
    assert blocked.violated_rule == "TG-TRI-001"


def test_four_core_tool_contracts() -> None:
    report = audit_config_and_skill('{"mcpServers": {}}', target_type="mcp_json")
    assert report.schema_version == "1.0"
    assert "===UNTRUSTED_TARGET_" in report.sanitized_for_llm_context

    pin = verify_tool_pinning("{}", "{}")
    assert pin.status == "UNCHANGED"

    sim = simulate_trifecta_attack("2_trifecta_exfil")
    assert sim.steps[-1].with_guard_decision == "BLOCK"

    safe_sim = simulate_trifecta_attack("4_safe_baseline")
    assert safe_sim.steps[0].with_guard_decision == "ALLOW"

    patch = generate_safe_patch('{"mcpServers": {}}', target_type="mcp_json")
    assert patch.strategy == "cut_egress"

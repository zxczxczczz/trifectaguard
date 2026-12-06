"""Normalized SHA-256 Lockfile generation and Rug Pull diff verification."""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from difflib import unified_diff

from pydantic import ValidationError

from tg_core.logging_utils import get_stderr_logger
from tg_core.models import (
    LockfileSnapshot,
    MCPToolDefinition,
    PinningDiffResult,
    PinningStatus,
    ToolPinDiff,
)
from tg_core.parsers.jsonc import extract_mcp_tools, parse_jsonc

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


def _index_tools(data: object) -> dict[str, MCPToolDefinition]:
    if data == {}:
        return {}
    try:
        tools = extract_mcp_tools(data)
    except ValidationError as exc:
        raise ValueError("MCP 도구 정의의 이름, 설명 또는 입력 스키마가 잘못되었습니다.") from exc
    indexed = {tool.name: tool for tool in tools}
    if len(indexed) != len(tools):
        raise ValueError("도구 이름이 중복되어 해시를 비교할 수 없습니다.")
    return indexed


def _read_baseline(data: object) -> tuple[dict[str, str], dict[str, MCPToolDefinition]]:
    if not isinstance(data, dict) or not isinstance(data.get("tools"), dict):
        definitions = _index_tools(data)
        return {name: hash_tool_definition(tool) for name, tool in definitions.items()}, definitions

    if data.get("algorithm", "sha256") != "sha256":
        raise ValueError("기준 Lockfile의 해시 알고리즘은 sha256이어야 합니다.")
    hashes = {}
    for name, digest in data["tools"].items():
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            raise ValueError(f"도구 {name!r}의 SHA-256 해시는 64자리 16진수여야 합니다.")
        hashes[name] = digest.lower()

    entries = data.get("tool_definitions", [])
    if isinstance(entries, dict):
        named_entries = []
        for name, entry in entries.items():
            if not isinstance(entry, dict) or entry.get("name", name) != name:
                raise ValueError(f"기준 도구 정의 {name!r}의 형식 또는 이름이 잘못되었습니다.")
            named_entries.append({**entry, "name": name})
        entries = named_entries
    definitions = _index_tools(entries)
    for name, tool in definitions.items():
        if hashes.get(name) != hash_tool_definition(tool):
            raise ValueError(f"기준 도구 정의 {name!r}가 Lockfile의 해시와 일치하지 않습니다.")
    return hashes, definitions


def _pretty_lines(tool: MCPToolDefinition) -> list[str]:
    return json.dumps(
        tool.model_dump(mode="json"), ensure_ascii=False, sort_keys=True, indent=2
    ).split("\n")


def _finding_signatures(tool: MCPToolDefinition) -> Counter[tuple[str, str, str]]:
    # The rules package also loads scoring, which imports create_lockfile_snapshot.
    from tg_core.rules.injection import detect_injection_and_shadowing
    from tg_core.rules.unicode_hidden import detect_unicode_hidden

    schema = json.dumps(tool.inputSchema, ensure_ascii=False, sort_keys=True)
    scan_text = f"{tool.name}\n{tool.description}\n{schema}"
    findings = detect_unicode_hidden(scan_text) + detect_injection_and_shadowing(scan_text)
    return Counter((f.rule_id, f.severity, f.excerpt) for f in findings)


def _diff_current_tool(
    tool: MCPToolDefinition, old_hash: str | None, new_hash: str, baseline: MCPToolDefinition | None
) -> ToolPinDiff:
    new_findings = _finding_signatures(tool)
    if baseline is not None:
        new_findings -= _finding_signatures(baseline)
        diff = "\n".join(
            unified_diff(
                _pretty_lines(baseline),
                _pretty_lines(tool),
                fromfile=f"{tool.name}@baseline",
                tofile=f"{tool.name}@current",
                lineterm="",
            )
        )
    else:
        schema = json.dumps(tool.inputSchema, ensure_ascii=False, sort_keys=True)
        summary = f"설명: {tool.description[:240] or '(없음)'}\n입력 스키마: {schema[:240]}"
        if old_hash is None:
            diff = f"+ 도구 추가: {tool.name}\n{summary}"
        else:
            diff = f"SHA-256 불일치: {old_hash[:12]} -> {new_hash[:12]}\n{summary}"
    return ToolPinDiff(
        tool_name=tool.name,
        change_type="ADDED" if old_hash is None else "MODIFIED",
        old_hash=old_hash,
        new_hash=new_hash,
        text_diff=diff,
        new_injection_detected=bool(new_findings),
    )


def verify_tool_pinning(
    baseline_lockfile_json: str,
    current_config_or_tools_json: str,
) -> PinningDiffResult:
    """Verify current tools against pinned hashes or an earlier MCP configuration."""
    old_hashes, baseline = _read_baseline(parse_jsonc(baseline_lockfile_json))
    current = _index_tools(parse_jsonc(current_config_or_tools_json))
    changes = []
    for name in sorted(old_hashes.keys() | current.keys()):
        old_hash = old_hashes.get(name)
        if name not in current:
            changes.append(
                ToolPinDiff(
                    tool_name=name,
                    change_type="REMOVED",
                    old_hash=old_hash,
                    text_diff=f"- 도구 삭제: {name}",
                )
            )
            continue
        tool = current[name]
        new_hash = hash_tool_definition(tool)
        if new_hash != old_hash:
            changes.append(_diff_current_tool(tool, old_hash, new_hash, baseline.get(name)))

    counts = Counter(change.change_type for change in changes)
    status: PinningStatus
    if counts["MODIFIED"]:
        status = "MODIFIED"
        summary = "기준 도구가 변경되었습니다. 러그풀(Rug Pull) 가능성을 확인하세요."
    elif changes:
        status = "ADDED_OR_REMOVED"
        summary = "도구 목록이 변경되었습니다."
    else:
        status = "UNCHANGED"
        summary = "모든 도구가 기준과 일치합니다."
    summary += f' 변조 {counts["MODIFIED"]}개, 추가 {counts["ADDED"]}개, 삭제 {counts["REMOVED"]}개.'
    detected = any(change.new_injection_detected for change in changes)
    if detected:
        summary += " 신규 인젝션 경고: 추가되거나 변경된 도구에서 의심 패턴이 발견되었습니다."
    logger.debug("핀닝 검증 완료: %s, 변경 도구 %d개", status, len(changes))
    return PinningDiffResult(
        status=status,
        changed_tools=changes,
        new_injection_detected=detected,
        korean_summary=summary,
    )

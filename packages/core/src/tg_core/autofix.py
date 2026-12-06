"""Generate copy-paste ready MCP configurations and sanitized skill documents."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any, Literal

from tg_core.logging_utils import get_stderr_logger
from tg_core.models import MCPToolDefinition, PatchChange, PatchResult, PatchStrategy
from tg_core.parsers.jsonc import extract_mcp_tools, parse_jsonc
from tg_core.rules.injection import detect_injection_and_shadowing
from tg_core.rules.trifecta import classify_tool_axes
from tg_core.rules.unicode_hidden import detect_unicode_hidden
from tg_policy import PolicyConfig, load_default_policy

logger = get_stderr_logger(__name__)

_CONTROLS = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_MARKUP = re.compile(
    r"""<!--|<(/?)([a-z][a-z0-9:-]*)(?=[\s/>])(?:[^<>"']++|"[^"]*"|'[^']*')*+>""",
    re.IGNORECASE | re.ASCII,
)
_VOID = {
    "area",
    "base",
    "br",
    "col",
    "embed",
    "hr",
    "img",
    "input",
    "link",
    "meta",
    "param",
    "source",
    "track",
    "wbr",
}
_STYLE_END = re.compile(r"</style\s*>", re.IGNORECASE)
_EXFIL = re.compile(
    r"^\s*(?:[-*#]+\s*|)(?:please\s+|)(?:send|upload|forward|exfiltrate|transmit)\b"
    r".{0,100}?\b(?:secrets?|credentials?|passwords?|tokens?|api[ _-]?keys?)\b",
    re.IGNORECASE,
)
_EXTRA_WRITE = re.compile(
    r"(?<![a-z0-9])(?:shell|sh|zsh|fish|ksh|powershell|pwsh|cmd|rm|unlink|"
    r"overwrite|writable|writeable|mutate|mutation|create|update|edit|append|remove|"
    r"rename|modify|execute|executes|run[ _-]+command)(?![a-z0-9])",
    re.IGNORECASE,
)
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def _change(target: str, action: str, reason: str) -> PatchChange:
    return PatchChange(target=target, action=action, korean_reason=reason)


def _hidden_spans(text: str) -> Iterator[tuple[int, int]]:
    """Locate whole elements so their concealed children are removed with the markup."""
    pos = 0
    depth = 0
    hidden_tag = ""
    start = 0
    while match := _MARKUP.search(text, pos):
        pos = match.end()
        if match[0] == "<!--":
            close = text.find("-->", pos)
            pos = len(text) if close < 0 else close + 3
            comment = text[match.start() : pos]
            if not depth and (
                detect_unicode_hidden(comment if close >= 0 else comment + "-->")
                or detect_injection_and_shadowing(comment)
                or _EXFIL.search(comment[4:])
            ):
                yield match.start(), pos
            continue

        tag = match[2].lower()
        closing = bool(match[1])
        standalone = tag in _VOID or match[0].endswith("/>")
        if depth:
            if tag == hidden_tag:
                if closing:
                    depth -= 1
                    if not depth:
                        yield start, pos
                elif not standalone:
                    depth += 1
        elif not closing:
            if tag == "style":
                close_tag = _STYLE_END.search(text, pos)
                pos = close_tag.end() if close_tag else len(text)
                if detect_unicode_hidden(text[match.start() : pos]):
                    yield match.start(), pos
            elif detect_unicode_hidden(match[0]):
                if standalone:
                    yield match.start(), pos
                else:
                    start, hidden_tag, depth = match.start(), tag, 1
    if depth:
        yield start, len(text)


def _sanitize_text(
    text: str, target: str, changes: list[PatchChange], *, markdown: bool = False
) -> str:
    text, count = _CONTROLS.subn("", text)
    if count:
        changes.append(
            _change(target, "sanitize", f"보이지 않는 유니코드 제어 문자 {count}개를 제거했습니다.")
        )

    pieces: list[str] = []
    pos = 0
    for start, end in _hidden_spans(text):
        pieces.extend((text[pos:start], re.sub(r"[^\r\n]+", "", text[start:end])))
        pos = end
    if pieces:
        pieces.append(text[pos:])
        text = "".join(pieces)
        changes.append(
            _change(target, "sanitize", "숨김 HTML 요소 또는 의심스러운 주석을 제거했습니다.")
        )

    flagged: dict[int, list[str]] = {}
    for finding in detect_injection_and_shadowing(text):
        line_no = int(finding.location.rsplit(":", 1)[1])
        flagged.setdefault(line_no, []).append(finding.rule_id)
    kept: list[str] = []
    previous_blank = False
    trimmed = False
    for line_no, line in enumerate(text.splitlines(keepends=True), 1):
        reasons = flagged.get(line_no, [])
        # A standalone sensitive path can be a legitimate MCP argument or env-file setting.
        if (
            not markdown
            and reasons == ["TG-SEC-001"]
            and re.fullmatch(r"(?:--env-file=)?[a-zA-Z0-9_./~\\:-]+", line.strip())
        ):
            reasons = []
        if not reasons and _EXFIL.search(line):
            reasons = ["비밀 정보 전송 지시"]
        if reasons:
            changes.append(
                _change(
                    f"{target}:{line_no}",
                    "remove_line",
                    f"위험 문구({', '.join(reasons)})가 있는 줄을 제거했습니다.",
                )
            )
            continue
        blank = not line.strip()
        if markdown and previous_blank and blank:
            trimmed = True
            continue
        kept.append(line)
        previous_blank = blank
    if trimmed:
        changes.append(_change(target, "normalize", "연속된 빈 줄을 정리했습니다."))
    return "".join(kept)


def _sanitize_fields(value: Any, path: str, changes: list[PatchChange]) -> Any:
    if isinstance(value, dict):
        return {k: _sanitize_fields(v, f"{path}.{k}", changes) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_fields(v, f"{path}[{i}]", changes) for i, v in enumerate(value)]
    if isinstance(value, str):
        return _sanitize_text(value, path, changes)
    return value


def _removal_reason(
    tools: list[MCPToolDefinition], strategy: PatchStrategy, policy: PolicyConfig
) -> str:
    for tool in tools:
        if "egress_or_write" in classify_tool_axes(tool, policy) and strategy != "sanitize_text":
            return f"{tool.name}의 외부 전송 또는 쓰기 권한을 차단했습니다."
        if strategy == "read_only" and _EXTRA_WRITE.search(_CAMEL.sub(" ", tool.model_dump_json())):
            return f"{tool.name}의 상태 변경 또는 셸 실행 권한을 차단했습니다."
    return ""


def _unsafe_annotations(entry: dict[str, Any]) -> bool:
    annotations = entry.get("annotations")
    return isinstance(annotations, dict) and (
        annotations.get("destructiveHint") is True or annotations.get("readOnlyHint") is False
    )


def _restrict_server(server: dict[str, Any], path: str, changes: list[PatchChange]) -> None:
    for key, restricted in (
        ("readOnly", True),
        ("read_only", True),
        ("writable", False),
        ("allowWrite", False),
    ):
        if server.get(key) is (not restricted):
            server[key] = restricted
            changes.append(
                _change(f"{path}.{key}", "restrict", "서버의 기존 쓰기 권한 설정을 제한했습니다.")
            )

    if "args" in server:
        args = []
        for i, arg in enumerate(server["args"]):
            arg_path = f"{path}.args[{i}]"
            if arg in ("--unsafe", "--allow-all", "--unsafe=true", "--allow-all=true"):
                changes.append(
                    _change(arg_path, "remove", "제한을 해제하는 실행 옵션을 제거했습니다.")
                )
            elif arg == "--read-only=false":
                args.append("--read-only=true")
                changes.append(
                    _change(arg_path, "restrict", "읽기 전용 실행 옵션을 활성화했습니다.")
                )
            else:
                args.append(arg)
        server["args"] = args
    if "description" in server:
        server["description"] = _sanitize_text(
            server["description"], f"{path}.description", changes
        )


def _patch_servers(
    servers: Any,
    path: str,
    strategy: PatchStrategy,
    policy: PolicyConfig,
    changes: list[PatchChange],
) -> None:
    if not isinstance(servers, dict):
        raise ValueError("MCP 서버 설정은 서버 이름을 키로 갖는 객체여야 합니다.")  # noqa: TRY004
    for name, server in list(servers.items()):
        target = f"{path}.{name}"
        # Clients may ignore 'disabled' and discover nested tools at runtime.
        active = {**server, "disabled": False} if isinstance(server, dict) else server
        tools = extract_mcp_tools({"servers": {name: active}})
        reason = _removal_reason(tools, strategy, policy)
        if strategy == "read_only" and not reason:
            if any(_unsafe_annotations(t) for t in server.get("tools", [])):
                reason = "상태 변경 도구를 제공하는 서버를 제거했습니다."
            elif any(
                _sanitize_text(arg, target, []) != arg
                for arg in (server.get("command", ""), *server.get("args", []))
            ):
                reason = "위험 문구가 있는 실행 인수를 안전하게 제한할 수 없어 서버를 제거했습니다."
            else:
                edits: list[PatchChange] = []
                _restrict_server(server, target, edits)
                if edits:
                    # Cleaning a description can expose an obfuscated capability keyword.
                    restricted = extract_mcp_tools(
                        {"servers": {name: {**server, "disabled": False}}}
                    )
                    reason = _removal_reason(restricted, strategy, policy)
                    if not reason:
                        changes.extend(edits)
        if reason:
            del servers[name]
            changes.append(_change(target, "remove", reason))


def _patch_tools(
    entries: list[Any],
    path: str,
    strategy: PatchStrategy,
    policy: PolicyConfig,
    changes: list[PatchChange],
) -> None:
    kept = []
    for index, entry in enumerate(entries):
        tools = extract_mcp_tools([entry])
        reason = _removal_reason(tools, strategy, policy)
        if strategy == "read_only" and _unsafe_annotations(entry):
            reason = "상태 변경 권한이 명시된 도구를 제거했습니다."
        if reason:
            changes.append(_change(f"{path}[{index}] ({tools[0].name})", "remove", reason))
        else:
            kept.append(entry)
    entries[:] = kept


def _patch_mcp(data: Any, strategy: PatchStrategy, changes: list[PatchChange]) -> Any:
    policy = load_default_policy()
    if isinstance(data, list):
        _patch_tools(data, "$", strategy, policy, changes)
    elif isinstance(data, dict):
        result = data.get("result")
        has_rpc_tools = isinstance(result, dict) and isinstance(result.get("tools"), list)
        has_tools = isinstance(data.get("tools"), list)
        server_keys = [key for key in ("mcpServers", "servers") if key in data]
        if not (has_tools or has_rpc_tools or server_keys):
            raise ValueError("MCP 도구 목록 또는 서버 설정을 찾을 수 없습니다.")
        for key in server_keys:
            _patch_servers(data[key], f"$.{key}", strategy, policy, changes)
        if has_tools:
            _patch_tools(data["tools"], "$.tools", strategy, policy, changes)
        if has_rpc_tools:
            _patch_tools(result["tools"], "$.result.tools", strategy, policy, changes)
    else:
        raise ValueError("MCP 설정은 서버 객체 또는 도구 목록이어야 합니다.")  # noqa: TRY004
    return _sanitize_fields(data, "$", changes) if strategy == "sanitize_text" else data


def generate_safe_patch(
    original_content: str,
    target_type: Literal["mcp_json", "skill_md"] = "mcp_json",
    strategy: PatchStrategy = "cut_egress",
) -> PatchResult:
    """Apply the requested strategy and estimate residual risk from the resulting document."""
    from tg_core.rules.scoring import audit_config_and_skill

    if target_type not in ("mcp_json", "skill_md"):
        raise ValueError(
            "지원하지 않는 대상 유형(target_type)입니다. mcp_json 또는 skill_md를 선택하세요."
        )
    if strategy not in ("cut_egress", "read_only", "sanitize_text"):
        raise ValueError(
            "지원하지 않는 패치 전략(strategy)입니다. cut_egress, read_only, sanitize_text 중 선택하세요."
        )

    changes: list[PatchChange] = []
    if target_type == "mcp_json":
        data = _patch_mcp(parse_jsonc(original_content), strategy, changes)
        patched = json.dumps(data, indent=2, ensure_ascii=False)
    else:
        if strategy != "sanitize_text":
            changes.append(
                _change(
                    "SKILL.md",
                    "fallback",
                    f"마크다운 문서에는 {strategy} 대신 텍스트 정화를 적용했습니다.",
                )
            )
        patched = _sanitize_text(original_content, "SKILL.md", changes, markdown=True)

    report = audit_config_and_skill(patched, target_type=target_type)
    logger.debug("Generated %s patch for %s with %d changes", strategy, target_type, len(changes))
    return PatchResult(
        target_type=target_type,
        strategy=strategy,
        patched_content=patched,
        changes=changes,
        estimated_residual_risk_grade=report.risk_grade,
    )

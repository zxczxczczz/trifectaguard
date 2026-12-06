"""Lethal Trifecta 3-axis (Private / Untrusted / Egress) tagging and attack path builder."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from itertools import chain, islice, product

from tg_core.logging_utils import get_stderr_logger
from tg_core.models import AttackPath, Finding, MCPToolDefinition, TrifectaAxes
from tg_policy import PolicyConfig, load_default_policy

logger = get_stderr_logger(__name__)
_AXES = ("private_data", "untrusted_input", "egress_or_write")
_STRUCTURAL_KEYS = {
    "x_mcp_server", "env_keys", "command", "args", "url", "type", "properties",
    "required", "description", "title", "items", "additionalProperties",
}
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
# Recognize common compounds and inflections without accepting arbitrary prefixes.
_TOKEN_VARIANTS = {
    "file": ("files", "filesystem", "filename", "filepath"),
    "read": ("reads", "reader", "reading"),
    "secret": ("secrets",),
    "issue": ("issues",),
    "comment": ("comments",),
    "fetch": ("fetches", "fetching"),
    "http": ("https",),
    "send": ("sends", "sending"),
    "post": ("posts", "posting"),
    "push": ("pushes", "pushing"),
    "exec": ("execute", "executes", "execution"),
    "write": ("writes", "writing", "writer"),
    "delete": ("deletes", "deleting"),
}


def _schema_strings(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, child in value.items():
            if isinstance(key, str) and key not in _STRUCTURAL_KEYS:
                yield key
            yield from _schema_strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from _schema_strings(child)


def _token_phrase(text: str) -> str:
    words = re.findall(r"[a-z0-9]+", _CAMEL_BOUNDARY.sub(" ", text).casefold())
    return " ".join(words)


def classify_tool_axes(tool: MCPToolDefinition, policy: PolicyConfig | None = None) -> set[str]:
    """Match policy keywords within individual tool fields and JSON schema strings."""
    keywords = (policy or load_default_policy()).trifecta_keywords
    fields = chain((tool.name, tool.description), _schema_strings(tool.inputSchema))
    normalized = [unicodedata.normalize("NFKC", field) for field in fields]
    # A newline prevents a compound keyword from spanning unrelated schema fields.
    phrases = "\n".join(f" {_token_phrase(field)} " for field in normalized)
    folded = "\n".join(field.casefold() for field in normalized)

    def matches(keyword: str) -> bool:
        keyword = unicodedata.normalize("NFKC", keyword).strip()
        if not keyword.isascii():
            return keyword.casefold() in folded
        phrase = _token_phrase(keyword)
        return bool(phrase) and any(
            f" {variant} " in phrases for variant in (phrase, *_TOKEN_VARIANTS.get(phrase, ()))
        )

    return {axis for axis in _AXES if any(map(matches, getattr(keywords, axis)))}


def analyze_trifecta(
    tools: list[MCPToolDefinition],
    policy: PolicyConfig | None = None,
    *,
    strict: bool = False,
) -> tuple[TrifectaAxes, list[AttackPath], list[Finding]]:
    """Report capability combinations and up to three representative tool chains."""
    policy = policy or load_default_policy()
    names: dict[str, set[str]] = {axis: set() for axis in _AXES}
    for tool in tools:
        for axis in classify_tool_axes(tool, policy):
            names[axis].add(tool.name)

    axes = TrifectaAxes(
        private_data=sorted(names["private_data"]),
        untrusted_input=sorted(names["untrusted_input"]),
        egress_or_write=sorted(names["egress_or_write"]),
        is_trifecta_complete=all(names.values()),
    )
    paths: list[AttackPath] = []
    findings: list[Finding] = []
    if axes.is_trifecta_complete:
        chains = product(axes.private_data, axes.untrusted_input, axes.egress_or_write)
        paths = [AttackPath(steps=list(steps)) for steps in islice(chains, 3)]
        findings.append(Finding(
            rule_id="TG-TRI-001",
            severity="CRITICAL",
            location="trifecta:tools",
            excerpt=" → ".join(paths[0].steps),
            korean_summary="사적 데이터 접근, 비신뢰 입력, 외부 통신/쓰기 도구가 모두 존재합니다.",
        ))
    elif strict and axes.private_data and axes.egress_or_write:
        findings.append(Finding(
            rule_id="TG-TRI-002",
            severity="LOW",
            location="trifecta:2-axis",
            excerpt=f"{axes.private_data[0]} → {axes.egress_or_write[0]}",
            korean_summary=(
                "Strict 모드 경고: 사적 데이터 접근과 외부 통신/쓰기 도구가 동시에 존재합니다 (2축 조합)."
            ),
        ))
    logger.debug("Analyzed %d tools, identified %d trifecta paths", len(tools), len(paths))
    return axes, paths, findings

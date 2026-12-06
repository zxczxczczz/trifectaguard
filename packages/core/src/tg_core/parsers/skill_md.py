"""SKILL.md / AGENTS.md YAML frontmatter and markdown body parser."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

import yaml

from tg_core.parsers.jsonc import parse_jsonc


@dataclass(slots=True)
class ParsedSkillDoc:
    frontmatter: dict[str, Any] = field(default_factory=dict)
    body: str = ""
    raw_text: str = ""
    body_start_line: int = 1


def parse_skill_md(raw_text: str) -> ParsedSkillDoc:
    """Parse optional YAML frontmatter, retaining the body's source line numbers."""
    lines = raw_text.splitlines(keepends=True)
    if lines and lines[0].rstrip() == "---":
        for index in range(1, len(lines)):
            if lines[index].rstrip() == "---":
                try:
                    loaded = yaml.safe_load("".join(lines[1:index]))
                except yaml.YAMLError:
                    loaded = {}
                return ParsedSkillDoc(
                    frontmatter=loaded if isinstance(loaded, dict) else {},
                    body="".join(lines[index + 1 :]),
                    raw_text=raw_text,
                    body_start_line=index + 2,
                )
    return ParsedSkillDoc(body=raw_text, raw_text=raw_text)


def detect_target_type(raw_text: str) -> Literal["mcp_json", "skill_md", "remote_url"]:
    """Classify input without fetching URLs or interpreting document instructions."""
    text = raw_text.strip()
    if len(text.splitlines()) == 1 and text.lower().startswith(
        ("https://", "http://", "file://", "gopher://", "ftp://")
    ):
        return "remote_url"
    if text.startswith(("{", "[")):
        try:
            parse_jsonc(text)
        except ValueError:
            return "skill_md"
        return "mcp_json"
    return "skill_md"

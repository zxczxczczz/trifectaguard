"""SKILL.md / AGENTS.md YAML frontmatter and markdown body parser."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import yaml


@dataclass(slots=True)
class ParsedSkillDoc:
    frontmatter: dict[str, Any] = field(default_factory=dict)
    body: str = ""
    raw_text: str = ""


def parse_skill_md(raw_text: str) -> ParsedSkillDoc:
    """Parse optional YAML frontmatter and markdown body from SKILL.md / AGENTS.md."""
    if raw_text.startswith("---"):
        parts = raw_text.split("---", 2)
        if len(parts) == 3:
            try:
                loaded = yaml.safe_load(parts[1]) or {}
                frontmatter = loaded if isinstance(loaded, dict) else {}
            except yaml.YAMLError:
                frontmatter = {}
            return ParsedSkillDoc(frontmatter=frontmatter, body=parts[2].lstrip("\r\n"), raw_text=raw_text)

    return ParsedSkillDoc(frontmatter={}, body=raw_text, raw_text=raw_text)

"""JSONC (comments & trailing commas) parser for mcp.json configs."""

from __future__ import annotations

import json
import re
from typing import Any

# Linear-time patterns only (ReDoS-safe)
_TRAILING_COMMA_RE = re.compile(r",\s*([}\]])")


def strip_jsonc_comments(text: str) -> str:
    """Strip // line comments and /* */ block comments outside string literals."""
    result: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    escape = False

    while i < n:
        ch = text[i]
        if in_string:
            result.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            result.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] not in ("\n", "\r"):
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
        else:
            result.append(ch)
            i += 1

    return "".join(result)


def parse_jsonc(raw_text: str) -> Any:
    """Parse JSONC text into Python objects."""
    cleaned = strip_jsonc_comments(raw_text)
    cleaned = _TRAILING_COMMA_RE.sub(r"\1", cleaned)
    return json.loads(cleaned)

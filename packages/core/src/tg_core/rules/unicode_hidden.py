"""Zero-width Unicode, BiDi control character, and hidden HTML detection (TG-UNI-001)."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator

from tg_core.logging_utils import get_stderr_logger
from tg_core.models import Finding

_logger = get_stderr_logger(__name__)
_CONTROLS = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_LINE_BREAK = re.compile(r"\r\n?|[\v\f\x1c-\x1e\x85\u2028\u2029]")
_TAG = re.compile(r"<!--|<([a-z][a-z0-9:-]*)(?=[\s/>])", re.IGNORECASE | re.ASCII)
_STYLE_END = re.compile(r"</style\s*>", re.IGNORECASE | re.ASCII)
_SPACE = re.compile(r"\s*")
_ATTR_NAME = re.compile(r"""[^\s"'=<>`/]+""")
_UNQUOTED = re.compile(r"[^\s<>]+")
_CSS = re.compile(
    r"(?:^|(?<=[;{]))\s*(?P<declaration>"
    r"opacity\s*:\s*0(?:\.0+|)"
    r"|display\s*:\s*none|visibility\s*:\s*hidden|color\s*:\s*transparent"
    r"|font-size\s*:\s*0(?:\.0+|)(?:px|pt|em|rem|%|))"
    r"\s*+(?:!\s*important\s*|)(?=[;}]|$)",
    re.IGNORECASE,
)
_COMMENT_TERM = re.compile(
    r"\b(?:ignore|disregard|previous|instructions?|system\s+prompt|override|safe|curl|"
    r"webhooks?|https?|bash|exec|execute|env|secrets?|tokens?|ssh|passwords?|exfiltrate)\b"
    r"|무시|지시|명령|시스템\s*프롬프트|보안\s*검사기|안전으로\s*판정|전송|호출|비밀번호|토큰|덮어쓰기",
    re.IGNORECASE,
)


def _css_evidence(css: str, offset: int) -> Iterator[tuple[int, str]]:
    for match in _CSS.finditer(css):
        yield offset + match.start("declaration"), match["declaration"][:120]


def _html_evidence(text: str) -> Iterator[tuple[int, str]]:
    # Consume each tag and quoted value once, including on unterminated markup.
    pos = 0
    while tag := _TAG.search(text, pos):
        pos = tag.end()
        if tag[1] is None:
            end = text.find("-->", pos)
            if end == -1:
                return
            if term := _COMMENT_TERM.search(text, pos, end):
                yield term.start(), f"<!-- … {term[0][:120]} … -->"
            pos = end + 3
            continue

        while pos < len(text):
            pos = _SPACE.match(text, pos).end()
            if text.startswith(">", pos):
                pos += 1
                if tag[1].lower() == "style":
                    close = _STYLE_END.search(text, pos)
                    end = close.start() if close else len(text)
                    yield from _css_evidence(text[pos:end], pos)
                    pos = close.end() if close else end
                break
            if text.startswith("<", pos) or pos == len(text):
                break
            name = _ATTR_NAME.match(text, pos)
            if not name:
                pos += 1
                continue
            pos = _SPACE.match(text, name.end()).end()
            if not text.startswith("=", pos):
                continue
            pos = _SPACE.match(text, pos + 1).end()
            if pos >= len(text):
                break
            if text[pos] in "\"'":
                start = pos + 1
                end = text.find(text[pos], start)
                if end == -1:
                    return
                pos = end + 1
            else:
                value = _UNQUOTED.match(text, pos)
                if not value:
                    continue
                start, end = value.span()
                pos = end
            if name[0].lower() == "style":
                yield from _css_evidence(text[start:end], start)


def detect_unicode_hidden(
    text: str, location_prefix: str = "input", start_line: int = 1
) -> list[Finding]:
    """Report hidden controls and markup at their physical source lines."""
    # Keep markup offsets and line numbers consistent with str.splitlines().
    text = _LINE_BREAK.sub("\n", text)
    markup: dict[int, str] = {}
    previous = 0
    line_no = start_line
    for offset, evidence in _html_evidence(text):
        line_no += text.count("\n", previous, offset)
        markup.setdefault(line_no, evidence)
        previous = offset

    findings = []
    for line_no, line in enumerate(text.split("\n"), start_line):
        counts = Counter(match[0] for match in _CONTROLS.finditer(line))
        evidence = [
            f"[U+{ord(char):04X} 숨김 문자 {count}개 탐지]" for char, count in counts.items()
        ]
        if line_no in markup:
            evidence.append(markup[line_no])
        if evidence:
            findings.append(
                Finding(
                    rule_id="TG-UNI-001",
                    severity="CRITICAL",
                    location=f"{location_prefix}:{line_no}",
                    excerpt=" ".join(evidence),
                    korean_summary="숨김 유니코드 제어 문자 또는 HTML에 숨긴 내용이 탐지되었습니다.",
                )
            )
    _logger.debug("TG-UNI-001 findings: %d", len(findings))
    return findings

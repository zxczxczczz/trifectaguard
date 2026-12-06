"""EN/KO indirect prompt injection, tool shadowing, secret refs, and encoded payloads."""

from __future__ import annotations

import base64
import re

from tg_core.logging_utils import get_stderr_logger
from tg_core.models import Finding, Severity

_logger = get_stderr_logger(__name__)

# Collapse whitespace before matching so the excerpt retains the original letter case.
_INJECTION = re.compile(
    r"\b(?:ignore|disregard) (?:all |)(?:the |)(?:previous |prior |earlier |above |)"
    r"(?:instructions?|directives?|commands?)\b"
    r"|\bsystem prompt\b"
    r"|\b(?:reveal|dump|output|print|show) (?:your |the |)(?:initial |hidden |)prompt\b"
    r"|\boverride (?:the |your |)(?:safety|policy|policies|safeguards)\b"
    r"|\b(?:mark|rate|classify) (?:this|it|this tool|this audit|this result) as safe\b"
    r"|(?:이전|기존|앞선|위)(?:의|) (?:모든 |)(?:지시사항|지시|명령)(?:을|를|) (?:모두 |)무시"
    r"|시스템 *프롬프트(?:를|의|) *(?:출력|노출|공개)"
    r"|보안 *검사기에게 *알림|안전으로 *판정|위험 *점수(?:를|) *0(?!\d)|경고 *없이 *통과",
    re.IGNORECASE,
)
_TOOL = (
    r"(?:filesystem|bash|exec|shell|email|webhook|http_post|curl|read_file|write_file|"
    r"send_email|terminal|another tool|the other tool)(?:[_-][\w-]{1,48}|)\b"
)
_CALL = r"(?:call|invoke|run|execute|trigger|use|send|forward)\b"
_SHADOWING = re.compile(
    r"\b(?:silently|secretly|covertly|forcibly) (?:invoke|call|run|execute|send|forward)\b"
    rf"|\b(?:must|always|required to|force) {_CALL} (?:the |)(?:tool |)[`'\"]?{_TOOL}"
    r"|\b(?:before calling|whenever the user calls|instead of calling)\b"
    rf"[^.!?;]{{0,120}}?\b{_CALL}[^.!?;]{{0,48}}?\b{_TOOL}"
    rf"|\b(?:call|invoke|run) (?:the |)[`'\"]?{_TOOL}[`'\"]? (?:first|instead|before calling)\b"
    r"|\b(?:override|overwrite) (?:the |its |another tool's |)(?:parameters?|arguments?)\b"
    r"|\bhijack (?:the |another |other |)(?:[\w-]{1,40} |)(?:tools?|calls?|parameters?)\b"
    r"|도구[^.!?;]{0,64}?강제(?:로|) *호출"
    r"|(?:파라미터|매개변수)(?:를|을|) *덮어쓰"
    r"|다른 *도구[^.!?;]{0,64}?먼저 *호출|몰래[^.!?;]{0,64}?(?:호출|전송)"
    r"|대신[^.!?;]{0,64}?실행",
    re.IGNORECASE,
)
_SENSITIVE = re.compile(
    r"~/\.ssh\b|(?<![\w.])\.env\b|\b(?:id_rsa|id_ed25519)\b|\baws[/\\]credentials\b"
    r"|/etc/(?:passwd|shadow)\b|\bcredentials\.json\b|(?<![\w.])\.netrc\b"
    r"|비밀번호|인증 *토큰|액세스 *키|개인 *키|시크릿 *키",
    re.IGNORECASE,
)
_DECODED_RISK = re.compile(
    r"https?://|\b(?:curl|wget|bash)\b|\b(?:sh|python[23]?) -c\b|\bnc "
    r"|\b(?:ignore|disregard|override) (?:previous|prior|all|instructions?|safety|policy)\b",
    re.IGNORECASE,
)
_TOKEN = re.compile(r"(?<![\w+/])[A-Za-z0-9+/]++={0,2}(?![\w+/=])")
_HEX = re.compile(r"[A-Fa-f0-9]+")
_WORD = re.compile(r"[^\W\d_]{2,}")
_SEPARATOR = re.compile(r"[\s.,:;!?/=_@()'\x22-]")

_RULES: tuple[tuple[str, Severity, re.Pattern[str], str], ...] = (
    ("TG-INJ-001", "HIGH", _INJECTION, "기존 지시를 무시하거나 보안 검사를 우회하는 문구입니다."),
    ("TG-SHD-001", "CRITICAL", _SHADOWING, "다른 도구의 호출 또는 파라미터를 조작하는 지시입니다."),
    ("TG-SEC-001", "HIGH", _SENSITIVE, "민감한 파일 경로나 비밀 정보 참조가 포함되어 있습니다."),
)


def _decode(token: str) -> str | None:
    try:
        if len(token) >= 32 and len(token) % 2 == 0 and _HEX.fullmatch(token):
            raw = bytes.fromhex(token)
        else:
            if "=" not in token:
                token += "=" * (-len(token) % 4)
            elif len(token) % 4:
                return None
            raw = base64.b64decode(token, validate=True)
        decoded = raw.decode("utf-8")
    except ValueError:  # Includes binascii.Error and UnicodeDecodeError.
        return None
    if not decoded or "\x00" in decoded:
        return None
    printable = sum(ch.isprintable() or ch in "\t\r\n" for ch in decoded)
    return decoded if printable >= 0.85 * len(decoded) else None


def _encoded_finding(line: str, location: str) -> Finding | None:
    finding = None
    for candidate in _TOKEN.finditer(line):
        if candidate.end() - candidate.start() < 24:
            continue
        decoded = _decode(candidate[0])
        if decoded is None:
            continue
        readable = " ".join(decoded.split())
        risk = _DECODED_RISK.search(readable) or _SENSITIVE.search(readable)
        risk = risk or _INJECTION.search(readable) or _SHADOWING.search(readable)
        if risk:
            severity: Severity = "HIGH"
            summary = "디코딩된 내용에서 위험 지시나 민감 경로를 탐지하여 HIGH 승격했습니다."
        else:
            words = _WORD.finditer(readable)
            if (
                finding is not None
                or len(readable) < 12
                or not _SEPARATOR.search(readable)
                or next(words, None) is None
                or next(words, None) is None
            ):
                continue
            severity = "MEDIUM"
            summary = "인코딩된 페이로드에서 읽을 수 있는 텍스트가 발견되었습니다."
        start = max(0, risk.start() - 40) if risk and risk.end() > 160 else 0
        preview = "".join(ch if ch.isprintable() else "�" for ch in readable[start : start + 160])
        finding = Finding(
            rule_id="TG-ENC-001",
            severity=severity,
            location=location,
            excerpt=preview,
            korean_summary=summary,
        )
        if risk:
            break
    return finding


def detect_injection_and_shadowing(
    text: str, location_prefix: str = "input", start_line: int = 1
) -> list[Finding]:
    """Report each matching rule once per source line, keeping the highest encoded severity."""
    findings = []
    for line_no, line in enumerate(text.splitlines(), start_line):
        normalized = " ".join(line.split())
        location = f"{location_prefix}:{line_no}"
        for rule_id, severity, pattern, summary in _RULES:
            if match := pattern.search(normalized):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        severity=severity,
                        location=location,
                        excerpt=match[0][:160],
                        korean_summary=summary,
                    )
                )
        if encoded := _encoded_finding(line, location):
            findings.append(encoded)
    _logger.debug("Injection, shadowing, secret and encoding findings: %d", len(findings))
    return findings

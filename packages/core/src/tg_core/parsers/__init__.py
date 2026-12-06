"""Input parsers for JSONC mcp.json, SKILL.md/AGENTS.md, and SSRF-safe remote MCP."""

from tg_core.parsers.jsonc import extract_mcp_tools, parse_jsonc, parse_mcp_tools_json
from tg_core.parsers.remote_mcp import fetch_remote_mcp_tools, validate_public_https_url
from tg_core.parsers.skill_md import ParsedSkillDoc, detect_target_type, parse_skill_md

__all__ = [
    "ParsedSkillDoc",
    "detect_target_type",
    "extract_mcp_tools",
    "fetch_remote_mcp_tools",
    "parse_jsonc",
    "parse_mcp_tools_json",
    "parse_skill_md",
    "validate_public_https_url",
]

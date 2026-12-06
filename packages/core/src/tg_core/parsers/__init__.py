"""Input parsers for JSONC mcp.json, SKILL.md/AGENTS.md, and SSRF-safe remote MCP."""

from tg_core.parsers.jsonc import parse_jsonc
from tg_core.parsers.remote_mcp import fetch_remote_mcp_tools
from tg_core.parsers.skill_md import ParsedSkillDoc, parse_skill_md

__all__ = ["ParsedSkillDoc", "fetch_remote_mcp_tools", "parse_jsonc", "parse_skill_md"]

"""JSONC and MCP tool definition parsers."""

from __future__ import annotations

import json
from typing import Any, NoReturn

from pydantic import BaseModel, Field, ValidationError

from tg_core.models import MCPToolDefinition


def _clean_jsonc(text: str, *, trailing_commas: bool) -> str:
    # Mask syntax in place so JSON errors retain their original line and column.
    chars = list(text)
    i = 0
    previous = ""
    pending_comma: int | None = None
    while i < len(text):
        ch = text[i]
        if ch in " \t\r\n":
            i += 1
            continue
        if text.startswith("//", i):
            while i < len(text) and text[i] not in "\r\n":
                chars[i] = " "
                i += 1
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                raise ValueError("잘못된 JSONC입니다. 블록 주석을 닫는 */가 필요합니다.")
            while i < end + 2:
                if text[i] not in "\r\n":
                    chars[i] = " "
                i += 1
            continue

        if trailing_commas and ch in "]}" and pending_comma is not None:
            chars[pending_comma] = " "
        pending_comma = i if ch == "," and previous not in ("", "[", "{", ",") else None
        previous = ch
        i += 1
        if ch == '"':
            while i < len(text):
                if text[i] == "\\":
                    i += 2
                elif text[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
    return "".join(chars)


def strip_jsonc_comments(text: str) -> str:
    """Replace comments outside strings with whitespace, preserving line breaks."""
    return _clean_jsonc(text, trailing_commas=False)


def _reject_constant(value: str) -> NoReturn:
    raise ValueError(f"JSON에서 허용되지 않는 숫자입니다 ({value}).")


def parse_jsonc(raw_text: str) -> Any:
    """Parse JSON with comments and optional trailing commas."""
    cleaned = _clean_jsonc(raw_text, trailing_commas=True)
    try:
        return json.loads(cleaned, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"잘못된 JSON 형식입니다 ({exc.lineno}행 {exc.colno}열).") from exc
    except (ValueError, RecursionError) as exc:
        raise ValueError("JSON 값이나 중첩 깊이가 허용 범위를 벗어났습니다.") from exc


class _ServerConfig(BaseModel):
    description: str = ""
    command: str = ""
    args: list[str] = Field(default_factory=list)
    url: str = ""
    env: dict[str, Any] = Field(default_factory=dict)
    tools: list[MCPToolDefinition] = Field(default_factory=list)


def _server_tools(servers: Any) -> list[MCPToolDefinition]:
    if not isinstance(servers, dict):
        raise ValueError("MCP 서버 설정은 서버 이름을 키로 갖는 객체여야 합니다.")  # noqa: TRY004
    tools = []
    for name, entry in servers.items():
        if isinstance(entry, dict) and entry.get("disabled") is True:
            continue
        try:
            server = _ServerConfig.model_validate(entry)
        except ValidationError:
            raise ValueError(f"MCP 서버 {name!r}의 설정 형식이 잘못되었습니다.") from None
        env_keys = sorted(server.env)
        description = [server.description, server.command, *server.args, server.url, *env_keys]
        metadata = {
            "command": server.command,
            "args": server.args,
            "url": server.url,
            "env_keys": env_keys,
        }
        tools.append(
            MCPToolDefinition(
                name=name,
                description=" ".join(part for part in description if part),
                inputSchema={"type": "object", "x_mcp_server": metadata},
            )
        )
        tools.extend(server.tools)
    return tools


def extract_mcp_tools(data: Any) -> list[MCPToolDefinition]:
    """Extract tools from a list, tools/list result, RPC envelope, or server config."""
    match data:
        case {"result": {"tools": list(entries)}} | {"tools": list(entries)} | list(entries):
            tools = [MCPToolDefinition.model_validate(tool) for tool in entries]
        case {"mcpServers": _} | {"servers": _}:
            tools = []
            for key in ("mcpServers", "servers"):
                if key in data:
                    tools.extend(_server_tools(data[key]))
        case _:
            raise ValueError("MCP 도구 목록 또는 서버 설정을 찾을 수 없습니다.")
    return sorted(tools, key=lambda tool: tool.name)


def parse_mcp_tools_json(raw_text: str) -> list[MCPToolDefinition]:
    """Parse a JSONC tool list or server configuration."""
    return extract_mcp_tools(parse_jsonc(raw_text))

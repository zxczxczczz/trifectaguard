"""Bounded, HTTPS-only remote MCP tool discovery."""

from __future__ import annotations

import ipaddress
import json
import socket
from collections.abc import Iterator
from itertools import chain
from time import monotonic
from typing import Any

import httpx

from tg_core.logging_utils import get_stderr_logger
from tg_core.models import MCPToolDefinition
from tg_core.parsers.jsonc import extract_mcp_tools

MAX_REMOTE_BYTES = 512 * 1024
REMOTE_TIMEOUT_SECONDS = 4.0
logger = get_stderr_logger(__name__)


def _public_addresses(url: httpx.URL) -> list[str]:
    if url.scheme != "https" or not url.raw_host:
        raise ValueError("호스트 이름이 있는 공개 https:// URL만 허용됩니다.")
    if url.port is not None and not 1 <= url.port <= 65535:
        raise ValueError("원격 MCP URL의 포트 번호가 유효 범위를 벗어났습니다.")
    try:
        answers = socket.getaddrinfo(
            url.raw_host.decode("ascii"), url.port or 443, type=socket.SOCK_STREAM
        )
    except (OSError, UnicodeError, OverflowError) as exc:
        raise ValueError("원격 MCP 호스트의 IP 주소를 확인할 수 없습니다.") from exc
    if not answers:
        raise ValueError("원격 MCP 호스트의 IP 주소를 찾을 수 없습니다.")

    addresses = []
    for _, _, _, _, sockaddr in answers:
        ip = ipaddress.ip_address(sockaddr[0])
        # Mapped addresses inherit the routing properties of their IPv4 destination.
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if (
            not ip.is_global
            or ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise ValueError(f"공개 인터넷에서 접근할 수 없는 IP 주소입니다 ({ip}).")
        addresses.append(str(ip))
    return addresses


def validate_public_https_url(url: str) -> str:
    """Resolve and validate the same URL representation used by the HTTP client."""
    try:
        endpoint = httpx.URL(url)
    except (httpx.InvalidURL, UnicodeError) as exc:
        raise ValueError("원격 MCP URL 형식이 잘못되었습니다.") from exc
    _public_addresses(endpoint)
    return url


class _PinnedTransport(httpx.HTTPTransport):
    """Connect to a validated address, keeping the original Host header and TLS name."""

    def __init__(self, endpoint: httpx.URL) -> None:
        self.address = _public_addresses(endpoint)[0]
        super().__init__()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        pinned = httpx.Request(
            request.method,
            request.url.copy_with(host=self.address),
            headers=request.headers,
            stream=request.stream,
            extensions={**request.extensions, "sni_hostname": request.url.raw_host.decode("ascii")},
        )
        return super().handle_request(pinned)


class _InitializationRequired(ValueError):
    """The direct tools/list request needs a session."""


def _bounded_chunks(response: httpx.Response, deadline: float) -> Iterator[bytes]:
    total = 0
    for chunk in response.iter_bytes():
        total += len(chunk)
        if total > MAX_REMOTE_BYTES:
            raise ValueError("원격 MCP 응답이 512KB 제한을 초과했습니다.")
        if monotonic() > deadline:
            raise ValueError("원격 MCP 응답이 제한 시간 4초를 초과했습니다.")
        yield chunk


def _sse_lines(chunks: Iterator[bytes]) -> Iterator[bytes]:
    """Split CR, LF, and CRLF lines, including CRLF split across network reads."""
    pending = bytearray()
    after_cr = False
    for chunk in chunks:
        if not chunk:
            continue
        if after_cr:
            chunk = chunk.removeprefix(b"\n")
        after_cr = chunk.endswith(b"\r")
        parts = chunk.replace(b"\r\n", b"\n").replace(b"\r", b"\n").split(b"\n")
        for part in parts[:-1]:
            pending.extend(part)
            yield bytes(pending)
            pending.clear()
        pending.extend(parts[-1])
    if pending:
        yield bytes(pending)


def _response_payload(response: httpx.Response, deadline: float, request_id: int) -> Any:
    chunks = _bounded_chunks(response, deadline)
    media_type = response.headers.get("content-type", "").partition(";")[0].strip().lower()
    try:
        if media_type != "text/event-stream":
            return json.loads(b"".join(chunks))

        fields: list[bytes] = []
        for line in chain(_sse_lines(chunks), (b"",)):
            if line.startswith(b"data:"):
                fields.append(line[5:].removeprefix(b" "))
            elif not line and fields:
                data = b"\n".join(fields)
                fields.clear()
                if not data.strip():
                    continue
                message = json.loads(data)
                if isinstance(message, list):
                    return message
                if (
                    isinstance(message, dict)
                    and (
                        message.get("id", request_id) == request_id
                        or ("error" in message and message.get("id") is None)
                    )
                    and any(
                        k in message for k in ("result", "error", "tools", "mcpServers", "servers")
                    )
                ):
                    return message
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise ValueError("원격 MCP 응답의 JSON 형식이 잘못되었습니다.") from exc
    raise ValueError("원격 MCP 이벤트 스트림에서 요청에 대한 응답을 찾을 수 없습니다.")


def _post_rpc(
    client: httpx.Client,
    endpoint: httpx.URL,
    method: str,
    request_id: int | None = None,
    params: dict[str, Any] | None = None,
    *,
    allow_initialize: bool = False,
) -> Any:
    deadline = monotonic() + REMOTE_TIMEOUT_SECONDS
    request: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
    if request_id is not None:
        request["id"] = request_id
    if params is not None:
        request["params"] = params
    with client.stream("POST", endpoint, json=request) as response:
        status = response.status_code
        if 300 <= status < 400:
            raise ValueError("원격 MCP 서버의 리다이렉트는 허용되지 않습니다.")
        if allow_initialize and status in (400, 404):
            raise _InitializationRequired
        # Request identity so compressed content cannot expand past the byte budget
        # inside the HTTP decoder before the streaming counter sees the chunk.
        if response.headers.get("content-encoding", "identity").lower() != "identity":
            raise ValueError("원격 MCP 서버의 압축 응답은 지원하지 않습니다.")
        if request_id is None:
            if status not in (200, 202, 204, 404, 405):
                raise ValueError(f"원격 MCP 요청이 실패했습니다 (HTTP {status}).")
            for _ in _bounded_chunks(response, deadline):
                pass
            return None
        payload = _response_payload(response, deadline, request_id)
        if isinstance(payload, dict) and "error" in payload:
            error = json.dumps(payload["error"], ensure_ascii=False).lower()
            if allow_initialize and any(
                word in error for word in ("session", "initializ", "세션", "초기화")
            ):
                raise _InitializationRequired
            raise ValueError(f"원격 MCP 서버가 {method} 요청에 오류를 반환했습니다.")
        if not response.is_success:
            raise ValueError(f"원격 MCP 요청이 실패했습니다 (HTTP {status}).")
        if method == "initialize" and "mcp-session-id" in response.headers:
            client.headers["Mcp-Session-Id"] = response.headers["mcp-session-id"]
        return payload


def fetch_remote_mcp_tools(
    url: str, *, transport: httpx.BaseTransport | None = None
) -> list[MCPToolDefinition]:
    """Fetch a tool list directly, negotiating a session if the endpoint requires it."""
    validate_public_https_url(url)
    endpoint = httpx.URL(url)
    headers = {"Accept": "application/json, text/event-stream", "Accept-Encoding": "identity"}
    if transport is None:
        transport = _PinnedTransport(endpoint)

    try:
        with httpx.Client(
            follow_redirects=False,
            timeout=REMOTE_TIMEOUT_SECONDS,
            transport=transport,
            headers=headers,
            trust_env=False,
        ) as client:
            try:
                tools = _post_rpc(client, endpoint, "tools/list", 1, {}, allow_initialize=True)
            except _InitializationRequired:
                logger.debug("원격 MCP 도구 목록 요청에 초기화가 필요합니다.")
                init = _post_rpc(
                    client,
                    endpoint,
                    "initialize",
                    2,
                    {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "TrifectaGuard", "version": "0.1.0"},
                    },
                )
                if not isinstance(init, dict) or not isinstance(init.get("result"), dict):
                    raise ValueError("원격 MCP 초기화 응답에 결과 객체가 없습니다.")  # noqa: TRY004
                version = init["result"].get("protocolVersion")
                if isinstance(version, str):
                    client.headers["MCP-Protocol-Version"] = version
                _post_rpc(client, endpoint, "notifications/initialized")
                tools = _post_rpc(client, endpoint, "tools/list", 3, {})
    except httpx.HTTPError as exc:
        raise ValueError("원격 MCP 서버와 통신할 수 없습니다.") from exc
    return extract_mcp_tools(tools)

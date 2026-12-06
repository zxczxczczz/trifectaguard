"""SSRF-protected remote MCP tools/list fetcher.

Security invariants (Roadmap 3.2.4):
- Allow https:// scheme only
- Resolve DNS via socket.getaddrinfo() and block private/loopback/link-local/multicast/reserved IPs
- follow_redirects=False, timeout=4.0s, max response body 512KB
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

from tg_core.models import MCPToolDefinition

MAX_REMOTE_BYTES = 512 * 1024
REMOTE_TIMEOUT_SECONDS = 4.0


def validate_public_https_url(url: str) -> str:
    """Validate URL scheme and verify all resolved IPs are globally routable."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Only public https:// URLs are allowed.")

    port = parsed.port or 443
    addr_infos = socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
    if not addr_infos:
        raise ValueError(f"Unable to resolve host: {parsed.hostname}")

    for _, _, _, _, sockaddr in addr_infos:
        ip = ipaddress.ip_address(sockaddr[0])
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise ValueError(f"Blocked non-public IP address: {ip}")

    return url


def fetch_remote_mcp_tools(url: str) -> list[MCPToolDefinition]:
    """Fetch tools/list from a public remote MCP endpoint (TODO: implement JSON-RPC call in Day 2)."""
    validate_public_https_url(url)
    # Skeleton stub for Day 1 pipeline verification
    return []

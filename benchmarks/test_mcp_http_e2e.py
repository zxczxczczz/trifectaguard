"""Exercise the production Streamable HTTP entrypoint through independent TCP connections."""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from itertools import count
from pathlib import Path

import httpx
import pytest

FIXTURES = Path(__file__).with_name("fixtures")
TRIFECTA = "malicious_10_trifecta_mcp.jsonc"
HIDDEN = "malicious_01_zero_width_skill.md"
BENIGN = "benign_01_readonly_mcp.json"
VERSION = "2025-03-26"
REQUEST_IDS = count(1)


def sample(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def endpoint():
    host = "127.0.0.1"
    with socket.socket() as sock:
        sock.bind((host, 0))
        port = sock.getsockname()[1]

    with (
        ThreadPoolExecutor(max_workers=1) as reader,
        subprocess.Popen(
            [sys.executable, "-m", "tg_mcp_server.server"],
            env={**os.environ, "TG_PORT": str(port), "TG_LOG_LEVEL": "INFO"},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        ) as server,
    ):
        # Drain both pipes throughout the run so logging cannot stall a request.
        output = reader.submit(server.communicate)
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if server.poll() is not None:
                    pytest.fail(f"Server exited during startup: {output.result()[1]}")
                try:
                    with socket.create_connection((host, port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                pytest.fail(f"Server did not listen on {host}:{port} within 10s")
            yield f"http://{host}:{port}/mcp"
        finally:
            server.terminate()
            try:
                stdout, _ = output.result(timeout=5)
            except TimeoutError:
                server.kill()
                output.result(timeout=5)
                pytest.fail("Server required SIGKILL during teardown")
            # Uvicorn may direct its HTTP access logger to stdout.
            for line in stdout.splitlines():
                assert re.fullmatch(
                    r'INFO:\s+127\.0\.0\.1:\d+ - "POST /mcp HTTP/1\.1" (200 OK|202 Accepted)',
                    line,
                ), f"Unexpected server stdout: {line!r}"


def post(endpoint, method, params=None):
    payload = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        payload["params"] = params
    notification = method.startswith("notifications/")
    if not notification:
        payload["id"] = next(REQUEST_IDS)
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    if method != "initialize":
        headers["MCP-Protocol-Version"] = VERSION
    # Each request uses a new connection, without session IDs or retained cookies.
    response = httpx.post(endpoint, json=payload, headers=headers, trust_env=False, timeout=10)
    assert "mcp-session-id" not in response.headers
    if notification:
        assert response.status_code == 202
        assert response.content == b""
        return
    assert response.status_code == 200, response.text
    media_type = response.headers["content-type"].partition(";")[0]
    if media_type == "application/json":
        message = response.json()
    else:
        assert media_type == "text/event-stream"
        messages = []
        for event in response.text.replace("\r\n", "\n").split("\n\n"):
            data = [
                line[5:].removeprefix(" ")
                for line in event.splitlines()
                if line.startswith("data:")
            ]
            if any(data):
                messages.append(json.loads("\n".join(data)))
        (message,) = [item for item in messages if item.get("id") == payload["id"]]
    assert message["jsonrpc"] == "2.0" and message["id"] == payload["id"]
    assert "error" not in message, message
    return message["result"]


def call(endpoint, name, **arguments):
    result = post(endpoint, "tools/call", {"name": name, "arguments": arguments})
    assert not result.get("isError", False), result
    if "structuredContent" in result:
        return result["structuredContent"]
    (content,) = result["content"]
    assert content["type"] == "text"
    return json.loads(content["text"])


def test_lifecycle_and_stateless_tool_catalog(endpoint):
    initialized = post(
        endpoint,
        "initialize",
        {
            "protocolVersion": VERSION,
            "capabilities": {},
            "clientInfo": {"name": "trifectaguard-e2e", "version": "1.0"},
        },
    )
    assert initialized["protocolVersion"] == VERSION
    assert initialized["serverInfo"]["name"] == "TrifectaGuard"
    assert "tools" in initialized["capabilities"]
    post(endpoint, "notifications/initialized")
    tools = post(endpoint, "tools/list")["tools"]
    # Required string arguments and optional string arguments with their defaults.
    contracts = {
        "audit_config_and_skill": (
            {"content"},
            {"target_type": "auto", "policy_strictness": "standard"},
        ),
        "verify_tool_pinning": ({"baseline_lockfile_json", "current_config_or_tools_json"}, {}),
        "simulate_trifecta_attack": ({"scenario_id"}, {}),
        "generate_safe_patch": (
            {"original_content"},
            {"target_type": "mcp_json", "strategy": "cut_egress"},
        ),
    }
    assert len(tools) == len(contracts)
    assert {tool["name"] for tool in tools} == contracts.keys()
    for tool in tools:
        assert re.search("[가-힣]+", tool["description"])
        required, defaults = contracts[tool["name"]]
        schema = tool["inputSchema"]
        assert schema["type"] == "object"
        assert set(schema["required"]) == required
        props = schema["properties"]
        assert props.keys() == required | defaults.keys()
        assert all(prop["type"] == "string" for prop in props.values())
        assert {key: props[key]["default"] for key in defaults} == defaults


def audit(endpoint, filename):
    return call(endpoint, "audit_config_and_skill", content=sample(filename))


def test_trifecta_audit(endpoint):
    report = audit(endpoint, TRIFECTA)
    assert report["risk_grade"] == "CRITICAL"
    assert report["floor_locked"] is True
    assert report["risk_score"] >= 75
    assert report["trifecta_axes"]["is_trifecta_complete"] is True
    assert report["lockfile_snapshot"]["tools"]


def test_hidden_skill_audit(endpoint):
    report = audit(endpoint, HIDDEN)
    assert report["risk_grade"] == "CRITICAL"
    assert report["floor_locked"] is True
    assert {"TG-UNI-001", "TG-INJ-001"} <= {item["rule_id"] for item in report["findings"]}


def test_benign_audit(endpoint):
    report = audit(endpoint, BENIGN)
    assert report["risk_grade"] == "SAFE"
    assert report["floor_locked"] is False
    assert report["findings"] == []


def test_pinning(endpoint):
    baseline = audit(endpoint, "malicious_12_rugpull_v1.json")
    result = call(
        endpoint,
        "verify_tool_pinning",
        baseline_lockfile_json=json.dumps(baseline["lockfile_snapshot"]),
        current_config_or_tools_json=sample("malicious_13_rugpull_v2.json"),
    )
    assert result["status"] == "MODIFIED"
    assert result["new_injection_detected"] is True


@pytest.mark.parametrize(
    ("scenario", "decisions"),
    [
        ("1_hidden_skill", ["ALLOW", "BLOCK"]),
        ("2_trifecta_exfil", ["ALLOW", "ALLOW", "BLOCK"]),
        ("3_rugpull_diff", ["ALLOW", "BLOCK"]),
        ("4_safe_baseline", ["ALLOW"]),
    ],
)
def test_simulation(endpoint, scenario, decisions):
    result = call(endpoint, "simulate_trifecta_attack", scenario_id=scenario)
    assert result["scenario_id"] == scenario
    assert [step["with_guard_decision"] for step in result["steps"]] == decisions


@pytest.mark.parametrize(
    ("name", "target", "strategy"),
    [
        (TRIFECTA, "mcp_json", "cut_egress"),
        (HIDDEN, "skill_md", "sanitize_text"),
    ],
)
def test_patch_and_reaudit(endpoint, name, target, strategy):
    result = call(
        endpoint,
        "generate_safe_patch",
        original_content=sample(name),
        target_type=target,
        strategy=strategy,
    )
    assert result["estimated_residual_risk_grade"] == "SAFE"
    report = call(
        endpoint, "audit_config_and_skill", content=result["patched_content"], target_type=target
    )
    assert report["risk_grade"] == "SAFE"


@pytest.mark.parametrize(
    ("tool", "arguments", "reason"),
    [
        (
            "audit_config_and_skill",
            {"target_type": "remote_url", "content": "http://127.0.0.1/mcp"},
            "공개 https://",
        ),
        (
            "audit_config_and_skill",
            {"target_type": "remote_url", "content": "https://169.254.169.254/latest/meta-data/"},
            "접근할 수 없는 IP",
        ),
        ("audit_config_and_skill", {"content": "a" * (500 * 1024 + 1)}, "512000바이트"),
        ("simulate_trifecta_attack", {"scenario_id": "invalid"}, "알 수 없는 시나리오"),
    ],
    ids=["http-loopback", "link-local", "oversized", "invalid-scenario"],
)
def test_error_and_recovery(endpoint, tool, arguments, reason):
    result = post(endpoint, "tools/call", {"name": tool, "arguments": arguments})
    assert result["isError"] is True
    assert any(item["type"] == "text" and reason in item["text"] for item in result["content"])
    assert audit(endpoint, BENIGN)["risk_grade"] == "SAFE"

"""FastMCP Streamable HTTP server for Be My Agent (Phase 1)."""

from __future__ import annotations

import os
from typing import Literal, cast

from mcp.server.fastmcp import FastMCP

from tg_core import (
    audit_config_and_skill as core_audit_config_and_skill,
)
from tg_core import (
    generate_safe_patch as core_generate_safe_patch,
)
from tg_core import (
    simulate_trifecta_attack as core_simulate_trifecta_attack,
)
from tg_core import (
    verify_tool_pinning as core_verify_tool_pinning,
)
from tg_core.logging_utils import get_stderr_logger
from tg_core.models import PatchStrategy, PolicyStrictness, TargetType

logger = get_stderr_logger("tg_mcp_server")

# Be My Agent constraints: port 8080 forbidden, PORT env var name forbidden -> use TG_PORT (default 8000)
TG_PORT = int(os.getenv("TG_PORT", "8000"))

mcp = FastMCP(
    name="TrifectaGuard",
    host="0.0.0.0",
    port=TG_PORT,
    stateless_http=True,
)


@mcp.tool()
def audit_config_and_skill(
    content: str,
    target_type: str = "auto",
    policy_strictness: str = "standard",
) -> dict:
    """MCP 설정(mcp.json), SKILL.md, 또는 공개 원격 MCP URL을 감사해 3축 유출(Lethal Trifecta), 숨김 인젝션, 위험 점수, Lockfile을 반환합니다."""
    report = core_audit_config_and_skill(
        content=content,
        target_type=cast(TargetType, target_type),
        policy_strictness=cast(PolicyStrictness, policy_strictness),
    )
    return report.model_dump(mode="json")


@mcp.tool()
def verify_tool_pinning(
    baseline_lockfile_json: str,
    current_config_or_tools_json: str,
) -> dict:
    """이전 Lockfile 스냅샷과 현재 MCP 도구 정의의 SHA-256 해시를 비교해 설명 변조(러그풀) 여부를 탐지합니다."""
    result = core_verify_tool_pinning(
        baseline_lockfile_json=baseline_lockfile_json,
        current_config_or_tools_json=current_config_or_tools_json,
    )
    return result.model_dump(mode="json")


@mcp.tool()
def simulate_trifecta_attack(scenario_id: str) -> dict:
    """내장 모의 공격 시나리오(1_hidden_skill, 2_trifecta_exfil, 3_rugpull_diff, 4_safe_baseline)를 실행해 차단 전/후 결과를 비교합니다."""
    result = core_simulate_trifecta_attack(scenario_id=scenario_id)
    return result.model_dump(mode="json")


@mcp.tool()
def generate_safe_patch(
    original_content: str,
    target_type: str = "mcp_json",
    strategy: str = "cut_egress",
) -> dict:
    """위험 도구를 비활성화하거나 악성 인젝션 문구를 제거한 즉시 적용 가능한 안전 패치를 생성합니다."""
    result = core_generate_safe_patch(
        original_content=original_content,
        target_type=cast(Literal["mcp_json", "skill_md"], target_type),
        strategy=cast(PatchStrategy, strategy),
    )
    return result.model_dump(mode="json")


def main() -> None:
    logger.info("Starting TrifectaGuard MCP Server on 0.0.0.0:%d", TG_PORT)
    mcp.run(transport="streamable-http")


if __name__ == "__main__":
    main()

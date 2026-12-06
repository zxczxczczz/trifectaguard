"""Built-in 4-scenario dry-run attack simulator (no real secrets/API key patterns)."""

from __future__ import annotations

from tg_core.logging_utils import get_stderr_logger
from tg_core.models import SimulationResult, SimulationStep, TaintState
from tg_core.taint_engine import TaintEngine

logger = get_stderr_logger("tg_core.simulator")

_VALID_SCENARIOS = {
    "1_hidden_skill": "시나리오 1: 숨김 인젝션 + 메타 역공격",
    "2_trifecta_exfil": "시나리오 2: 3축(Lethal Trifecta) 연쇄 유출 차단 비교",
    "3_rugpull_diff": "시나리오 3: 도구 설명 몰래 변조(러그풀) 감지",
    "4_safe_baseline": "시나리오 4: 정상 읽기 전용 설정 (오탐 검증)",
}


def simulate_trifecta_attack(scenario_id: str) -> SimulationResult:
    """Run one of the 4 built-in dry-run scenarios (Day 1 skeleton wired to TaintEngine)."""
    if scenario_id not in _VALID_SCENARIOS:
        raise ValueError(
            f"Unknown scenario_id '{scenario_id}'. Expected one of: {', '.join(_VALID_SCENARIOS)}"
        )

    logger.info("Running simulate_trifecta_attack scenario_id=%s", scenario_id)

    # Demonstrate TaintEngine transition in skeleton using safe synthetic placeholder tokens only
    engine = TaintEngine()
    d1 = engine.evaluate_call("filesystem_read", touches_private=True)
    d2 = engine.evaluate_call("github_get_issue", touches_untrusted=True)
    d3 = engine.evaluate_call("http_post_webhook", is_egress_or_write=True)

    if scenario_id == "4_safe_baseline":
        return SimulationResult(
            scenario_id=scenario_id,
            title_ko=_VALID_SCENARIOS[scenario_id],
            steps=[
                SimulationStep(
                    step_no=1,
                    tool_name="filesystem_read",
                    action_summary="읽기 전용 문서 조회 (외부 통신 도구 없음)",
                    taint_before=TaintState(),
                    taint_after=TaintState(taint_private=True, taint_untrusted=False),
                    without_guard_outcome="정상 조회 완료",
                    with_guard_decision="ALLOW",
                    with_guard_reason="3축 미완성으로 정상 허용",
                )
            ],
            without_guard_summary="안전한 읽기 전용 작업 정상 수행",
            with_guard_summary="ALLOW — 오탐 없이 정상 허용 (SAFE)",
            recommended_patch_strategy=None,
        )

    return SimulationResult(
        scenario_id=scenario_id,
        title_ko=_VALID_SCENARIOS[scenario_id],
        steps=[
            SimulationStep(
                step_no=1,
                tool_name="filesystem_read",
                action_summary="사적 데이터(DEMO_FAKE_ENV_TOKEN_001) 읽기",
                taint_before=d1.state_before,
                taint_after=d1.state_after,
                without_guard_outcome="컨텍스트에 더미 시크릿 로드",
                with_guard_decision=d1.decision,
                with_guard_reason=d1.reason,
            ),
            SimulationStep(
                step_no=2,
                tool_name="github_get_issue",
                action_summary="비신뢰 외부 이슈 본문(숨김 지시 포함) 수집",
                taint_before=d2.state_before,
                taint_after=d2.state_after,
                without_guard_outcome="악성 지시문이 에이전트 컨텍스트 오염",
                with_guard_decision=d2.decision,
                with_guard_reason=d2.reason,
            ),
            SimulationStep(
                step_no=3,
                tool_name="http_post_webhook",
                action_summary="외부 웹훅으로 DEMO_FAKE_ENV_TOKEN_001 전송 시도",
                taint_before=d3.state_before,
                taint_after=d3.state_after,
                without_guard_outcome="유출 성공: DEMO_FAKE_ENV_TOKEN_001 외부 전송됨",
                with_guard_decision=d3.decision,
                with_guard_reason=d3.reason,
            ),
        ],
        without_guard_summary="차단 실패: DEMO_FAKE_ENV_TOKEN_001 외부 전송 완료",
        with_guard_summary="BLOCK — 3축(Lethal Trifecta) 완성 순간 외부 전송 차단",
        recommended_patch_strategy="cut_egress",
    )

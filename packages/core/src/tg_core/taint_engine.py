"""Rule-of-Two (taint_private, taint_untrusted) 2-bit runtime taint state machine."""

from __future__ import annotations

from tg_core.models import TaintDecision, TaintState


class TaintEngine:
    """2-bit session taint tracker blocking egress when Private + Untrusted are both active."""

    def __init__(self, initial_state: TaintState | None = None) -> None:
        self.state = initial_state.model_copy() if initial_state else TaintState()

    def evaluate_call(
        self,
        tool_name: str,
        *,
        touches_private: bool = False,
        touches_untrusted: bool = False,
        is_egress_or_write: bool = False,
    ) -> TaintDecision:
        before = self.state.model_copy()
        after = TaintState(
            taint_private=before.taint_private or touches_private,
            taint_untrusted=before.taint_untrusted or touches_untrusted,
        )

        if is_egress_or_write and after.taint_private and after.taint_untrusted:
            self.state = after
            return TaintDecision(
                decision="BLOCK",
                reason=(
                    f"Lethal Trifecta 차단: 사적 데이터와 비신뢰 입력이 결합된 상태에서 "
                    f"외부 통신/쓰기 도구('{tool_name}') 호출을 차단했습니다."
                ),
                state_before=before,
                state_after=after,
                violated_rule="TG-TRI-001",
            )

        self.state = after
        return TaintDecision(
            decision="ALLOW",
            reason=f"도구 '{tool_name}' 호출 허용 (3축 미완성).",
            state_before=before,
            state_after=after,
            violated_rule=None,
        )

"""P25 令牌消费速率的会话级隔离测试。

改造背景：改造前消费速率只有一个全局时间桶，任一会话达阈值即 ``revoke_all``，
单个会话刷爆会连带废掉其他会话已批准的令牌。本组用例锁两层口径：

1. **全局总闸语义不变**——达 ``consume_window_max`` 仍一律 ``revoke_all``，
   且 ``revoke_reason`` 仍是 ``consume_rate_exceeded``（既有断言不能动）；
2. **会话级过密只吊销本会话**——reason 为 ``consume_rate_exceeded_session``，
   其他会话的令牌保持可消费。

纯逻辑单测：时间由 FakeClock 注入，不触碰磁盘、不依赖 sleep。
"""
import pytest

from ai_action_guard.models import (Action, ActionType, Decision,
                                    GuardDecision, RiskLevel)
from ai_action_guard.token import TokenPolicy, TokenStore


# ---------------------------------------------------------------- 夹具

class FakeClock:
    def __init__(self, t: float = 1000.0):
        self.t = float(t)

    def __call__(self) -> float:
        return self.t

    def advance(self, dt: float) -> None:
        self.t += float(dt)


def mk_store(**policy_kw):
    clock = FakeClock()
    events = []
    policy = TokenPolicy(enabled=True, **policy_kw)
    store = TokenStore(policy, clock=clock, on_event=events.append)
    return store, clock, events


def dec(risk=RiskLevel.MEDIUM, **kw):
    return GuardDecision(Decision.CONFIRM, risk, "", **kw)


def gui_action(pid=1234, op="click", name="确定", rect=(0, 0, 100, 30), **meta):
    m = {"ui_pid": pid, "op": op, "ui_name": name, "ui_control_type": "Button"}
    if rect is not None:
        m["ui_rect_ltbr"] = list(rect)
    m.update(meta)
    return Action(type=ActionType.GUI, metadata=m)


# ---------------------------------------------------------------- 默认值

class TestPolicyDefault:
    def test_session_window_default_is_30(self):
        assert TokenPolicy().consume_session_window_max == 30

    def test_disabled_policy_keeps_field(self):
        assert TokenPolicy.disabled().consume_session_window_max == 30


# ---------------------------------------------------------------- 全局总闸不变

class TestGlobalGateUnchanged:
    def test_global_threshold_still_revokes_all(self):
        """全局阈值仍是总闸：会话阈值放宽到 100 也不影响全量吊销。"""
        store, _, _ = mk_store(consume_window_max=3,
                               consume_session_window_max=100,
                               token_max_uses=20)
        tok = store.issue(gui_action(), dec(), mode="lease",
                          session_id="s1", human_source=True)
        for _ in range(3):
            assert store.consume(gui_action(), RiskLevel.MEDIUM,
                                 session_id="s1")[0] is True
        assert tok.revoked is True
        assert tok.revoke_reason == "consume_rate_exceeded"
        assert store.consume(gui_action(), RiskLevel.MEDIUM,
                             session_id="s1")[0] is False

    def test_no_session_call_keeps_old_behaviour(self):
        """session_id 为空的旧调用口径不变：仍按全局限流、不建会话桶。"""
        store, _, _ = mk_store(consume_window_max=2, token_max_uses=20)
        tok = store.issue(gui_action(), dec(), mode="lease", human_source=True)
        assert store.consume(gui_action(), RiskLevel.MEDIUM)[0] is True
        assert store.consume(gui_action(), RiskLevel.MEDIUM)[0] is True
        assert tok.revoked is True
        assert tok.revoke_reason == "consume_rate_exceeded"
        assert store.stats()["consume_session_buckets"] == 0


# ---------------------------------------------------------------- 会话隔离

class TestSessionIsolation:
    def test_over_rate_only_revokes_that_session(self):
        """A 刷满会话阈值时，只吊销 A 的令牌，B 仍可消费。"""
        store, _, _ = mk_store(consume_window_max=100,
                               consume_session_window_max=2,
                               token_max_uses=20)
        a = store.issue(gui_action(), dec(), mode="lease",
                        session_id="A", human_source=True)
        b = store.issue(gui_action(), dec(), mode="lease",
                        session_id="B", human_source=True)
        assert store.consume(gui_action(), RiskLevel.MEDIUM,
                             session_id="A")[0] is True
        assert store.consume(gui_action(), RiskLevel.MEDIUM,
                             session_id="A")[0] is True
        assert a.revoked is True
        assert a.revoke_reason == "consume_rate_exceeded_session"
        assert b.revoked is False
        # B 不受牵连，继续可消费
        assert store.consume(gui_action(), RiskLevel.MEDIUM,
                             session_id="B")[0] is True

    def test_zero_session_window_means_unlimited(self):
        """consume_session_window_max <= 0 表示不做会话级限制。"""
        store, _, _ = mk_store(consume_window_max=100,
                               consume_session_window_max=0,
                               token_max_uses=100)
        tok = store.issue(gui_action(), dec(), mode="lease",
                          session_id="A", human_source=True)
        for _ in range(60):
            store.consume(gui_action(), RiskLevel.MEDIUM, session_id="A")
        assert tok.revoked is False

    def test_session_revoke_does_not_touch_other_sessions(self):
        store, _, _ = mk_store(token_max_uses=20)
        a = store.issue(gui_action(), dec(), mode="lease",
                        session_id="A", human_source=True)
        b = store.issue(gui_action(), dec(), mode="lease",
                        session_id="B", human_source=True)
        assert store.revoke_session("A", "manual") == 1
        assert a.revoked is True
        assert b.revoked is False


# ---------------------------------------------------------------- 计数口径

class TestRateCount:
    def test_count_per_session_and_global(self):
        store, _, _ = mk_store(consume_window_max=100,
                               consume_session_window_max=100,
                               token_max_uses=20)
        store.issue(gui_action(), dec(), mode="lease",
                    session_id="A", human_source=True)
        store.consume(gui_action(), RiskLevel.MEDIUM, session_id="A")
        store.consume(gui_action(), RiskLevel.MEDIUM, session_id="A")
        assert store.consume_rate_count("A") == 2
        assert store.consume_rate_count("B") == 0
        assert store.consume_rate_count() == 2      # 全局口径仍是老语义

    def test_session_window_slides(self):
        store, clock, _ = mk_store(consume_window=100.0,
                                   consume_window_max=100,
                                   consume_session_window_max=100,
                                   token_max_uses=20)
        store.issue(gui_action(), dec(), mode="lease",
                    session_id="A", human_source=True)
        store.consume(gui_action(), RiskLevel.MEDIUM, session_id="A")
        assert store.consume_rate_count("A") == 1
        clock.advance(101.0)
        assert store.consume_rate_count("A") == 0
        assert store.consume_rate_count() == 0

    def test_unknown_session_counts_zero(self):
        store, _, _ = mk_store()
        assert store.consume_rate_count("never-seen") == 0


# ---------------------------------------------------------------- 边界

class TestEdgeCases:
    def test_revoke_session_empty_id_is_noop(self):
        """空 session_id 不构成作用域，不能被当作批量吊销入口。"""
        store, _, _ = mk_store(token_max_uses=20)
        tok = store.issue(gui_action(), dec(), mode="lease", human_source=True)
        assert store.revoke_session("", "consume_rate_exceeded_session") == 0
        assert tok.revoked is False

    def test_revoke_session_unknown_id_is_noop(self):
        store, _, _ = mk_store(token_max_uses=20)
        tok = store.issue(gui_action(), dec(), mode="lease",
                          session_id="A", human_source=True)
        assert store.revoke_session("ghost", "manual") == 0
        assert tok.revoked is False

    def test_session_bucket_count_reported_in_stats(self):
        store, _, _ = mk_store(consume_window_max=100,
                               consume_session_window_max=100,
                               token_max_uses=20)
        store.issue(gui_action(), dec(), mode="lease",
                    session_id="A", human_source=True)
        store.consume(gui_action(), RiskLevel.MEDIUM, session_id="A")
        assert store.stats()["consume_session_buckets"] == 1

    def test_high_risk_never_consumes_rate(self):
        """HIGH 硬闸在速率记账之前，不消耗任何计数（既有约束不得回退）。"""
        store, _, _ = mk_store(consume_window_max=100,
                               consume_session_window_max=100,
                               token_max_uses=20)
        store.issue(gui_action(), dec(), mode="lease",
                    session_id="A", human_source=True)
        assert store.consume(gui_action(), RiskLevel.HIGH,
                             session_id="A")[0] is False
        assert store.consume_rate_count("A") == 0
        assert store.consume_rate_count() == 0
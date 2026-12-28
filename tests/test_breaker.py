"""熔断测试：同一动作连续失败 N 次触发暂停并报警。"""
import time

import pytest

from ai_action_guard.breaker import Breaker


def test_breaker_open_after_max_failures():
    trips = []
    b = Breaker(max_failures=3, cooldown=5, on_trip=lambda k, n: trips.append((k, n)))
    assert not b.is_open("file_delete")
    b.record_failure("file_delete")
    b.record_failure("file_delete")
    assert not b.is_open("file_delete")
    b.record_failure("file_delete")
    assert b.is_open("file_delete")
    assert trips == [("file_delete", 3)]


def test_breaker_success_resets():
    b = Breaker(max_failures=2, cooldown=5)
    b.record_failure("x")
    b.record_success("x")
    b.record_failure("x")
    assert not b.is_open("x")


def test_breaker_independent_keys():
    b = Breaker(max_failures=2, cooldown=5)
    b.record_failure("a")
    b.record_failure("a")
    assert b.is_open("a")
    assert not b.is_open("b")


def test_breaker_cooldown_recovers():
    b = Breaker(max_failures=2, cooldown=0.05)
    b.record_failure("k")
    b.record_failure("k")
    assert b.is_open("k")
    time.sleep(0.1)
    assert not b.is_open("k")


def test_guard_breaker_blocks_same_action(tmp_path):
    from ai_action_guard.guard import Guard
    from ai_action_guard.models import Action, ActionType, Decision

    trips = []
    g = Guard(breaker=Breaker(max_failures=3, cooldown=5, on_trip=lambda k, n: trips.append(k)),
              confirm_gate=None)

    def failing_executor(action):
        raise RuntimeError("boom")

    action = Action(type=ActionType.READ, paths=[str(tmp_path / "a.txt")])
    for _ in range(3):
        g.execute(action, executor=failing_executor)
    # 第四次：同 key 熔断 → 直接拒绝，不执行
    called = []
    result = g.execute(action, executor=lambda a: called.append(a))
    assert result.decision == Decision.DENY
    assert "熔断" in result.reason
    assert called == []
    assert trips == ["read:" + str(tmp_path / "a.txt")]


def test_guard_breaker_after_cooldown(tmp_path):
    from ai_action_guard.guard import Guard
    from ai_action_guard.models import Action, ActionType, Decision

    g = Guard(breaker=Breaker(max_failures=2, cooldown=0.05), confirm_gate=None)

    def failing_executor(action):
        raise RuntimeError("boom")

    action = Action(type=ActionType.READ, paths=[str(tmp_path / "a.txt")])
    for _ in range(2):
        g.execute(action, executor=failing_executor)
    assert g.breaker.is_open("read:" + str(tmp_path / "a.txt"))
    time.sleep(0.1)
    result = g.execute(action, executor=lambda a: None)
    assert result.decision == Decision.ALLOW

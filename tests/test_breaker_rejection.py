"""P2：拒绝计数熔断。

实测缺口：被拒绝的动作（黑名单 / 敏感 / 越界 / 确认超时或用户拒答）原先只写
status=blocked 审计后直接返回，不进熔断统计，agent 会无限重试同一被拒动作。
本文件覆盖 Breaker 拒绝计数与 Guard.execute 拒绝链路接入后的行为。
"""
import time

import pytest

from ai_action_guard.breaker import Breaker
from ai_action_guard.confirm import ConfirmGate
from ai_action_guard.guard import Guard
from ai_action_guard.models import Action, ActionType, Decision


# ---------- Breaker 单元行为 ----------

def test_breaker_open_after_max_rejections():
    trips = []
    b = Breaker(max_rejections=3, cooldown=5,
                on_trip=lambda k, n: trips.append((k, n)))
    assert not b.is_open("k")
    assert b.record_rejection("k") == 1
    assert b.record_rejection("k") == 2
    assert not b.is_open("k")
    assert b.record_rejection("k") == 3
    assert b.is_open("k")
    assert trips == [("k", 3)]


def test_breaker_success_resets_rejection_count():
    b = Breaker(max_rejections=3, cooldown=5)
    b.record_rejection("k")
    b.record_rejection("k")
    assert b.rejection_count("k") == 2
    b.record_success("k")
    assert b.rejection_count("k") == 0
    b.record_rejection("k")
    b.record_rejection("k")
    assert not b.is_open("k")  # 成功后重新计数，不会一触即发


def test_breaker_rejection_disabled_when_non_positive():
    b = Breaker(max_rejections=0, cooldown=5)
    for _ in range(10):
        assert b.record_rejection("k") == 0
    assert not b.is_open("k")
    assert b.rejection_count("k") == 0


def test_breaker_failure_and_rejection_counted_independently():
    b = Breaker(max_failures=3, max_rejections=3, cooldown=5)
    b.record_failure("k")
    b.record_failure("k")
    b.record_rejection("k")
    assert b.failure_count("k") == 2
    assert b.rejection_count("k") == 1
    assert not b.is_open("k")
    b.record_rejection("k")
    b.record_rejection("k")
    assert b.is_open("k")


def test_breaker_rejection_cooldown_recovers():
    b = Breaker(max_rejections=2, cooldown=0.05)
    b.record_rejection("k")
    b.record_rejection("k")
    assert b.is_open("k")
    time.sleep(0.06)
    assert not b.is_open("k")
    assert b.rejection_count("k") == 0  # 冷却结束连计数一起清零


def test_breaker_reset_clears_rejections():
    b = Breaker(max_rejections=5, cooldown=5)
    b.record_rejection("a")
    b.record_rejection("b")
    b.reset("a")
    assert b.rejection_count("a") == 0
    assert b.rejection_count("b") == 1
    b.reset()
    assert b.rejection_count("b") == 0


# ---------- Guard 拒绝链路接入 ----------

def _out_of_roots_delete(tmp_path):
    """越界删除：allowed_roots 之外的绝对路径 → DENY（跨平台稳定，不依赖黑名单）。"""
    root = tmp_path / "root"
    root.mkdir(exist_ok=True)
    return Action(type=ActionType.FILE_DELETE,
                  paths=[str(tmp_path / "outside" / "target.txt")]), [str(root)]


def test_guard_deny_loop_trips_breaker(tmp_path):
    action, roots = _out_of_roots_delete(tmp_path)
    g = Guard(allowed_roots=roots,
              breaker=Breaker(max_rejections=3, cooldown=60))
    key = g._breaker_key(action)

    reasons = []
    for _ in range(3):
        r = g.execute(action, executor=lambda x: pytest.fail("越界动作不得执行"))
        assert r.decision == Decision.DENY
        reasons.append(r.reason)

    assert "已熔断" in reasons[-1]      # 第 3 次拒绝即触发熔断并回显
    assert g.breaker.rejection_count(key) == 3
    assert g.breaker.is_open(key)

    r4 = g.execute(action, executor=lambda x: pytest.fail("熔断期不得执行"))
    assert r4.decision == Decision.DENY
    assert "熔断中" in r4.reason


def test_guard_confirm_denied_loop_trips_breaker(tmp_path):
    """人工拒绝 / 确认超时同样算拒绝，反复请求同一确认动作要被熔断。"""
    target = tmp_path / "vip.txt"
    target.write_text("v", encoding="utf-8")
    action = Action(type=ActionType.FILE_DELETE, paths=[str(target)])
    g = Guard(confirm_gate=ConfirmGate(lambda desc: False),
              breaker=Breaker(max_rejections=2, cooldown=60))
    key = g._breaker_key(action)

    r1 = g.execute(action, executor=lambda x: pytest.fail("不得执行"))
    assert r1.decision == Decision.DENY
    assert "人工确认被拒绝" in r1.reason
    assert not g.breaker.is_open(key)

    r2 = g.execute(action, executor=lambda x: pytest.fail("不得执行"))
    assert "已熔断" in r2.reason
    assert g.breaker.is_open(key)


def test_guard_deny_while_open_not_counted(tmp_path):
    """熔断打开期间的 DENY 不得再计入，否则计数只增不减、冷却后仍被立刻熔断。"""
    action, roots = _out_of_roots_delete(tmp_path)
    g = Guard(allowed_roots=roots,
              breaker=Breaker(max_rejections=2, cooldown=60))
    key = g._breaker_key(action)

    g.execute(action, executor=None)
    g.execute(action, executor=None)
    assert g.breaker.rejection_count(key) == 2
    assert g.breaker.is_open(key)

    for _ in range(5):
        r = g.execute(action, executor=None)
        assert "熔断中" in r.reason
    assert g.breaker.rejection_count(key) == 2  # 停在阈值，未继续累加


def test_guard_success_resets_rejection_count(tmp_path):
    action, roots = _out_of_roots_delete(tmp_path)
    g = Guard(allowed_roots=roots,
              breaker=Breaker(max_rejections=3, cooldown=60))
    key = g._breaker_key(action)
    g.execute(action, executor=None)
    g.execute(action, executor=None)
    assert g.breaker.rejection_count(key) == 2

    ok = Action(type=ActionType.READ, paths=[str(tmp_path / "root" / "a.txt")])
    ok_key = g._breaker_key(ok)
    r = g.execute(ok, executor=lambda x: None)
    assert r.decision == Decision.ALLOW
    assert g.breaker.rejection_count(ok_key) == 0
    # 不同 key 互不影响，处理中的拒绝计数保留
    assert g.breaker.rejection_count(key) == 2


def test_guard_allow_not_counted_as_rejection(tmp_path):
    g = Guard(breaker=Breaker(max_rejections=2, cooldown=60))
    action = Action(type=ActionType.READ, paths=[str(tmp_path / "a.txt")])
    for _ in range(4):
        r = g.execute(action, executor=lambda x: None)
        assert r.decision == Decision.ALLOW
    assert g.breaker.rejection_count(g._breaker_key(action)) == 0
    assert not g.breaker.is_open(g._breaker_key(action))


def test_guard_blocked_audit_keeps_trip_reason(tmp_path):
    action, roots = _out_of_roots_delete(tmp_path)
    log = tmp_path / "audit.jsonl"
    g = Guard(allowed_roots=roots, audit_log=str(log),
              breaker=Breaker(max_rejections=1, cooldown=60))
    r = g.execute(action, executor=None)
    assert r.decision == Decision.DENY
    assert r.audit_record["result"] == "blocked"
    assert "已熔断" in r.audit_record["reason"]
    assert "已熔断" in log.read_text(encoding="utf-8")

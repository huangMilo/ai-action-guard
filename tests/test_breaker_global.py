"""P2.5：全局拒绝窗口熔断。

P2 的单 key 计数拦得住"同一条动作重试"，拦不住 agent 换路径/换命令（=换一把新
key）后广撒网式重试。本文件覆盖 Breaker 全局滑动窗口与 Guard 全局熔断接入。
"""
import json
import time

import pytest

from ai_action_guard.breaker import Breaker
from ai_action_guard.guard import Guard
from ai_action_guard.models import Action, ActionType, Decision


def _out_of_roots_delete(tmp_path, name="target.txt"):
    """越界删除：allowed_roots 之外的绝对路径 → DENY（跨平台稳定）。"""
    root = tmp_path / "root"
    root.mkdir(exist_ok=True)
    return Action(type=ActionType.FILE_DELETE,
                  paths=[str(tmp_path / "outside" / name)]), [str(root)]


# ---------- Breaker 全局窗口 ----------

def test_global_trips_across_many_keys():
    trips = []
    b = Breaker(max_rejections=100, cooldown=60,
                global_max_rejections=4, global_window=300, global_cooldown=120,
                on_trip=lambda k, n: trips.append((k, n)))
    for i in range(3):
        b.record_rejection(f"key{i}")
    assert not b.is_global_open()
    assert b.global_rejection_count() == 3

    b.record_rejection("key3")
    assert b.is_global_open()
    assert trips == [(Breaker.GLOBAL_KEY, 4)]
    assert not b.is_open("key0")  # 单 key 均未达阈值


def test_global_window_prunes_stale_rejections():
    b = Breaker(max_rejections=100, global_max_rejections=3, global_window=0.05)
    b.record_rejection("a")
    b.record_rejection("b")
    time.sleep(0.06)
    assert b.global_rejection_count() == 0  # 滑出窗口不再计数
    b.record_rejection("c")
    b.record_rejection("d")
    assert not b.is_global_open()
    b.record_rejection("e")
    assert b.is_global_open()


def test_global_disabled_when_non_positive():
    b = Breaker(max_rejections=100, global_max_rejections=0)
    for i in range(20):
        b.record_rejection(f"k{i}")
    assert not b.is_global_open()
    assert b.global_rejection_count() == 0


def test_global_disabled_when_rejection_count_off():
    """max_rejections<=0 退回旧行为：单 key 与全局窗口一并关闭。"""
    b = Breaker(max_rejections=0, global_max_rejections=2)
    for i in range(10):
        b.record_rejection(f"k{i}")
    assert not b.is_global_open()
    assert b.global_rejection_count() == 0


def test_global_success_does_not_clear_window():
    b = Breaker(max_rejections=100, global_max_rejections=3)
    b.record_rejection("a")
    b.record_rejection("b")
    b.record_success("a")
    assert b.global_rejection_count() == 2  # 一次成功不洗白窗口
    b.record_rejection("c")
    assert b.is_global_open()


def test_global_cooldown_recovers_and_clears_window():
    b = Breaker(max_rejections=100, global_max_rejections=2, global_cooldown=0.05)
    b.record_rejection("a")
    b.record_rejection("b")
    assert b.is_global_open()
    time.sleep(0.06)
    assert not b.is_global_open()
    assert b.global_rejection_count() == 0  # 恢复后窗口清空，重新计数


def test_reset_clears_global():
    b = Breaker(max_rejections=100, global_max_rejections=2)
    b.record_rejection("a")
    b.record_rejection("b")
    assert b.is_global_open()
    b.reset()
    assert not b.is_global_open()
    assert b.global_rejection_count() == 0


def test_reset_single_key_keeps_global():
    """单 key reset 不清全局窗口：全局窗口与具体 key 无关。"""
    b = Breaker(max_rejections=100, global_max_rejections=2)
    b.record_rejection("a")
    b.record_rejection("b")
    assert b.is_global_open()
    b.reset("a")
    assert b.is_global_open()


# ---------- Guard 接入 ----------

def test_guard_global_trip_blocks_every_key(tmp_path):
    """不同 key 各拒一次，累计达阈值后连全新 key 的动作也被拦。"""
    g = Guard(breaker=Breaker(max_rejections=100, cooldown=60,
                              global_max_rejections=4, global_window=300,
                              global_cooldown=120))

    for i in range(4):
        action, roots = _out_of_roots_delete(tmp_path, f"t{i}.txt")
        g.allowed_roots = roots
        r = g.execute(action, executor=lambda x: pytest.fail("越界动作不得执行"))
        assert r.decision == Decision.DENY
    assert g.breaker.is_global_open()
    assert "已全局熔断" in r.reason  # 触发那一次即回显

    fresh, roots = _out_of_roots_delete(tmp_path, "never_tried.txt")
    g.allowed_roots = roots
    r2 = g.execute(fresh, executor=lambda x: pytest.fail("全局熔断期不得执行"))
    assert r2.decision == Decision.DENY
    assert "全局熔断中" in r2.reason


def test_guard_global_open_deny_not_counted(tmp_path):
    g = Guard(breaker=Breaker(max_rejections=100, global_max_rejections=2,
                              global_window=300, global_cooldown=60))
    action, roots = _out_of_roots_delete(tmp_path, "a.txt")
    g.allowed_roots = roots
    g.execute(action, executor=None)
    action2, _ = _out_of_roots_delete(tmp_path, "b.txt")
    g.execute(action2, executor=None)
    assert g.breaker.is_global_open()
    before = g.breaker.global_rejection_count()

    for i in range(5):
        extra, _ = _out_of_roots_delete(tmp_path, f"x{i}.txt")
        r = g.execute(extra, executor=None)
        assert "全局熔断中" in r.reason
    assert g.breaker.global_rejection_count() == before


def test_guard_global_takes_priority_over_single_key(tmp_path):
    """单 key 与全局同时被触发时，对外先显示全局熔断（停止信号更强）。"""
    g = Guard(breaker=Breaker(max_rejections=2, cooldown=60,
                              global_max_rejections=2, global_cooldown=60))
    action, roots = _out_of_roots_delete(tmp_path, "same.txt")
    g.allowed_roots = roots
    g.execute(action, executor=None)
    r = g.execute(action, executor=None)
    assert "已全局熔断" in r.reason  # 触发那一次即回显全局熔断
    assert g.breaker.is_open(g._breaker_key(action))
    assert g.breaker.is_global_open()

    r2 = g.execute(action, executor=None)
    assert "全局熔断中" in r2.reason  # 其后一律以全局停止信号对外


def test_guard_global_recovery_allows_again(tmp_path):
    """全局冷却结束后动作恢复正常执行。"""
    root = tmp_path / "root"
    root.mkdir()
    g = Guard(allowed_roots=[str(root)],
              breaker=Breaker(max_rejections=100, global_max_rejections=2,
                              global_window=300, global_cooldown=0.05))
    for name in ("a.txt", "b.txt"):
        bad, _ = _out_of_roots_delete(tmp_path, name)
        g.allowed_roots = [str(root)]
        g.execute(bad, executor=None)
    assert g.breaker.is_global_open()

    called = []
    good = Action(type=ActionType.CREATE, paths=[str(root / "new.txt")])
    r = g.execute(good, executor=lambda x: called.append(x))
    assert r.decision == Decision.DENY and "全局熔断中" in r.reason
    assert called == []

    time.sleep(0.06)
    r2 = g.execute(good, executor=lambda x: called.append(x))
    assert r2.decision == Decision.ALLOW
    assert len(called) == 1


def test_guard_audit_records_global_reason(tmp_path):
    log = tmp_path / "audit.jsonl"
    g = Guard(audit_log=str(log),
              breaker=Breaker(max_rejections=100, global_max_rejections=2,
                              global_cooldown=60))
    first, roots = _out_of_roots_delete(tmp_path, "a.txt")
    g.allowed_roots = roots
    g.execute(first, executor=None)
    second, _ = _out_of_roots_delete(tmp_path, "b.txt")
    g.execute(second, executor=None)
    assert g.breaker.is_global_open()

    blocked = [json.loads(line) for line in
               log.read_text(encoding="utf-8").splitlines() if line.strip()]
    blocked = [rec for rec in blocked if rec.get("result") == "blocked"]
    assert any("全局熔断" in rec.get("reason", "") for rec in blocked)

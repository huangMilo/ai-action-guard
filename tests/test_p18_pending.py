"""P18 测试：deferred 模式与待确认队列（PendingQueue）。

与 P16/P17（令牌库逻辑、令牌接线）不同，这里验证的是「不阻塞等人」这条新链路：

1. 默认关闭 / 非 deferred 模式下行为与 P18 前逐字一致（CONFIRM 仍阻塞）；
2. deferred 下 CONFIRM 变成 DEFER：不执行、不阻塞、**不计拒绝**（否则无人值守
   窗口会把自己的拒绝计数打满直接熔断）；
3. resolve 推进：默认不许非人工批准、批准后必须重跑 evaluate、high/strict
   动作不许跨请求批准；
4. 有界 + 有寿命 + 全局阻断清空。
"""
import json

import pytest

from ai_action_guard.confirm import CallbackConfirmHandler, ConfirmGate
from ai_action_guard.guard import Guard
from ai_action_guard.models import Action, ActionType, Decision, RiskLevel
from ai_action_guard.pending import PendingQueue
from ai_action_guard.token import TokenPolicy, TokenStore


# ---------------------------------------------------------------- 夹具

class FakeClock:
    def __init__(self, t: float = 1000.0):
        self.t = float(t)

    def __call__(self) -> float:
        return self.t

    def advance(self, dt: float) -> None:
        self.t += float(dt)


def counter_gate(human_source: bool = True):
    calls = []

    def _cb(desc, strict=False):
        calls.append(strict)
        return True

    return ConfirmGate(CallbackConfirmHandler(_cb, human_source=human_source)), calls


def blocking_gate():
    """一被问到就立刻答"否"：用来证明"确实走到了阻塞确认"。"""
    return ConfirmGate(CallbackConfirmHandler(lambda desc, strict=False: False))


def overwrite_action(tmp_path, name="a.txt", **meta):
    p = tmp_path / name
    p.write_text("x", encoding="utf-8")
    md = {"risk_hint": RiskLevel.MEDIUM}
    md.update(meta)
    return Action(agent="t", type=ActionType.FILE_OVERWRITE, paths=[str(p)],
                  metadata=md)


def deferred_policy(**kw):
    base = dict(enabled=True, mode="deferred")
    base.update(kw)
    return TokenPolicy(**base)


def make_guard(gate=None, clock=None, audit_log=None, policy=None,
               queue=None, **kw):
    clock = clock or FakeClock()
    policy = policy or deferred_policy()
    store = TokenStore(policy=policy, clock=clock)
    queue = queue if queue is not None else PendingQueue(max_size=4, ttl=900.0,
                                                         clock=clock)
    guard = Guard(confirm_gate=gate or blocking_gate(), audit_log=audit_log,
                  token_policy=policy, token_store=store, pending_queue=queue, **kw)
    return guard, store, clock, queue


def read_audit(path):
    with open(path, "r", encoding="utf-8") as fh:
        return [json.loads(ln) for ln in fh if ln.strip()]


def ran():
    box = {"n": 0}

    def _exec(action):
        box["n"] += 1
        return {"ok": True}

    return _exec, box


# ---------------------------------------------------------------- 默认关闭

class TestDefaultOff:
    def test_no_queue_without_policy(self, tmp_path):
        g = Guard(confirm_gate=blocking_gate())
        assert g.pending is None
        assert g.pending_snapshot() == []
        assert g.pending_stats() == {}

    def test_sync_mode_ignores_injected_queue(self, tmp_path):
        """mode 不是 deferred 时，即便注入了队列也不许悄悄改成挂起。"""
        clock = FakeClock()
        policy = TokenPolicy(enabled=True, mode="sync")
        guard, _, _, queue = make_guard(clock=clock, policy=policy)
        assert guard._deferred_active() is False
        res = guard.execute(overwrite_action(tmp_path), executor=None)
        assert res.decision == Decision.DENY  # 阻塞确认被拒
        assert queue.stats()["enqueued"] == 0

    def test_lease_mode_still_blocks(self, tmp_path):
        clock = FakeClock()
        policy = TokenPolicy(enabled=True, mode="lease")
        gate, calls = counter_gate()
        guard, _, _, _ = make_guard(gate=gate, clock=clock, policy=policy)
        res = guard.execute(overwrite_action(tmp_path), executor=None)
        assert res.decision == Decision.ALLOW
        assert calls == [False]          # 真问了人
        assert guard.pending_stats()["enqueued"] == 0


# ---------------------------------------------------------------- 挂起

class TestDefer:
    def test_confirm_becomes_defer(self, tmp_path):
        gate, calls = counter_gate()
        guard, _, _, queue = make_guard(gate=gate)
        exec_fn, box = ran()
        res = guard.execute(overwrite_action(tmp_path), executor=exec_fn)
        assert res.decision == Decision.DEFER
        assert res.executed is False
        assert box["n"] == 0            # 没执行
        assert calls == []              # 没阻塞等人
        assert "pending_id=" in res.reason
        assert queue.stats()["backlog"] == 1

    def test_defer_not_counted_as_rejection(self, tmp_path):
        """排队不是拒绝：反复挂起不许把 breaker 打满。"""
        guard, _, _, _ = make_guard()
        action = overwrite_action(tmp_path)
        for _ in range(6):
            assert guard.execute(action, executor=None).decision == Decision.DEFER
        key = guard._breaker_key(action)
        assert guard.breaker.rejection_count(key) == 0
        assert guard.breaker.is_open(key) is False
        assert guard.breaker.is_global_open() is False

    def test_defer_writes_pending_audit_row(self, tmp_path):
        log = tmp_path / "audit.jsonl"
        guard, _, _, _ = make_guard(audit_log=str(log))
        guard.execute(overwrite_action(tmp_path), executor=None)
        rows = read_audit(str(log))
        event_rows = [r for r in rows if r.get("event") == "pending_enqueued"]
        action_rows = [r for r in rows if not r.get("event")]
        assert len(event_rows) == 1
        assert event_rows[0]["result"] == "pending"
        assert len(action_rows) == 1
        row = action_rows[0]
        assert row["decision"] == "defer"
        assert row["result"] == "pending"
        assert row["pending_id"]

    def test_high_risk_not_deferred(self, tmp_path):
        """高危不入队：仍走当场同步确认。"""
        gate, calls = counter_gate()
        guard, _, _, queue = make_guard(gate=gate)
        res = guard.execute(overwrite_action(tmp_path, risk_hint=RiskLevel.HIGH),
                            executor=None)
        assert res.decision == Decision.ALLOW   # 同步确认里被批准
        assert calls == [False]
        assert queue.stats()["enqueued"] == 0


# ---------------------------------------------------------------- 推进

class TestResolve:
    def test_approve_executes(self, tmp_path):
        guard, _, _, queue = make_guard()
        exec_fn, box = ran()
        action = overwrite_action(tmp_path)
        res = guard.execute(action, executor=None)
        pid = queue.snapshot()[0]["pending_id"]

        out = guard.resolve(pid, approved=True, executor=exec_fn, human_source=True)
        assert out.decision == Decision.ALLOW
        assert out.executed is True
        assert box["n"] == 1
        assert queue.stats()["backlog"] == 0
        assert "已批准并恢复执行" in out.reason

    def test_resolve_requires_human_source(self, tmp_path):
        guard, _, _, queue = make_guard()
        exec_fn, box = ran()
        guard.execute(overwrite_action(tmp_path), executor=None)
        pid = queue.snapshot()[0]["pending_id"]

        out = guard.resolve(pid, approved=True, executor=exec_fn)  # human_source 默认 False
        assert out.decision == Decision.DENY
        assert "非人工来源不可批准" in out.reason
        assert box["n"] == 0
        assert queue.stats()["backlog"] == 1     # 项还在，等真人来

    def test_resolve_rejects(self, tmp_path):
        guard, _, _, queue = make_guard()
        guard.execute(overwrite_action(tmp_path), executor=None)
        pid = queue.snapshot()[0]["pending_id"]
        out = guard.resolve(pid, approved=False)
        assert out.decision == Decision.DENY
        assert out.executed is False
        assert queue.stats()["rejected"] == 1

    def test_approve_still_runs_evaluate(self, tmp_path):
        """核心安全断言：挂起期间规则变严，批准也不能穿越。"""
        other = tmp_path / "elsewhere"
        other.mkdir()
        guard, _, _, queue = make_guard()
        exec_fn, box = ran()
        guard.execute(overwrite_action(tmp_path), executor=None)
        pid = queue.snapshot()[0]["pending_id"]

        guard.allowed_roots = [str(other)]        # 挂起期间收紧允许根目录
        out = guard.resolve(pid, approved=True, executor=exec_fn, human_source=True)
        assert out.decision == Decision.DENY
        assert box["n"] == 0
        assert "越界" in out.reason

    def test_strict_action_not_cross_request_approvable(self, tmp_path):
        guard, _, _, queue = make_guard()
        exec_fn, box = ran()
        action = overwrite_action(tmp_path, require_second_confirm=True)
        guard.execute(action, executor=None)
        pid = queue.snapshot()[0]["pending_id"]

        out = guard.resolve(pid, approved=True, executor=exec_fn, human_source=True)
        assert out.decision == Decision.DENY
        assert "当场确认" in out.reason
        assert box["n"] == 0

    def test_unknown_pending_id(self, tmp_path):
        guard, _, _, _ = make_guard()
        out = guard.resolve("pd_deadbeef", approved=True, human_source=True)
        assert out.decision == Decision.DENY
        assert out.executed is False

    def test_expired_entry(self, tmp_path):
        clock = FakeClock()
        queue = PendingQueue(max_size=4, ttl=30.0, clock=clock)
        guard, _, _, _ = make_guard(clock=clock, queue=queue)
        guard.execute(overwrite_action(tmp_path), executor=None)
        pid = queue.snapshot()[0]["pending_id"]

        clock.advance(31.0)
        out = guard.resolve(pid, approved=True, human_source=True)
        assert out.decision == Decision.DENY
        assert "过期" in out.reason
        assert queue.stats()["expired"] == 1

    def test_resume_blocked_revokes_token(self, tmp_path):
        """批准后复检失败，那张 single 令牌不许留到 TTL 内免确认。"""
        other = tmp_path / "elsewhere"
        other.mkdir()
        guard, store, _, queue = make_guard()
        guard.execute(overwrite_action(tmp_path), executor=None)
        pid = queue.snapshot()[0]["pending_id"]
        guard.allowed_roots = [str(other)]

        guard.resolve(pid, approved=True, human_source=True)
        assert store.stats()["active"] == 0


# ---------------------------------------------------------------- 队列维护

class TestQueue:
    def test_max_size_drops_oldest(self, tmp_path):
        clock = FakeClock()
        queue = PendingQueue(max_size=2, ttl=900.0, clock=clock)
        guard, _, _, _ = make_guard(clock=clock, queue=queue)
        for i in range(3):
            guard.execute(overwrite_action(tmp_path, name=f"a{i}.txt"),
                          executor=None)
            clock.advance(1.0)
        st = queue.stats()
        assert st["backlog"] == 2
        assert st["enqueued"] == 3
        assert st["dropped"] == 1

    def test_close_clears_queue(self, tmp_path):
        guard, _, _, queue = make_guard()
        guard.execute(overwrite_action(tmp_path), executor=None)
        assert queue.stats()["backlog"] == 1
        guard.close()
        assert queue.stats()["backlog"] == 0
        assert queue.stats()["dropped"] == 1

    def test_killswitch_clears_queue(self, tmp_path):
        class KS:
            def __init__(self):
                self.tripped = False

            def is_tripped(self):
                return self.tripped

            def reason(self):
                return "test"

        ks = KS()
        guard, _, _, queue = make_guard(kill_switch=ks)
        guard.execute(overwrite_action(tmp_path), executor=None)
        assert queue.stats()["backlog"] == 1
        ks.tripped = True
        guard.execute(overwrite_action(tmp_path, name="b.txt"), executor=None)
        assert queue.stats()["backlog"] == 0

    def test_snapshot_shape(self, tmp_path):
        guard, _, _, queue = make_guard()
        guard.execute(overwrite_action(tmp_path), executor=None)
        snap = guard.pending_snapshot()
        assert len(snap) == 1
        assert set(snap[0]) == {"pending_id", "brief", "risk", "action_type",
                                "strict", "age"}
        assert snap[0]["risk"] == "medium"
        assert snap[0]["action_type"] == "file_overwrite"


# ---------------------------------------------------------------- 纯队列逻辑

class TestPendingQueueUnit:
    def test_ttl_zero_means_no_expiry(self):
        clock = FakeClock()
        q = PendingQueue(ttl=0.0, clock=clock)
        action = Action(agent="t", type=ActionType.OTHER, target="x")
        pid, _ = q.enqueue(action, None)
        clock.advance(10 ** 6)
        assert q.purge_expired() == 0
        entry, why = q.resolve(pid, approved=False, session_id="")
        assert entry is not None and why == ""

    def test_session_mismatch(self):
        q = PendingQueue(ttl=900.0, clock=FakeClock())
        action = Action(agent="t", type=ActionType.OTHER, target="x")
        pid, _ = q.enqueue(action, None, session_id="s1")
        entry, why = q.resolve(pid, approved=False, session_id="s2")
        assert entry is not None
        assert "不属于当前会话" in why
        assert q.stats()["backlog"] == 1

    def test_double_resolve(self):
        q = PendingQueue(ttl=900.0, clock=FakeClock())
        action = Action(agent="t", type=ActionType.OTHER, target="x")
        pid, _ = q.enqueue(action, None)
        assert q.resolve(pid, approved=False)[1] == ""
        entry, why = q.resolve(pid, approved=False)
        assert entry is None or "无效" in why or "未知" in why

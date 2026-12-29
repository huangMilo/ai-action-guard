"""P17 接入测试：令牌接管 CONFIRM、作用域归一、审计适配、吊销链路。

与 P16（纯令牌库逻辑）不同，这里全部走 ``Guard.execute``，验证的是"接线对不对"：
默认关闭时行为逐字不变、开启后一次批准覆盖同类动作、急停/全局熔断/会话关闭
都会把存量令牌作废、令牌事件进审计但不污染动作统计。
"""
import json

import pytest

from ai_action_guard.confirm import CallbackConfirmHandler, ConfirmGate
from ai_action_guard.guard import Guard
from ai_action_guard.models import Action, ActionType, Decision, RiskLevel
from ai_action_guard.token import TokenPolicy, TokenStore, scope_identity


# ---------------------------------------------------------------- 夹具

class FakeClock:
    def __init__(self, t: float = 1000.0):
        self.t = float(t)

    def __call__(self) -> float:
        return self.t

    def advance(self, dt: float) -> None:
        self.t += float(dt)


def counter_gate(human_source: bool = True):
    """返回 (gate, 计数器)。计数器记录被问了几次。"""
    calls = []

    def _cb(desc, strict=False):
        calls.append(strict)
        return True

    return ConfirmGate(CallbackConfirmHandler(_cb, human_source=human_source)), calls


def deny_gate():
    return ConfirmGate(CallbackConfirmHandler(lambda desc, strict=False: False))


def overwrite_action(tmp_path, name="a.txt", risk=RiskLevel.MEDIUM):
    p = tmp_path / name
    p.write_text("x", encoding="utf-8")
    return Action(agent="t", type=ActionType.FILE_OVERWRITE, paths=[str(p)],
                  metadata={"risk_hint": risk})


def enabled_policy(**kw):
    base = dict(enabled=True, mode="lease")
    base.update(kw)
    return TokenPolicy(**base)


def make_guard(gate, clock=None, audit_log=None, **kw):
    """带令牌库的 Guard；clock 注入后过期场景不依赖 sleep。"""
    policy = kw.pop("token_policy", enabled_policy())
    clock = clock or FakeClock()
    store = TokenStore(policy=policy, clock=clock)
    return Guard(confirm_gate=gate, audit_log=audit_log, token_policy=policy,
                 token_store=store, **kw), store, clock


def read_audit(path):
    with open(path, "r", encoding="utf-8") as fh:
        return [json.loads(ln) for ln in fh if ln.strip()]


# ---------------------------------------------------------------- S1：默认关闭

class TestDefaultOff:
    def test_no_store_by_default(self):
        g = Guard()
        assert g.token_store is None

    def test_policy_disabled_leaves_reason_clean(self, tmp_path):
        """策略关闭：既无令牌字样，也无令牌库动作。"""
        gate, calls = counter_gate(human_source=True)
        g = Guard(confirm_gate=gate, token_policy=TokenPolicy(enabled=False))
        res = g.execute(overwrite_action(tmp_path), executor=lambda a: None)
        assert res.executed is True
        assert "令牌" not in res.reason
        assert g.token_store.stats()["issued"] == 0

    def test_policy_disabled_never_consults_store(self, tmp_path):
        """策略关闭时不消费：否则关闭开关只是"不签发、但仍认可旧令牌"。"""
        g = Guard(confirm_gate=deny_gate())
        a = overwrite_action(tmp_path)
        # 手工塞一张本可命中的令牌，策略关闭时它不该起作用
        g.token_store = TokenStore(policy=TokenPolicy(enabled=False))
        res = g.execute(a, executor=lambda x: None)
        assert res.executed is False
        assert g.token_store.stats()["consumed"] == 0

    def test_default_reason_identical_to_pre_p17(self, tmp_path):
        """开启开关前，批准文案必须与 P16 前逐字一致。"""
        g = Guard(confirm_gate=counter_gate()[0])
        res = g.execute(overwrite_action(tmp_path), executor=lambda x: None)
        assert res.reason.endswith("；人工确认已批准")


# ---------------------------------------------------------------- S3：令牌接管

class TestTokenTakeover:
    def test_issue_on_approval_and_no_whitelist(self, tmp_path):
        """接管生效：批准后签发令牌，且**不**登记会话白名单。"""
        gate, _ = counter_gate(human_source=True)
        g, store, _clock = make_guard(gate, auto_allow_medium=True)
        a = overwrite_action(tmp_path)

        res = g.execute(a, executor=lambda x: None)
        assert res.executed is True
        assert "已签发" in res.reason
        assert "租约令牌" in res.reason
        # 关键：不再登记白名单，否则 evaluate 第 4 步直接 ALLOW，令牌永远不消费
        assert g.allowlist.approved_count() == 0
        assert store.stats()["issued"] == 1

    def test_second_same_action_skips_human(self, tmp_path):
        """同类动作第二次不再问人：门禁换成必拒也照样放行。"""
        gate, calls = counter_gate(human_source=True)
        g, store, _clock = make_guard(gate, auto_allow_medium=True)
        a = overwrite_action(tmp_path)
        g.execute(a, executor=lambda x: None)
        assert len(calls) == 1

        g.gate = deny_gate()   # 若还走确认，这一次必被拒
        res = g.execute(overwrite_action(tmp_path), executor=lambda x: None)
        assert res.executed is True
        assert "令牌命中" in res.reason
        assert store.stats()["consumed"] == 1

    def test_non_human_source_still_uses_whitelist(self, tmp_path):
        """脚本回调不是真人来源：不得签发令牌，退回白名单（旧行为）。"""
        gate, _ = counter_gate(human_source=False)
        g, store, _clock = make_guard(gate, auto_allow_medium=True)
        res = g.execute(overwrite_action(tmp_path), executor=lambda x: None)
        assert res.executed is True
        assert "令牌未签发" in res.reason
        assert store.stats()["issued"] == 0
        assert g.allowlist.approved_count() == 1

    def test_high_risk_never_gets_token(self, tmp_path):
        """HIGH 走人工确认但不签发令牌（risk_cap 硬锁 MEDIUM）。"""
        gate, _ = counter_gate(human_source=True)
        g, store, _clock = make_guard(gate, auto_allow_medium=True)
        a = overwrite_action(tmp_path, risk=RiskLevel.HIGH)
        # HIGH 默认不询人，直接 DENY；用规则放开才走到确认
        g.allowlist = type(g.allowlist)(rules=[("risk", "high")])
        g.execute(a, executor=lambda x: None)
        assert store.stats()["issued"] == 0

    def test_single_mode_exhausts_after_one_use(self, tmp_path):
        gate, _ = counter_gate(human_source=True)
        g, store, _clock = make_guard(gate, auto_allow_medium=True,
                                      token_policy=enabled_policy(mode="single"))
        g.token_mode = "single"
        a = overwrite_action(tmp_path)
        g.execute(a, executor=lambda x: None)
        g.execute(overwrite_action(tmp_path), executor=lambda x: None)
        # 第三遍令牌已耗尽，必须重新问人
        g.gate = deny_gate()
        before = store.stats()["consumed"]
        res = g.execute(overwrite_action(tmp_path), executor=lambda x: None)
        assert res.executed is False
        assert store.stats()["consumed"] == before   # 没命中，不计消费

    def test_expired_token_falls_back_to_confirm(self, tmp_path):
        gate, _ = counter_gate(human_source=True)
        g, store, clock = make_guard(gate, auto_allow_medium=True)
        g.execute(overwrite_action(tmp_path), executor=lambda x: None)
        clock.advance(301.0)   # 越过 lease TTL
        g.gate = deny_gate()
        res = g.execute(overwrite_action(tmp_path), executor=lambda x: None)
        assert res.executed is False

    def test_wildcard_action_gets_no_token(self, tmp_path):
        """通配目标不可令牌化：动作不签发、也不进白名单。"""
        gate, _ = counter_gate(human_source=True)
        g, store, _clock = make_guard(gate, auto_allow_medium=True)
        for i in range(3):
            (tmp_path / f"f{i}.txt").write_text("x", encoding="utf-8")
        a = Action(agent="t", type=ActionType.FILE_OVERWRITE,
                   paths=[str(tmp_path / "*.txt")])
        g.execute(a, executor=lambda x: None)
        assert store.stats()["issued"] == 0
        assert g.allowlist.approved_count() == 0


# ---------------------------------------------------------------- S4：吊销链路

class TestRevocation:
    def test_close_revokes_and_blocks_issue(self, tmp_path):
        gate, _ = counter_gate(human_source=True)
        g, store, _clock = make_guard(gate, auto_allow_medium=True)
        g.execute(overwrite_action(tmp_path), executor=lambda x: None)
        assert store.stats()["issued"] == 1

        g.close()
        assert store.stats()["revoked"] >= 1
        g.gate = deny_gate()
        res = g.execute(overwrite_action(tmp_path), executor=lambda x: None)
        assert res.executed is False   # 令牌已废，回到人工确认并被拒

    def test_close_is_idempotent(self):
        g, _store, _clock = make_guard(counter_gate()[0])
        g.close()
        g.close()

    def test_closed_guard_does_not_issue(self, tmp_path):
        gate, _ = counter_gate(human_source=True)
        g, store, _clock = make_guard(gate, auto_allow_medium=True)
        g.close()
        res = g.execute(overwrite_action(tmp_path), executor=lambda x: None)
        assert "会话已关闭" in res.reason
        assert store.stats()["issued"] == 0

    def test_killswitch_revokes_existing_tokens(self, tmp_path):
        gate, _ = counter_gate(human_source=True)
        g, store, _clock = make_guard(gate, auto_allow_medium=True)
        g.execute(overwrite_action(tmp_path), executor=lambda x: None)

        g.kill_switch = _FakeKillSwitch(tripped=True)
        g.execute(overwrite_action(tmp_path), executor=lambda x: None)
        assert store.stats()["revoked"] >= 1
        assert store.stats()["active"] == 0

    def test_global_breaker_revokes_existing_tokens(self, tmp_path):
        gate, _ = counter_gate(human_source=True)
        g, store, _clock = make_guard(gate, auto_allow_medium=True)
        a = overwrite_action(tmp_path)
        g.execute(a, executor=lambda x: None)

        # 触发全局熔断：连续失败达到 global_max_rejections
        for _ in range(25):
            g.breaker.record_rejection("some-key")
        assert g.breaker.is_global_open() is True
        g.execute(overwrite_action(tmp_path), executor=lambda x: None)
        assert store.stats()["revoked"] >= 1


class _FakeKillSwitch:
    def __init__(self, tripped: bool = False):
        self.tripped = tripped

    def is_tripped(self) -> bool:
        return self.tripped

    def reason(self) -> str:
        return "测试急停"


# ---------------------------------------------------------------- S2：SHELL 作用域

class TestShellScope:
    def test_timestamp_no_longer_drifts_scope(self):
        a = Action(type=ActionType.SHELL, command="echo 1700000000 > out.txt")
        b = Action(type=ActionType.SHELL, command="echo 1700000123 > out.txt")
        assert scope_identity(a) == scope_identity(b)
        assert scope_identity(a).startswith("shell:norm:")

    def test_whitespace_no_longer_drifts_scope(self):
        a = Action(type=ActionType.SHELL, command="del  /q   a.txt")
        b = Action(type=ActionType.SHELL, command="del /q a.txt")
        assert scope_identity(a) == scope_identity(b)

    def test_shell_with_paths_keeps_path_constraint(self, tmp_path):
        """带 paths 的 SHELL 仍以路径摘要为约束，不被命令归一化放宽。"""
        a = Action(type=ActionType.SHELL, command="cp 1 2",
                   paths=[str(tmp_path / "a.txt")])
        b = Action(type=ActionType.SHELL, command="cp 1 2",
                   paths=[str(tmp_path / "b.txt")])
        assert scope_identity(a) != scope_identity(b)
        assert scope_identity(a).startswith("shell:")


# ---------------------------------------------------------------- B4：审计适配

class TestAuditAdapter:
    def test_token_events_are_tagged_and_stat_ready(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        gate, _ = counter_gate(human_source=True)
        g, store, _clock = make_guard(gate, auto_allow_medium=True,
                                      audit_log=str(audit))
        g.execute(overwrite_action(tmp_path), executor=lambda x: None)

        rows = read_audit(audit)
        token_rows = [r for r in rows if r.get("event")]
        assert [r["event"] for r in token_rows] == ["token_issued"]
        ev = token_rows[0]
        # 统计脚本按这些键分桶：一个都不能缺，且不能是 None
        for key in ("agent", "action_type", "target", "risk",
                    "decision", "result", "reason", "token_id"):
            assert ev.get(key) not in (None, ""), key
        assert ev["risk"] == RiskLevel.MEDIUM.value
        assert ev["result"] == "token"

    def test_action_row_records_token_id(self, tmp_path):
        audit = tmp_path / "audit.jsonl"
        gate, _ = counter_gate(human_source=True)
        g, store, _clock = make_guard(gate, auto_allow_medium=True,
                                      audit_log=str(audit))
        a = overwrite_action(tmp_path)
        g.execute(a, executor=lambda x: None)
        g.execute(overwrite_action(tmp_path), executor=lambda x: None)
        rows = read_audit(audit)
        action_rows = [r for r in rows if not r.get("event")]
        assert action_rows, "动作审计行不应为空"
        assert any(r.get("token_id") for r in action_rows)

    def test_external_store_callback_not_clobbered(self, tmp_path):
        """外部传入的 store 的 on_event 必须保留（链式，不覆盖）。"""
        seen = []
        store = TokenStore(policy=enabled_policy(), clock=FakeClock(),
                           on_event=seen.append)
        gate, _ = counter_gate(human_source=True)
        g = Guard(confirm_gate=gate, auto_allow_medium=True, token_store=store)
        g.execute(overwrite_action(tmp_path), executor=lambda x: None)
        assert [e["event"] for e in seen] == ["token_issued"]

    def test_action_row_records_confirm_source(self, tmp_path):
        """审计必须能区分人工批准与令牌复用，否则 token_hit_ratio 算不出来。"""
        audit = tmp_path / "audit.jsonl"
        gate, _ = counter_gate(human_source=True)
        g, store, _clock = make_guard(gate, auto_allow_medium=True,
                                      audit_log=str(audit))
        g.execute(overwrite_action(tmp_path), executor=lambda x: None)   # 人工批准
        g.execute(overwrite_action(tmp_path), executor=lambda x: None)   # 令牌复用
        rows = [r for r in read_audit(audit) if not r.get("event")]
        assert [r.get("confirm_source") for r in rows] == ["human", "token"]

    def test_low_risk_row_marked_auto(self, tmp_path):
        """低风险直接放行记 auto，不混进 token_hit_ratio 的分母。"""
        audit = tmp_path / "audit.jsonl"
        gate, _ = counter_gate(human_source=True)
        g, store, _clock = make_guard(gate, auto_allow_medium=True,
                                      audit_log=str(audit))
        g.execute(overwrite_action(tmp_path, risk=RiskLevel.LOW),
                  executor=lambda x: None)
        rows = [r for r in read_audit(audit) if not r.get("event")]
        assert rows and rows[0].get("confirm_source") == "auto"

    def test_denied_row_has_no_confirm_source(self, tmp_path):
        """被拒的动作没有放行来源，字段应为空（统计侧靠 decision 过滤）。"""
        audit = tmp_path / "audit.jsonl"
        gate = deny_gate()
        g, store, _clock = make_guard(gate, audit_log=str(audit))
        g.execute(overwrite_action(tmp_path), executor=lambda x: None)
        rows = [r for r in read_audit(audit) if not r.get("event")]
        blocked = [r for r in rows if r.get("result") == "blocked"]
        assert blocked and not blocked[0].get("confirm_source")

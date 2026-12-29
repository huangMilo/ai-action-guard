"""P16 令牌库测试：签发资格、消费校验、漂移、速率、吊销。

全部为纯逻辑单测，不触碰 Guard / confirm.py / 磁盘副作用。时间由 FakeClock
注入，过期场景不依赖 sleep。
"""
import pytest

from ai_action_guard.models import (Action, ActionType, Decision,
                                    GuardDecision, RiskLevel)
from ai_action_guard.token import (TOKEN_FORBIDDEN_FLAGS, ConfirmToken,
                                   TokenPolicy, TokenStore, geometry_snapshot,
                                   gui_drift_ok, normalize_command,
                                   scope_identity, target_fingerprint,
                                   token_eligible)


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


def file_action(protocol_path="C:/tmp/a.txt", command="", **meta):
    return Action(type=ActionType.FILE_OVERWRITE, paths=[protocol_path],
                  command=command, metadata=meta)


# ---------------------------------------------------------------- 归一化

class TestNormalize:
    def test_whitespace_collapsed(self):
        assert normalize_command("  del   /q\t/a  ") == "del /q /a"

    def test_epoch_timestamp_normalized(self):
        assert normalize_command("echo 1700000000") == "echo <ts>"
        assert normalize_command("echo 1700000000123") == "echo <ts>"

    def test_iso_timestamp_normalized(self):
        assert normalize_command("log 2026-12-29 10:00:00") == "log <ts>"

    def test_different_commands_not_merged(self):
        """最小归一：不同命令绝不归一成同一作用域，否则就是提权。"""
        assert normalize_command("del /q a") != normalize_command("del /q b")


# ---------------------------------------------------------------- 作用域与指纹

class TestScopeAndFingerprint:
    def test_gui_scope_requires_op_or_name(self):
        assert scope_identity(gui_action(op="", name="")) == ""

    def test_gui_scope_includes_exe_when_present(self):
        a = gui_action(ui_exe="notepad.exe")
        b = gui_action()
        assert scope_identity(a) != scope_identity(b)
        assert "exe:notepad.exe" in scope_identity(a)

    def test_gui_scope_stable_across_runtime_id(self):
        a = gui_action(ui_runtime_id="r1")
        b = gui_action(ui_runtime_id="r2")
        assert scope_identity(a) == scope_identity(b)

    def test_gui_scope_differs_by_pid_and_name(self):
        base = scope_identity(gui_action())
        assert base != scope_identity(gui_action(pid=9999))
        assert base != scope_identity(gui_action(name="取消"))

    def test_shell_scope_stable_across_timestamps(self):
        a = Action(type=ActionType.SHELL, command="echo 1700000000",
                   paths=["C:/x.log"])
        b = Action(type=ActionType.SHELL, command="echo 1700000999",
                   paths=["C:/x.log"])
        assert scope_identity(a) == scope_identity(b)

    def test_identity_empty_action_has_no_scope(self):
        assert scope_identity(Action(type=ActionType.OTHER)) == ""

    def test_fingerprint_path_order_irrelevant(self):
        a = Action(type=ActionType.FILE_DELETE,
                   paths=["C:/b.txt", "C:/a.txt"])
        b = Action(type=ActionType.FILE_DELETE,
                   paths=["C:/a.txt", "C:/b.txt"])
        assert target_fingerprint(a) == target_fingerprint(b)

    def test_fingerprint_differs_by_paths(self):
        assert (target_fingerprint(file_action("C:/a.txt"))
                != target_fingerprint(file_action("C:/b.txt")))

    def test_fingerprint_empty_for_bare_gui(self):
        assert target_fingerprint(gui_action()) == ""

    def test_geometry_snapshot_only_for_gui(self):
        snap = geometry_snapshot(gui_action())
        assert snap["ui_pid"] == 1234
        assert snap["ui_rect_ltbr"] == [0, 0, 100, 30]
        assert geometry_snapshot(file_action()) == {}


# ---------------------------------------------------------------- 漂移

class TestGuiDrift:
    def test_empty_expected_passes(self):
        assert gui_drift_ok(gui_action(), {}) is True

    def test_pid_change_rejected(self):
        expected = {"ui_pid": 1234}
        assert gui_drift_ok(gui_action(pid=9999), expected) is False

    def test_rect_within_tolerance_passes(self):
        expected = {"ui_rect_ltbr": [0, 0, 100, 30]}
        assert gui_drift_ok(gui_action(rect=(10, 5, 108, 35)), expected,
                            tolerance_px=24) is True

    def test_rect_beyond_tolerance_rejected(self):
        expected = {"ui_rect_ltbr": [0, 0, 100, 30]}
        assert gui_drift_ok(gui_action(rect=(0, 0, 100, 200)), expected,
                            tolerance_px=24) is False

    def test_tolerance_boundary(self):
        expected = {"ui_rect_ltbr": [0, 0, 100, 30]}
        assert gui_drift_ok(gui_action(rect=(0, 0, 100, 54)), expected, 24) is True
        assert gui_drift_ok(gui_action(rect=(0, 0, 100, 55)), expected, 24) is False


# ---------------------------------------------------------------- 资格

class TestEligibility:
    def test_high_never_eligible(self):
        ok, why = token_eligible(gui_action(), dec(RiskLevel.HIGH))
        assert ok is False and "HIGH" in why

    @pytest.mark.parametrize("flag", TOKEN_FORBIDDEN_FLAGS)
    def test_forbidden_flags_block_issue(self, flag):
        store, _, _ = mk_store()
        action = gui_action(**{flag: True})
        assert store.issue(action, dec(), human_source=True) is None
        assert flag in store.last_issue_error

    def test_wildcard_blocks_issue(self):
        store, _, _ = mk_store()
        d = dec(wildcard_count=12)
        assert store.issue(gui_action(), d, human_source=True) is None
        assert "通配" in store.last_issue_error

    def test_disabled_policy_blocks_issue(self):
        store = TokenStore(TokenPolicy(enabled=False), clock=FakeClock())
        assert store.issue(gui_action(), dec(), human_source=True) is None
        assert store.last_issue_error == "令牌策略未启用"

    def test_non_human_source_cannot_issue(self):
        store, _, _ = mk_store()
        assert store.issue(gui_action(), dec(), human_source=False) is None
        assert "非人工来源" in store.last_issue_error

    def test_no_identity_blocks_issue(self):
        store, _, _ = mk_store()
        assert store.issue(Action(type=ActionType.OTHER), dec(),
                           human_source=True) is None

    def test_low_risk_eligible(self):
        ok, _ = token_eligible(gui_action(), dec(RiskLevel.LOW))
        assert ok is True

    def test_policy_disabled_helper(self):
        assert TokenPolicy.disabled().enabled is False


# ---------------------------------------------------------------- 签发

class TestIssue:
    def test_single_token_shape(self):
        store, clock, events = mk_store()
        tok = store.issue(gui_action(), dec(), mode="single", session_id="s1",
                          issuer="cli", human_source=True)
        assert isinstance(tok, ConfirmToken)
        assert tok.token_id.startswith("ct_")
        assert len(tok.token_id) == 19
        assert tok.mode == "single"
        assert tok.max_uses == 1
        assert tok.risk_cap == RiskLevel.MEDIUM
        assert tok.human_source is True
        assert tok.session_id == "s1"
        assert tok.expires_at == pytest.approx(clock() + 60.0)
        assert tok.alive(clock()) is True
        assert events[0]["event"] == "token_issued"
        assert store.stats()["issued"] == 1

    def test_lease_token_uses_policy_ttl_and_cap(self):
        store, clock, _ = mk_store(token_ttl=300.0, token_max_uses=5)
        tok = store.issue(gui_action(), dec(), mode="lease",
                          human_source=True)
        assert tok.max_uses == 5
        assert tok.expires_at == pytest.approx(clock() + 300.0)

    def test_token_ids_unique(self):
        store, _, _ = mk_store()
        ids = {store.issue(gui_action(name=f"b{i}"), dec(),
                           human_source=True).token_id for i in range(5)}
        assert len(ids) == 5

    def test_store_cap_evicts_oldest(self):
        store, _, events = mk_store(token_store_max=2)
        for i in range(3):
            store.issue(gui_action(name=f"btn{i}"), dec(), mode="lease",
                        human_source=True)
        assert len(store) == 2
        assert any(e["event"] == "token_revoked" and e.get("reason") == "evicted"
                   for e in events)


# ---------------------------------------------------------------- 消费

class TestConsume:
    def test_single_mode_consumed_once(self):
        store, _, _ = mk_store()
        tok = store.issue(gui_action(), dec(), mode="single",
                          human_source=True)
        ok, tid, _ = store.consume(gui_action(), RiskLevel.MEDIUM)
        assert ok is True and tid == tok.token_id
        assert tok.uses == 1 and tok.revoked is True
        assert tok.revoke_reason == "consumed"
        ok2, _, _ = store.consume(gui_action(), RiskLevel.MEDIUM)
        assert ok2 is False

    def test_lease_exhausts_at_max_uses(self):
        store, _, _ = mk_store(token_max_uses=3)
        tok = store.issue(gui_action(), dec(), mode="lease",
                          human_source=True)
        for _ in range(3):
            assert store.consume(gui_action(), RiskLevel.MEDIUM)[0] is True
        assert tok.revoked is True and tok.revoke_reason == "exhausted"
        assert store.consume(gui_action(), RiskLevel.MEDIUM)[0] is False

    def test_expired_token_lazily_revoked(self):
        store, clock, events = mk_store()
        tok = store.issue(gui_action(), dec(), mode="lease", human_source=True)
        clock.advance(301.0)
        ok, _, _ = store.consume(gui_action(), RiskLevel.MEDIUM)
        assert ok is False
        assert tok.revoked is True and tok.revoke_reason == "expired"
        assert any(e["event"] == "token_revoked" and e["reason"] == "expired"
                   for e in events)

    def test_scope_mismatch_rejected(self):
        store, _, _ = mk_store()
        store.issue(gui_action(name="确定"), dec(), mode="lease",
                    human_source=True)
        ok, _, why = store.consume(gui_action(name="取消"), RiskLevel.MEDIUM)
        assert ok is False and "无同作用域" in why

    def test_fingerprint_mismatch_rejected(self):
        """作用域相同（同一 GUI 控件）但目标变了 → 不得蹭批准。"""
        store, _, _ = mk_store()
        store.issue(gui_action(), dec(), mode="lease", human_source=True)
        altered = gui_action()
        altered.paths = ["C:/tmp/secret.txt"]
        ok, _, why = store.consume(altered, RiskLevel.MEDIUM)
        assert ok is False and "指纹" in why

    def test_cross_session_rejected(self):
        store, _, _ = mk_store()
        store.issue(gui_action(), dec(), mode="lease", session_id="s1",
                    human_source=True)
        ok, _, _ = store.consume(gui_action(), RiskLevel.MEDIUM, session_id="s2")
        assert ok is False

    def test_drift_rectangle_rejected(self):
        store, _, _ = mk_store()
        store.issue(gui_action(rect=(0, 0, 100, 30)), dec(), mode="lease",
                    human_source=True)
        ok, _, _ = store.consume(gui_action(rect=(0, 0, 100, 300)),
                                 RiskLevel.MEDIUM)
        assert ok is False

    def test_drift_rectangle_within_tolerance_ok(self):
        store, _, _ = mk_store()
        store.issue(gui_action(rect=(0, 0, 100, 30)), dec(), mode="lease",
                    human_source=True)
        ok, _, _ = store.consume(gui_action(rect=(4, 2, 104, 34)),
                                 RiskLevel.MEDIUM)
        assert ok is True

    def test_drift_pid_pinned_in_geometry_rejected(self):
        """模拟签发后界面换了承载体：几何里 pid 与当前 pid 不符。"""
        store, _, _ = mk_store()
        tok = store.issue(gui_action(pid=1234), dec(), mode="lease",
                          human_source=True)
        tok.geometry["ui_pid"] = 5678
        ok, _, _ = store.consume(gui_action(pid=1234), RiskLevel.MEDIUM)
        assert ok is False

    def test_explicit_drift_override_respected(self):
        store, _, _ = mk_store()
        store.issue(gui_action(), dec(), mode="lease", human_source=True)
        ok, _, _ = store.consume(gui_action(), RiskLevel.MEDIUM, drift_ok=False)
        assert ok is False

    def test_no_token_returns_false(self):
        store, _, _ = mk_store()
        ok, tid, why = store.consume(gui_action(), RiskLevel.MEDIUM)
        assert ok is False and tid == "" and "无同作用域" in why


# ---------------------------------------------------------------- 硬闸

class TestHardGates:
    def test_high_never_consumes_and_keeps_counter(self):
        store, _, _ = mk_store()
        tok = store.issue(gui_action(), dec(), mode="lease", human_source=True)
        ok, _, why = store.consume(gui_action(), RiskLevel.HIGH)
        assert ok is False and "HIGH" in why
        assert tok.uses == 0 and tok.revoked is False

    def test_high_via_decision_upgrades_risk(self):
        store, _, _ = mk_store()
        tok = store.issue(gui_action(), dec(), mode="lease", human_source=True)
        ok, _, _ = store.consume(gui_action(), RiskLevel.LOW,
                                 decision=dec(RiskLevel.HIGH))
        assert ok is False and tok.uses == 0

    def test_decision_wildcard_reevaluated(self):
        store, _, _ = mk_store()
        store.issue(gui_action(), dec(), mode="lease", human_source=True)
        ok, _, _ = store.consume(gui_action(), RiskLevel.MEDIUM,
                                 decision=dec(wildcard_count=5))
        assert ok is False

    def test_killswitch_blocks_without_consuming(self):
        store, _, _ = mk_store()
        tok = store.issue(gui_action(), dec(), mode="lease", human_source=True)
        ok, _, why = store.consume(gui_action(), RiskLevel.MEDIUM,
                                   killswitch_active=True)
        assert ok is False and "killswitch" in why
        assert tok.uses == 0

    def test_global_breaker_blocks_without_consuming(self):
        store, _, _ = mk_store()
        tok = store.issue(gui_action(), dec(), mode="lease", human_source=True)
        ok, _, why = store.consume(gui_action(), RiskLevel.MEDIUM,
                                   global_breaker_open=True)
        assert ok is False and "熔断" in why
        assert tok.uses == 0

    def test_revoke_all_invalidates_everything(self):
        store, _, _ = mk_store()
        store.issue(gui_action(name="a"), dec(), mode="lease", human_source=True)
        store.issue(gui_action(name="b"), dec(), mode="lease", human_source=True)
        assert store.revoke_all("killswitch") == 2
        assert store.active_count() == 0
        assert store.consume(gui_action(name="a"), RiskLevel.MEDIUM)[0] is False


# ---------------------------------------------------------------- 速率

class TestConsumeRate:
    def test_window_threshold_revokes_all(self):
        store, _, _ = mk_store(consume_window_max=3, token_max_uses=20)
        tok = store.issue(gui_action(), dec(), mode="lease", human_source=True)
        assert store.consume(gui_action(), RiskLevel.MEDIUM)[0] is True
        assert store.consume(gui_action(), RiskLevel.MEDIUM)[0] is True
        assert store.consume(gui_action(), RiskLevel.MEDIUM)[0] is True
        # 达阈值当次放行，但立即全量吊销
        assert tok.revoked is True
        assert tok.revoke_reason == "consume_rate_exceeded"
        assert store.consume(gui_action(), RiskLevel.MEDIUM)[0] is False

    def test_window_slides(self):
        store, clock, _ = mk_store(consume_window=100.0, consume_window_max=2,
                                   token_max_uses=20)
        store.issue(gui_action(), dec(), mode="lease", human_source=True)
        store.consume(gui_action(), RiskLevel.MEDIUM)
        clock.advance(101.0)
        assert store.consume_rate_count() == 0


# ---------------------------------------------------------------- 吊销与统计

class TestRevokeAndStats:
    def test_revoke_idempotent(self):
        store, _, _ = mk_store()
        tok = store.issue(gui_action(), dec(), mode="lease", human_source=True)
        assert store.revoke(tok.token_id, "manual") is True
        assert store.revoke(tok.token_id, "manual") is False
        assert store.get(tok.token_id).revoke_reason == "manual"

    def test_revoke_unknown_token(self):
        store, _, _ = mk_store()
        assert store.revoke("ct_does_not_exist") is False

    def test_active_tokens_excludes_expired(self):
        store, clock, _ = mk_store()
        store.issue(gui_action(name="a"), dec(), mode="lease", human_source=True)
        clock.advance(301.0)
        assert store.active_tokens() == []
        assert store.active_count() == 0

    def test_event_sequence(self):
        store, _, events = mk_store()
        store.issue(gui_action(), dec(), mode="single", human_source=True)
        store.consume(gui_action(), RiskLevel.MEDIUM)
        names = [e["event"] for e in events]
        assert names == ["token_issued", "token_consumed", "token_revoked"]

    def test_stats_counters(self):
        store, _, _ = mk_store()
        store.issue(gui_action(name="a"), dec(), mode="single",
                    human_source=True)
        store.consume(gui_action(name="a"), RiskLevel.MEDIUM)
        store.consume(gui_action(name="a"), RiskLevel.MEDIUM)
        s = store.stats()
        assert s["issued"] == 1
        assert s["consumed"] == 1
        assert s["hits"] == 1
        assert s["misses"] == 1
        assert s["active"] == 0

    def test_no_event_callback_is_safe(self):
        store = TokenStore(TokenPolicy(enabled=True), clock=FakeClock())
        store.issue(gui_action(), dec(), human_source=True)
        assert store.stats()["issued"] == 1

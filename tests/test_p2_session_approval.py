"""第 2 项裁定测试：无人值守场景下「一次批准、本会话有效」的中危白名单。

覆盖三层：
1. action_identity：动作身份键的稳定性与粒度（不得过宽、不得过窄）；
2. SessionAllowlist：manual / approved 两类来源的登记与匹配语义；
3. Guard 集成：开关默认关闭、批准后登记、HIGH 隔离、豁免清单、上限。
"""
import pytest

from ai_action_guard.confirm import (HIGH_ORIGINS, ORIGIN_APPROVED,
                                     ORIGIN_MANUAL, CallbackConfirmHandler,
                                     ConfirmGate, SessionAllowlist)
from ai_action_guard.guard import Guard, action_identity
from ai_action_guard.models import Action, ActionType, Decision, RiskLevel


# ---------- 构造辅助 ----------

def gui_action(op="setvalue", name="输入框", pid=100, ctype="Edit",
               risk=RiskLevel.MEDIUM, **meta_extra):
    meta = {
        "risk_hint": risk,
        "op": op,
        "ui_name": name,
        "ui_pid": pid,
        "ui_control_type": ctype,
    }
    meta.update(meta_extra)
    return Action(agent="test", type=ActionType.GUI,
                  target=f"{op} {name}", metadata=meta)


def always_approve(human_source=False):
    return ConfirmGate(CallbackConfirmHandler(lambda desc: True,
                                              human_source=human_source))


def always_deny():
    return ConfirmGate(CallbackConfirmHandler(lambda desc: False))


# ---------- action_identity ----------

def test_identity_gui_full_fields():
    a = gui_action(op="setvalue", name="输入框", pid=4321, ctype="Edit")
    assert action_identity(a) == "gui:4321:Edit:setvalue:输入框"


def test_identity_gui_normalizes_op_case():
    a = gui_action(op=" SetValue ")
    assert ":setvalue:" in action_identity(a)


def test_identity_gui_empty_op_and_name_has_no_identity():
    assert action_identity(Action(type=ActionType.GUI)) == ""


def test_identity_gui_op_only_is_valid():
    a = Action(type=ActionType.GUI, metadata={"op": "click"})
    assert action_identity(a) == "gui:None::click:"


def test_identity_ignores_volatile_metadata():
    """runtime_id / 矩形不参与身份，否则批准一次后键就对不上。"""
    a = gui_action()
    b = gui_action()
    a.metadata["ui_runtime_id"] = [1, 2, 3]
    a.metadata["ui_rect"] = [0, 0, 10, 10]
    b.metadata["ui_runtime_id"] = [9, 9, 9]
    b.metadata["ui_rect"] = [50, 50, 90, 90]
    assert action_identity(a) == action_identity(b)


def test_identity_ignores_task_text():
    """同一步被重规划后任务文本会变，身份不能跟着变。"""
    a = gui_action()
    b = gui_action()
    a.command = "在输入框里填入 42"
    b.command = "给输入框设置值 42"
    assert action_identity(a) == action_identity(b)


def test_identity_single_path():
    a = Action(type=ActionType.FILE_OVERWRITE, paths=[r"D:\proj\a.txt"])
    assert action_identity(a) == r"file_overwrite:D:\proj\a.txt"


def test_identity_multi_path_order_sensitive():
    a = Action(type=ActionType.FILE_DELETE, paths=[r"D:\a", r"D:\b"])
    b = Action(type=ActionType.FILE_DELETE, paths=[r"D:\b", r"D:\a"])
    ia = action_identity(a)
    assert ia.startswith("file_delete:#2:")
    assert ia != action_identity(b)


def test_identity_multi_path_stable():
    a = Action(type=ActionType.FILE_DELETE, paths=[r"D:\a", r"D:\b"])
    b = Action(type=ActionType.FILE_DELETE, paths=[r"D:\a", r"D:\b"])
    assert action_identity(a) == action_identity(b)


def test_identity_empty_paths_skipped():
    a = Action(type=ActionType.FILE_MOVE, paths=["", r"D:\x"])
    assert action_identity(a) == r"file_move:D:\x"


def test_identity_command_fallback():
    a = Action(type=ActionType.SHELL, command="  git pull  ")
    assert action_identity(a) == "shell:cmd:git pull"


def test_identity_target_fallback():
    a = Action(type=ActionType.PROCESS_KILL, target="notepad.exe")
    assert action_identity(a) == "process_kill:target:notepad.exe"


def test_identity_all_empty_returns_blank():
    assert action_identity(Action(type=ActionType.OTHER)) == ""


# ---------- SessionAllowlist 存储语义 ----------

def test_allowlist_manual_rule_matches():
    al = SessionAllowlist(rules=[("command", "git pull")])
    assert al.match("command", "git pull") is True
    assert al.match("command", "git push") is False


def test_allowlist_origin_filter_blocks_approved():
    al = SessionAllowlist()
    al.remember("gui:1:Edit:setvalue:输入框")
    assert al.match("action", "gui:1:Edit:setvalue:输入框") is True
    assert al.match("action", "gui:1:Edit:setvalue:输入框",
                    origins=HIGH_ORIGINS) is False


def test_allowlist_manual_survives_high_filter():
    al = SessionAllowlist(rules=[("action", "gui:1:Button:click:确定")])
    assert al.match("action", "gui:1:Button:click:确定",
                    origins=HIGH_ORIGINS) is True


def test_allowlist_remember_returns_false_on_repeat():
    al = SessionAllowlist()
    assert al.remember("x") is True
    assert al.remember("x") is False
    assert al.approved_count() == 1


def test_allowlist_remember_blank_identity_rejected():
    al = SessionAllowlist()
    assert al.remember("") is False
    assert al.approved_count() == 0


def test_allowlist_remember_respects_limit():
    al = SessionAllowlist()
    assert al.remember("a", max_approved=2) is True
    assert al.remember("b", max_approved=2) is True
    assert al.remember("c", max_approved=2) is False
    assert al.approved_count() == 2


def test_allowlist_manual_not_downgraded_by_remember():
    """显式配置优先：已存在的 manual 规则不能被自动登记改写来源。"""
    al = SessionAllowlist(rules=[("action", "y")])
    assert al.remember("y") is False
    assert al.snapshot()["action"]["y"] == ORIGIN_MANUAL


def test_allowlist_add_keeps_manual_origin():
    """重复 add 同一 manual 值：保留 manual，不被后续来源覆盖。"""
    al = SessionAllowlist(rules=[("action", "y")])
    al.add("action", "y", origin=ORIGIN_APPROVED)
    assert al.snapshot()["action"]["y"] == ORIGIN_MANUAL
    assert al.match("action", "y", origins=HIGH_ORIGINS) is True


def test_allowlist_snapshot_is_copy():
    al = SessionAllowlist(rules=[("risk", "medium")])
    snap = al.snapshot()
    snap["risk"]["medium"] = ORIGIN_APPROVED
    assert al.snapshot()["risk"]["medium"] == ORIGIN_MANUAL


def test_allowlist_matches_action_risk_and_type():
    al = SessionAllowlist(rules=[("risk", "medium"), ("type", "file_delete")])
    assert al.matches_action(gui_action(), "medium") is True
    assert al.matches_action(Action(type=ActionType.FILE_DELETE), "low") is True
    assert al.matches_action(Action(type=ActionType.READ), "low") is False


# ---------- Guard 集成：默认关闭 ----------

def test_auto_allow_medium_off_by_default(tmp_path):
    g = Guard(confirm_gate=always_approve())
    a = Action(type=ActionType.FILE_OVERWRITE, paths=[str(tmp_path / "a.txt")])
    assert g.execute(a, executor=lambda x: None).executed is True
    assert g.evaluate(a).decision == Decision.CONFIRM
    assert g.allowlist.approved_count() == 0


def test_auto_allow_medium_off_leaves_reason_clean(tmp_path):
    g = Guard(confirm_gate=always_approve())
    a = Action(type=ActionType.FILE_OVERWRITE, paths=[str(tmp_path / "a.txt")])
    res = g.execute(a, executor=lambda x: None)
    assert "白名单" not in res.reason


# ---------- Guard 集成：开启后一次批准、本会话有效 ----------

def test_approval_registers_and_second_time_allowed(tmp_path):
    g = Guard(confirm_gate=always_approve(), auto_allow_medium=True)
    a = Action(type=ActionType.FILE_OVERWRITE, paths=[str(tmp_path / "a.txt")])

    first = g.execute(a, executor=lambda x: None)
    assert first.executed is True
    assert "已登记本会话白名单" in first.reason

    d = g.evaluate(a)
    assert d.decision == Decision.ALLOW
    assert "已批准的同类动作" in d.reason

    # 第二次真的不再走确认：用一个必定拒绝的门禁验证
    g.gate = always_deny()
    second = g.execute(a, executor=lambda x: None)
    assert second.executed is True
    assert "人工确认" not in second.reason


def test_approval_scoped_to_pid(tmp_path):
    g = Guard(confirm_gate=always_approve(), auto_allow_medium=True)
    g.execute(gui_action(pid=100), executor=lambda x: None)
    assert g.evaluate(gui_action(pid=100)).decision == Decision.ALLOW
    assert g.evaluate(gui_action(pid=200)).decision == Decision.CONFIRM


def test_approval_scoped_to_op():
    g = Guard(confirm_gate=always_approve(), auto_allow_medium=True)
    g.execute(gui_action(op="setvalue"), executor=lambda x: None)
    assert g.evaluate(gui_action(op="invoke")).decision == Decision.CONFIRM


def test_approval_scoped_to_element_name():
    g = Guard(confirm_gate=always_approve(), auto_allow_medium=True)
    g.execute(gui_action(name="输入框"), executor=lambda x: None)
    assert g.evaluate(gui_action(name="密码框")).decision == Decision.CONFIRM


def test_deny_does_not_register():
    g = Guard(confirm_gate=always_deny(), auto_allow_medium=True)
    res = g.execute(gui_action(), executor=lambda x: None)
    assert res.executed is False
    assert g.allowlist.approved_count() == 0
    assert g.evaluate(gui_action()).decision == Decision.CONFIRM


def test_low_risk_not_registered():
    """低危本来就直接放行，没必要占白名单条目。"""
    g = Guard(confirm_gate=always_approve(), auto_allow_medium=True)
    called = []
    g.execute(gui_action(risk=RiskLevel.LOW), executor=lambda x: called.append(x))
    assert len(called) == 1
    assert g.allowlist.approved_count() == 0


# ---------- HIGH 隔离 ----------

def test_approved_never_allows_high_risk(tmp_path):
    """一次中危批准不能变成高危通行证。"""
    g = Guard(confirm_gate=always_approve(), auto_allow_medium=True)
    medium = Action(type=ActionType.FILE_OVERWRITE, paths=[str(tmp_path / "a.txt")])
    g.execute(medium, executor=lambda x: None)
    assert g.allowlist.approved_count() == 1

    # 同一路径、不同动作类型 → 键不同；这里直接构造相同身份的 HIGH 判定：
    high = Action(type=ActionType.FILE_OVERWRITE, paths=[str(tmp_path / "a.txt")],
                  metadata={"risk_hint": RiskLevel.HIGH})
    d = g.evaluate(high)
    assert d.decision == Decision.CONFIRM
    assert "白名单" not in d.reason


def test_approved_gui_never_allows_high_gui():
    g = Guard(confirm_gate=always_approve(), auto_allow_medium=True)
    g.execute(gui_action(risk=RiskLevel.MEDIUM), executor=lambda x: None)
    assert g.evaluate(gui_action(risk=RiskLevel.MEDIUM)).decision == Decision.ALLOW
    d = g.evaluate(gui_action(risk=RiskLevel.HIGH))
    assert d.decision == Decision.CONFIRM


def test_manual_rule_can_allow_high(tmp_path):
    """人要放行高危必须显式写规则，自动登记做不到。"""
    g = Guard(allowlist=SessionAllowlist(rules=[("risk", "high")]))
    d = g.evaluate(Action(type=ActionType.FILE_DELETE,
                          paths=[str(tmp_path / "a.txt")],
                          metadata={"risk_hint": RiskLevel.HIGH}))
    assert d.decision == Decision.ALLOW


# ---------- 豁免清单：这些动作批准一次也不进白名单 ----------

def test_second_confirm_action_not_registered():
    """二次确认类动作要求每次人看，绝不进白名单。"""
    g = Guard(confirm_gate=always_approve(human_source=True),
              auto_allow_medium=True)
    a = gui_action(require_second_confirm=True)
    res = g.execute(a, executor=lambda x: None)
    assert res.executed is True
    assert "二次确认类动作不进入会话白名单" in res.reason
    assert g.allowlist.approved_count() == 0
    assert g.evaluate(a).decision == Decision.CONFIRM


def test_wildcard_action_not_registered(tmp_path):
    """通配动作判 HIGH，天然不满足中危登记条件；这里同时校验豁免清单本身。"""
    g = Guard(confirm_gate=always_approve(), auto_allow_medium=True)
    pattern = str(tmp_path / "*.txt")
    for i in range(3):
        (tmp_path / f"f{i}.txt").write_text("x", encoding="utf-8")
    a = Action(type=ActionType.FILE_DELETE, paths=[pattern])
    decision = g.evaluate(a)
    assert decision.decision == Decision.CONFIRM
    assert decision.wildcard_count == 3
    g.execute(a, executor=lambda x: None)
    assert g.allowlist.approved_count() == 0
    assert "已登记本会话白名单" not in (g.evaluate(a).reason or "")

    # 豁免清单对"中危但带通配计数"同样拒绝登记（防御未来判级调整）
    blocker = g._session_approval_blocker(a, decision, strict=False)
    assert "通配/批量目标动作不进入会话白名单" in blocker


def test_blocker_order_strict_first():
    """strict 优先于其它豁免，文案不被后续条件覆盖。"""
    g = Guard()
    decision = type("D", (), {"wildcard_count": 9})()
    a = gui_action(require_second_confirm=True)
    assert g._session_approval_blocker(a, decision, strict=True) == \
        "二次确认类动作不进入会话白名单"
    assert "需二次确认" in g._session_approval_blocker(a, decision, strict=False)


def test_blocker_clean_action_passes():
    g = Guard()
    decision = type("D", (), {"wildcard_count": 0})()
    assert g._session_approval_blocker(gui_action(), decision, False) == ""


def test_exfil_action_not_registered():
    g = Guard(confirm_gate=always_approve(), auto_allow_medium=True)
    a = gui_action(exfil=True)
    res = g.execute(a, executor=lambda x: None)
    assert "含外发/落地/编码特征的动作不进入会话白名单" in res.reason
    assert g.allowlist.approved_count() == 0


def test_obfuscated_action_not_registered():
    g = Guard(confirm_gate=always_approve(), auto_allow_medium=True)
    a = gui_action(obfuscated=True)
    res = g.execute(a, executor=lambda x: None)
    assert "含外发/落地/编码特征" in res.reason
    assert g.allowlist.approved_count() == 0


def test_identityless_action_not_registered():
    g = Guard(confirm_gate=always_approve(),
              allowlist=SessionAllowlist(), auto_allow_medium=True)
    a = Action(type=ActionType.GUI, metadata={"risk_hint": RiskLevel.MEDIUM})
    res = g.execute(a, executor=lambda x: None)
    assert "动作缺少稳定身份" in res.reason
    assert g.allowlist.approved_count() == 0


# ---------- 上限 ----------

def test_approval_limit_reached_note():
    g = Guard(confirm_gate=always_approve(), auto_allow_medium=True,
              max_session_approvals=1)
    first = g.execute(gui_action(pid=1), executor=lambda x: None)
    assert "已登记本会话白名单" in first.reason
    second = g.execute(gui_action(pid=2), executor=lambda x: None)
    assert "已达上限 1 条" in second.reason
    assert g.allowlist.approved_count() == 1


def test_approval_repeat_note_when_already_present():
    """同一动作第二次批准时（例如身份在首次执行前已被手工写入）不重复登记。"""
    g = Guard(confirm_gate=always_approve(), auto_allow_medium=True)
    ident = action_identity(gui_action())
    g.allowlist.add("action", ident, origin=ORIGIN_APPROVED)
    # 先删掉以免 evaluate 直接放行，直接调登记方法观察文案
    note = g._register_session_approval(
        gui_action(), type("D", (), {"risk": RiskLevel.MEDIUM,
                                     "wildcard_count": 0})(), False)
    assert "会话白名单已有该项" in note


def test_negative_limit_means_unlimited():
    al = SessionAllowlist()
    for i in range(5):
        assert al.remember(f"k{i}", max_approved=-1) is True
    assert al.approved_count() == 5


# ---------- 与既有语义的兼容 ----------

def test_existing_risk_rule_still_works(tmp_path):
    g = Guard(allowlist=SessionAllowlist(rules=[("risk", "medium")]))
    d = g.evaluate(Action(type=ActionType.FILE_OVERWRITE,
                          paths=[str(tmp_path / "a.txt")]))
    assert d.decision == Decision.ALLOW
    assert "白名单" in d.reason


def test_kill_switch_still_wins_over_allowlist(tmp_path):
    from ai_action_guard.killswitch import KillSwitch
    ks = KillSwitch()
    ks.trip("测试")
    g = Guard(allowlist=SessionAllowlist(rules=[("risk", "medium")]),
              kill_switch=ks)
    d = g.evaluate(Action(type=ActionType.FILE_OVERWRITE,
                          paths=[str(tmp_path / "a.txt")]))
    assert d.decision == Decision.DENY
    assert "急停" in d.reason


@pytest.mark.parametrize("risk,expect", [
    (RiskLevel.LOW, Decision.ALLOW),
    (RiskLevel.MEDIUM, Decision.CONFIRM),
])
def test_gui_risk_gate_unchanged(risk, expect):
    g = Guard()
    assert g.evaluate(gui_action(risk=risk)).decision == expect


# ---------- UiaBridge 透传 ----------

def _bridge(**kw):
    import os
    import sys
    from unittest.mock import patch
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from examples import uia_executor as ux
    with patch.object(ux.auto, "SetGlobalSearchTimeout"):
        return ux.UiaBridge(**kw)


def test_bridge_default_keeps_confirm_every_time():
    br = _bridge()
    assert br.guard.auto_allow_medium is False
    assert br.guard.max_session_approvals == 50


def test_bridge_passes_auto_allow_medium():
    br = _bridge(auto_allow_medium=True, max_session_approvals=3)
    assert br.guard.auto_allow_medium is True
    assert br.guard.max_session_approvals == 3


def test_bridge_guard_is_uia_guard_and_registers():
    br = _bridge(auto_allow_medium=True)
    br.guard.gate = always_approve()
    res = br.guard.execute(gui_action(), executor=lambda x: None)
    assert res.executed is True
    assert br.guard.allowlist.approved_count() == 1
    assert br.guard.evaluate(gui_action()).decision == Decision.ALLOW


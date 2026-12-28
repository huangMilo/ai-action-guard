"""确认门禁测试：确认回调拒绝、超时默认拒绝、会话白名单放行。"""
import threading

import pytest

from ai_action_guard.confirm import (CallbackConfirmHandler, ConfirmGate,
                                     SessionAllowlist, TimeoutConfirmHandler)
from ai_action_guard.guard import Guard
from ai_action_guard.models import Action, ActionType, Decision, RiskLevel


def test_callback_confirm_allow():
    gate = ConfirmGate(lambda desc: True)
    assert gate.request("危险操作?") is True


def test_callback_confirm_deny():
    gate = ConfirmGate(lambda desc: False)
    assert gate.request("危险操作?") is False


def test_callback_confirm_none_treated_as_deny():
    gate = ConfirmGate(lambda desc: None)
    assert gate.request("危险操作?") is None


def test_timeout_confirm_default_deny():
    gate = ConfirmGate(handler=TimeoutConfirmHandler(timeout=0.05))
    assert gate.request("危险操作?") is None  # 超时 → 拒绝


def test_timeout_confirm_approve_within_window():
    h = TimeoutConfirmHandler(timeout=2.0)

    def _approve_later():
        threading.Event().wait(0.1)
        h.set_answer(True)

    t = threading.Thread(target=_approve_later, daemon=True)
    t.start()
    assert h.confirm("危险操作?") is True


def test_confirm_gate_rejects_and_not_executed(tmp_path):
    """MEDIUM/HIGH 动作：确认被拒 → 不执行。"""
    called = []
    g = Guard(confirm_gate=ConfirmGate(lambda desc: False))
    action = Action(type=ActionType.FILE_OVERWRITE, paths=[str(tmp_path / "a.txt")])
    result = g.execute(action, executor=lambda a: called.append(a))
    assert result.decision == Decision.DENY
    assert not result.executed
    assert called == []


def test_confirm_gate_approve_and_executed(tmp_path):
    called = []
    g = Guard(confirm_gate=ConfirmGate(lambda desc: True))
    action = Action(type=ActionType.FILE_OVERWRITE, paths=[str(tmp_path / "a.txt")])
    result = g.execute(action, executor=lambda a: called.append(a))
    assert result.decision == Decision.ALLOW
    assert result.executed
    assert len(called) == 1


def test_allowlist_session_allow(tmp_path):
    g = Guard(allowlist=SessionAllowlist(rules=[("risk", "medium")]))
    d = g.evaluate(Action(type=ActionType.FILE_OVERWRITE, paths=[str(tmp_path / "a.txt")]))
    assert d.decision == Decision.ALLOW
    assert "白名单" in d.reason


def test_allowlist_command_match():
    g = Guard(allowlist=SessionAllowlist(rules=[("command", "git pull")]))
    d = g.evaluate(Action(type=ActionType.SHELL, command="git pull"))
    assert d.decision == Decision.ALLOW


def test_allowlist_not_match_other_command():
    g = Guard(allowlist=SessionAllowlist(rules=[("command", "git pull")]))
    d = g.evaluate(Action(type=ActionType.SHELL, command="git push --force"))
    assert d.decision != Decision.ALLOW

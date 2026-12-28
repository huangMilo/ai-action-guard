"""三级风险定级测试。"""
import pytest

from ai_action_guard.models import Action, ActionType, RiskLevel
from ai_action_guard.risk import decide_risk


def test_delete_is_high():
    a = Action(type=ActionType.FILE_DELETE, paths=["C:/tmp/a.txt"])
    assert decide_risk(a) == RiskLevel.HIGH


def test_format_is_high():
    a = Action(type=ActionType.FORMAT)
    assert decide_risk(a) == RiskLevel.HIGH


def test_registry_is_high():
    a = Action(type=ActionType.REGISTRY)
    assert decide_risk(a) == RiskLevel.HIGH


def test_service_is_high():
    a = Action(type=ActionType.SERVICE)
    assert decide_risk(a) == RiskLevel.HIGH


def test_overwrite_is_medium():
    a = Action(type=ActionType.FILE_OVERWRITE, paths=["C:/tmp/b.txt"])
    assert decide_risk(a) == RiskLevel.MEDIUM


def test_config_modify_is_medium():
    a = Action(type=ActionType.CONFIG_MODIFY, paths=["C:/tmp/app.conf"])
    assert decide_risk(a) == RiskLevel.MEDIUM


def test_process_kill_is_medium():
    a = Action(type=ActionType.PROCESS_KILL)
    assert decide_risk(a) == RiskLevel.MEDIUM


def test_move_rename_is_medium():
    a = Action(type=ActionType.FILE_MOVE, paths=["C:/tmp/src", "C:/tmp/dst"])
    assert decide_risk(a) == RiskLevel.MEDIUM


def test_read_is_low():
    a = Action(type=ActionType.READ, paths=["C:/tmp/a.txt"])
    assert decide_risk(a) == RiskLevel.LOW


def test_create_is_low():
    a = Action(type=ActionType.CREATE, paths=["C:/tmp/new.txt"])
    assert decide_risk(a) == RiskLevel.LOW


def test_unknown_text_with_rm_rf_is_high():
    a = Action(type=ActionType.SHELL, command="rm -rf /home/user/*")
    assert decide_risk(a) == RiskLevel.HIGH


def test_gui_risk_hint_override():
    a = Action(type=ActionType.GUI, metadata={"risk_hint": RiskLevel.HIGH})
    assert decide_risk(a) == RiskLevel.HIGH


def test_gui_default_low():
    a = Action(type=ActionType.GUI)
    assert decide_risk(a) == RiskLevel.LOW

"""端到端测试：完整判定链 + 执行流程。"""
import pytest

from ai_action_guard.confirm import ConfirmGate
from ai_action_guard.guard import Guard
from ai_action_guard.models import Action, ActionType, Decision, RiskLevel
from ai_action_guard.parser import classify_text


def test_low_risk_executes_without_confirm(tmp_path):
    called = []
    g = Guard()
    a = Action(type=ActionType.READ, paths=[str(tmp_path / "a.txt")])
    r = g.execute(a, executor=lambda x: called.append(x))
    assert r.decision == Decision.ALLOW
    assert r.executed
    assert len(called) == 1


def test_high_risk_requires_confirm_then_executes(tmp_path):
    called = []
    g = Guard(confirm_gate=ConfirmGate(lambda desc: True))
    a = Action(type=ActionType.FILE_DELETE, paths=[str(tmp_path / "x.txt")])
    r = g.execute(a, executor=lambda x: called.append(x))
    assert r.decision == Decision.ALLOW
    assert r.executed


def test_high_risk_rejected_without_confirm(tmp_path):
    g = Guard(confirm_gate=ConfirmGate(lambda desc: False))
    a = Action(type=ActionType.FILE_DELETE, paths=[str(tmp_path / "x.txt")])
    r = g.execute(a, executor=lambda x: None)
    assert r.decision == Decision.DENY
    assert not r.executed


def test_full_chain_parser_to_guard(tmp_path):
    """从原始命令一路到 Guard 判定：危险命令被要求确认。"""
    old_dir = tmp_path / "old"
    old_dir.mkdir()
    (old_dir / "a.log").write_text("a", encoding="utf-8")
    g = Guard()
    action = classify_text(f"rm -rf {tmp_path}/old/*", agent="ui-tars")
    assert action.type == ActionType.FILE_DELETE
    d = g.evaluate(action)
    assert d.decision == Decision.CONFIRM
    assert d.risk == RiskLevel.HIGH
    assert d.wildcard_count == 1


def test_guard_configures_allowed_roots(tmp_path):
    g = Guard(allowed_roots=[str(tmp_path)])
    inside = Action(type=ActionType.READ, paths=[str(tmp_path / "sub" / ".." / "a.txt")])
    d = g.evaluate(inside)
    assert d.decision == Decision.ALLOW


def test_audit_and_backup_together(tmp_path):
    target = tmp_path / "a.txt"
    target.write_text("v1", encoding="utf-8")
    log = tmp_path / "audit.jsonl"
    g = Guard(backup_dir=str(tmp_path / "backups"),
              audit_log=str(log),
              confirm_gate=ConfirmGate(lambda desc: True))
    r = g.execute(Action(type=ActionType.FILE_OVERWRITE, paths=[str(target)]),
                  executor=lambda x: target.write_text("v2", encoding="utf-8"))
    assert r.executed
    assert len(r.backups) == 1
    assert r.audit_record["decision"] == "allow"
    assert r.audit_record["result"] == "ok"

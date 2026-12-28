"""审计日志测试。"""
import json

import pytest

from ai_action_guard.audit import AuditLogger
from ai_action_guard.confirm import ConfirmGate
from ai_action_guard.guard import Guard
from ai_action_guard.models import Action, ActionType, Decision


def test_audit_logger_append_jsonl(tmp_path):
    path = tmp_path / "audit.jsonl"
    logger = AuditLogger(str(path))
    rec = logger.log({"agent": "test", "action_type": "read", "target": "x",
                      "risk": "low", "decision": "allow", "result": "ok"})
    assert "ts" in rec
    records = logger.read_all()
    assert len(records) == 1
    assert records[0]["agent"] == "test"
    # 追加第二条
    logger.log({"agent": "test", "action_type": "file_delete", "target": "y",
                "risk": "high", "decision": "deny", "result": "blocked"})
    assert len(logger.read_all()) == 2


def test_guard_writes_audit_on_execute(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    g = Guard(confirm_gate=ConfirmGate(lambda desc: False), audit_log=str(log_path))
    g.evaluate(Action(type=ActionType.FILE_DELETE, paths=["C:/x/y.txt"]))
    # evaluate 本身不写审计；execute 才写
    result = g.execute(Action(type=ActionType.FILE_DELETE, paths=["C:/x/y.txt"]),
                       executor=lambda a: None)
    records = AuditLogger(str(log_path)).read_all()
    assert len(records) == 1
    rec = records[0]
    assert rec["agent"] == "default"
    assert rec["action_type"] == "file_delete"
    assert rec["risk"] == "high"
    assert rec["decision"] == "deny"  # 确认被拒（无人工确认）
    assert rec["result"] == "blocked"
    for field in ("ts", "agent", "action_type", "target", "risk", "decision", "result"):
        assert field in rec, field


def test_guard_writes_audit_on_low_risk_execute(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    g = Guard(audit_log=str(log_path))
    called = []
    g.execute(Action(type=ActionType.READ, paths=[str(tmp_path / "a.txt")]),
              executor=lambda a: called.append(a))
    records = AuditLogger(str(log_path)).read_all()
    assert len(records) == 1
    assert records[0]["decision"] == "allow"
    assert records[0]["result"] == "ok"

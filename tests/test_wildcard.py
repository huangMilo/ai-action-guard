"""通配符 / 环境变量穿透防护测试。"""
import os

import pytest

from ai_action_guard.guard import Guard
from ai_action_guard.models import Action, ActionType, Decision
from ai_action_guard.wildcard import describe_expansion, expand_pattern, has_wildcard_or_var


@pytest.mark.parametrize("s,expected", [
    ("rm /tmp/*.log", True),
    ("del C:\\temp\\?.tmp", True),
    ("Remove-Item -Path %TEMP%\\x", True),
    ("rm $HOME/tmp/a", True),
    ("cat /tmp/a.txt", False),
    ("echo hello", False),
])
def test_has_wildcard_or_var(s, expected):
    assert has_wildcard_or_var(s) == expected


def test_expand_pattern_count_and_samples(tmp_path):
    (tmp_path / "a.txt").write_text("a", encoding="utf-8")
    (tmp_path / "b.txt").write_text("b", encoding="utf-8")
    (tmp_path / "c.log").write_text("c", encoding="utf-8")
    pattern = str(tmp_path / "*.txt")
    count, samples, matched = expand_pattern(pattern)
    assert count == 2
    assert len(samples) == 2
    assert len(matched) == 2


def test_expand_pattern_no_match(tmp_path):
    count, samples, matched = expand_pattern(str(tmp_path / "*.none"))
    assert count == 0
    assert matched == []


def test_guard_denies_unexpanded_wildcard_delete(tmp_path):
    (tmp_path / "a.log").write_text("a", encoding="utf-8")
    g = Guard()
    d = g.evaluate(Action(type=ActionType.FILE_DELETE,
                          paths=[str(tmp_path / "*.log")]))
    # 未确认前不执行：命中通配 → 需要确认
    assert d.decision == Decision.CONFIRM
    assert d.wildcard_count == 1


def test_guard_denies_wildcard_no_match(tmp_path):
    g = Guard()
    d = g.evaluate(Action(type=ActionType.FILE_DELETE,
                          paths=[str(tmp_path / "*.none")]))
    assert d.decision == Decision.DENY
    assert "未匹配任何文件" in d.reason


def test_guard_denies_wildcard_without_confirm(tmp_path):
    (tmp_path / "a.tmp").write_text("a", encoding="utf-8")
    g = Guard(confirm_gate=None)  # 默认 TimeoutConfirmHandler(30s) —— execute 用
    action = Action(type=ActionType.FILE_DELETE, paths=[str(tmp_path / "*.tmp")])
    d = g.evaluate(action)
    assert d.decision == Decision.CONFIRM


def test_describe_expansion(tmp_path):
    (tmp_path / "x.txt").write_text("x", encoding="utf-8")
    desc = describe_expansion(str(tmp_path / "*.txt"))
    assert "1 个文件" in desc

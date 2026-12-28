"""P10：confirm.py 剩余分支补齐 —— CLI 交互手感路径 + 白名单自定义键 / 命中分支。

覆盖对象：
- `CliConfirmHandler.confirm()`：超时默认拒绝（不阻塞等输入）、EOF 视为拒绝、
  合法 y/yes/n/no/直接回车、非法输入提示后重试。
- `SessionAllowlist.add()`：自定义键首次出现时建桶（非 risk/type/command）。
- `SessionAllowlist.matches_action()`：risk 命中与 type 命中的早返回。
"""
import pytest

from ai_action_guard.confirm import (CliConfirmHandler, ConfirmGate,
                                     SessionAllowlist)
from ai_action_guard.models import Action, ActionType


def _scripted(answers):
    """按序返回预设答案的 input 替身，并记录每次收到的 prompt。"""
    prompts = []
    seq = iter(answers)

    def _input(prompt):
        prompts.append(prompt)
        return next(seq)

    return _input, prompts


# ---------------------------------------------------------------- CLI 交互分支

class TestCliConfirmHandlerApprove:
    def test_lowercase_y_approves(self):
        inp, prompts = _scripted(["y"])
        assert CliConfirmHandler(input_fn=inp).confirm("删除文件") is True
        assert len(prompts) == 1
        assert "删除文件" in prompts[0]
        assert "[y/N]" in prompts[0]

    def test_uppercase_with_spaces_still_approves(self):
        inp, _ = _scripted(["  Y  "])
        assert CliConfirmHandler(input_fn=inp).confirm("覆盖文件") is True

    def test_full_word_yes_approves(self):
        inp, _ = _scripted(["Yes"])
        assert CliConfirmHandler(input_fn=inp).confirm("覆盖文件") is True


class TestCliConfirmHandlerDeny:
    @pytest.mark.parametrize("answer", ["n", "N", "no", "NO", ""])
    def test_negative_answers_deny(self, answer):
        """n / no / 直接回车 都按拒绝（默认 N）。"""
        inp, _ = _scripted([answer])
        assert CliConfirmHandler(input_fn=inp).confirm("删除文件") is False

    def test_deny_does_not_need_second_prompt(self):
        inp, prompts = _scripted(["n"])
        assert CliConfirmHandler(input_fn=inp).confirm("删除文件") is False
        assert len(prompts) == 1


class TestCliConfirmHandlerUnhappyPath:
    def test_invalid_then_valid_retries(self, capsys):
        """非法输入不判死，提示后重新询问，直到拿到合法答案。"""
        inp, prompts = _scripted(["maybe", "y"])
        assert CliConfirmHandler(input_fn=inp).confirm("删除文件") is True
        assert len(prompts) == 2
        out = capsys.readouterr().out
        assert "请输入 y 或 n" in out

    def test_invalid_several_times_then_deny(self, capsys):
        inp, prompts = _scripted(["what", "1", "no"])
        assert CliConfirmHandler(input_fn=inp).confirm("删除文件") is False
        assert len(prompts) == 3
        assert capsys.readouterr().out.count("请输入 y 或 n") == 2

    def test_eof_is_deny(self):
        """stdin 被关闭（EOF）按拒绝处理，不抛异常。"""

        def _eof(prompt):
            raise EOFError

        assert CliConfirmHandler(input_fn=_eof).confirm("删除文件") is None

    def test_timeout_returns_none_without_waiting_for_input(self):
        """超时已经耗尽时直接返回 None，绝不去等用户敲键盘。"""
        called = []

        def _never(prompt):
            called.append(prompt)
            return "y"

        h = CliConfirmHandler(timeout=-1.0, input_fn=_never)
        assert h.confirm("删除文件") is None
        assert called == []

    def test_zero_timeout_is_deny(self):
        inp, prompts = _scripted(["y"])
        assert CliConfirmHandler(timeout=0.0, input_fn=inp).confirm("x") is None
        assert prompts == []


# --------------------------------------------------- Gate 与 CLI 处理器的组合语义

class TestGateWithCliHandler:
    def test_cli_handler_self_certifies_human(self):
        assert CliConfirmHandler().human_source is True
        assert ConfirmGate(CliConfirmHandler(input_fn=lambda p: "y")).human_source is True

    def test_second_confirm_prompt_is_marked(self):
        inp, prompts = _scripted(["y"])
        gate = ConfirmGate(CliConfirmHandler(input_fn=inp))
        assert gate.request_second("点击关闭按钮") is True
        assert prompts and "[二次确认]" in prompts[0]

    def test_second_confirm_denied_note(self):
        inp, _ = _scripted(["n"])
        gate = ConfirmGate(CliConfirmHandler(input_fn=inp))
        assert gate.request_second("点击关闭按钮") is False
        assert "未获批准" in gate.last_reject_note

    def test_second_confirm_timeout_note(self):
        inp, _ = _scripted(["y"])
        gate = ConfirmGate(CliConfirmHandler(timeout=-1.0, input_fn=inp))
        assert gate.request_second("点击关闭按钮") is None
        assert "未获批准" in gate.last_reject_note


# ------------------------------------------------------- SessionAllowlist 余下分支

class TestAllowlistBranches:
    def test_custom_key_creates_bucket(self):
        """自定义键（非 risk/type/command）首次 add 时自动建桶。"""
        al = SessionAllowlist()
        assert al.match("app", "wechat") is False
        al.add("app", "wechat")
        assert al.match("app", "wechat") is True
        assert al.match("app", "qq") is False

    def test_custom_key_accumulates(self):
        al = SessionAllowlist(rules=[("app", "wechat")])
        al.add("app", "qq")
        assert al.match("app", "wechat") and al.match("app", "qq")

    def test_matches_action_by_risk(self):
        al = SessionAllowlist(rules=[("risk", "high")])
        action = Action(type=ActionType.SHELL, command="rm -rf build")
        assert al.matches_action(action, "high") is True
        assert al.matches_action(action, "medium") is False

    def test_matches_action_by_type(self):
        al = SessionAllowlist(rules=[("type", ActionType.FILE_OVERWRITE.value)])
        action = Action(type=ActionType.FILE_OVERWRITE, paths=["a.txt"])
        assert al.matches_action(action, "high") is True

    def test_matches_action_by_command_with_spaces(self):
        al = SessionAllowlist(rules=[("command", "git pull")])
        action = Action(type=ActionType.SHELL, command="  git pull  ")
        assert al.matches_action(action, "high") is True

    def test_matches_action_no_rule_no_match(self):
        al = SessionAllowlist()
        action = Action(type=ActionType.FILE_OVERWRITE, paths=["a.txt"])
        assert al.matches_action(action, "high") is False

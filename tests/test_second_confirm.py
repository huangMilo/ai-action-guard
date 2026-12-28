"""点击前强制二次确认（P3）：区域命中 → 打标 → Guard 强制真人确认。"""
import pytest

from ai_action_guard.confirm import (CallbackConfirmHandler, CliConfirmHandler,
                                     ConfirmGate, TimeoutConfirmHandler)
from ai_action_guard.guard import Guard
from ai_action_guard.models import Decision, RiskLevel
from ai_action_guard.uia import ElementRef, build_action
from ai_action_guard.zones import merge_zones, taskbar_zones, window_zones

WIN = (100, 100, 900, 700)


def _ref(idx, name, ctype, rect, pid=100, rid=None):
    return ElementRef(idx=idx, name=name, control_type=ctype, pid=pid,
                      runtime_id=tuple(rid or (1, idx)), rect=rect)


CLOSE_BTN = _ref(1, "关闭", "Button", (860, 105, 890, 125))
OK_BTN = _ref(2, "确定", "Button", (400, 400, 470, 430))


class TestConfirmGateStrict:
    def test_timeout_handler_cannot_pass_strict(self):
        """默认 TimeoutConfirmHandler 不可自证人工 → 二次确认直接失败。"""
        gate = ConfirmGate(TimeoutConfirmHandler(timeout=1))
        gate.handler.set_answer(True)      # 就算是 True 也不算
        assert gate.request("高危点击", strict=True) is None
        assert "未声明人工来源" in gate.last_reject_note

    def test_callback_default_not_human(self):
        gate = ConfirmGate(CallbackConfirmHandler(lambda d: True))
        assert gate.request("高危点击", strict=True) is None

    def test_callback_declared_human_passes(self):
        gate = ConfirmGate(CallbackConfirmHandler(lambda d: True, human_source=True))
        assert gate.request("高危点击", strict=True) is True
        assert gate.last_strict is True

    def test_cli_handler_is_human(self):
        seen = []

        def fake_input(prompt):
            seen.append(prompt)
            return "y"

        gate = ConfirmGate(CliConfirmHandler(input_fn=fake_input))
        assert gate.request_second("关闭窗口") is True
        assert seen and "[二次确认]" in seen[0]

    def test_non_strict_path_unchanged(self):
        gate = ConfirmGate(CallbackConfirmHandler(lambda d: True))
        assert gate.request("中风险操作") is True
        assert gate.last_strict is False

    def test_strict_reject_note(self):
        gate = ConfirmGate(CallbackConfirmHandler(lambda d: False, human_source=True))
        assert gate.request("x", strict=True) is False
        assert "未获批准" in gate.last_reject_note


class TestBuildActionZoneTagging:
    def test_close_button_hits_zone_and_needs_second_confirm(self):
        zones = window_zones(WIN)
        a = build_action("点击关闭按钮", "invoke", CLOSE_BTN, zones=zones)
        assert a.metadata["risk_hint"] == RiskLevel.HIGH
        assert a.metadata.get("require_second_confirm") is True
        assert "关闭簇" in a.metadata["zone_name"]
        assert a.metadata["zone_rect"] == list(
            window_zones(WIN)[0].rect)

    def test_normal_button_no_second_confirm(self):
        zones = window_zones(WIN)
        a = build_action("点击确定", "invoke", OK_BTN, zones=zones)
        assert a.metadata["risk_hint"] == RiskLevel.LOW
        assert "require_second_confirm" not in a.metadata

    def test_without_zones_behaviour_unchanged(self):
        a = build_action("点击关闭按钮", "invoke", CLOSE_BTN)
        assert a.metadata["risk_hint"] == RiskLevel.MEDIUM
        assert "require_second_confirm" not in a.metadata

    def test_zone_only_raises_never_lowers(self):
        """元素本身判 HIGH 时，非敏感区的 LOW 区不能把它降下来。"""
        zones = [z for z in window_zones(WIN)]
        dangerous = _ref(3, "删除", "Button", (400, 400, 470, 430))
        a = build_action("点击删除", "invoke", dangerous, zones=zones)
        assert a.metadata["risk_hint"] == RiskLevel.HIGH

    def test_taskbar_tray_name_innocent_position_dangerous(self):
        """元素名无害（"音量"），但落在托盘区 → 抬到 HIGH 并要求二次确认。"""
        ref = _ref(4, "音量", "Button", (1900, 1050, 1915, 1070))
        a = build_action("点击音量", "invoke", ref,
                         zones=taskbar_zones(screen=(0, 0, 1920, 1080)))
        assert a.metadata["risk_hint"] == RiskLevel.HIGH
        assert a.metadata.get("require_second_confirm") is True


class TestGuardSecondConfirmChain:
    def test_auto_callback_cannot_pass_gui_dangerous_click(self):
        zones = window_zones(WIN)
        action = build_action("点击关闭按钮", "invoke", CLOSE_BTN, zones=zones)
        gate = ConfirmGate(CallbackConfirmHandler(lambda d: True))  # 自动应答
        calls = []
        g = Guard(confirm_gate=gate)
        r = g.execute(action, executor=lambda a: calls.append(a))
        assert r.decision == Decision.DENY
        assert calls == []
        assert "二次确认" in r.reason

    def test_human_callback_allows_after_second_confirm(self):
        zones = window_zones(WIN)
        action = build_action("点击关闭按钮", "invoke", CLOSE_BTN, zones=zones)
        gate = ConfirmGate(CallbackConfirmHandler(lambda d: True, human_source=True))
        calls = []
        g = Guard(confirm_gate=gate)
        r = g.execute(action, executor=lambda a: calls.append(a))
        assert r.decision == Decision.ALLOW
        assert r.executed is True and len(calls) == 1
        assert "二次确认已批准" in r.reason

    def test_human_rejection_blocks(self):
        zones = window_zones(WIN)
        action = build_action("点击关闭按钮", "invoke", CLOSE_BTN, zones=zones)
        gate = ConfirmGate(CallbackConfirmHandler(lambda d: False, human_source=True))
        calls = []
        g = Guard(confirm_gate=gate)
        r = g.execute(action, executor=lambda a: calls.append(a))
        assert r.decision == Decision.DENY and calls == []

    def test_medium_confirm_still_uses_normal_gate(self):
        """未打二次确认标的 MEDIUM 动作仍走原有一次确认，不被新逻辑波及。"""
        action = build_action("点击关闭按钮", "invoke", CLOSE_BTN)   # 无 zones
        gate = ConfirmGate(CallbackConfirmHandler(lambda d: True))
        g = Guard(confirm_gate=gate)
        r = g.execute(action, executor=lambda a: None)
        assert r.decision == Decision.ALLOW and r.executed is True

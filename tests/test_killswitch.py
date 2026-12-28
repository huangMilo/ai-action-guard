"""急停开关（killswitch）离线单测 + 与 Guard 的联动。"""
import pytest

from ai_action_guard.confirm import ConfirmGate, CliConfirmHandler, SessionAllowlist
from ai_action_guard.guard import Guard
from ai_action_guard.killswitch import KillSwitch, parse_hotkey
from ai_action_guard.models import Action, ActionType, Decision, RiskLevel


class TestParseHotkey:
    def test_basic(self):
        assert parse_hotkey("ctrl+alt+shift+f12") == (0x2 | 0x1 | 0x4, 0x7B)

    def test_letter_and_digit(self):
        assert parse_hotkey("ctrl+shift+q") == (0x2 | 0x4, ord("Q"))
        assert parse_hotkey("alt+5") == (0x1, ord("5"))

    def test_case_insensitive(self):
        assert parse_hotkey("CTRL+ALT+F1") == (0x3, 0x70)

    @pytest.mark.parametrize("bad", ["", "ctrl", "ctrl+alt", "ctrl+alt+f99", "ctrl+alt+zz"])
    def test_invalid(self, bad):
        with pytest.raises(ValueError):
            parse_hotkey(bad)


class TestKillSwitchState:
    def test_initial_state(self):
        ks = KillSwitch()
        assert not ks.is_tripped()
        assert ks.status()["tripped"] is False

    def test_trip_and_reset(self):
        ks = KillSwitch()
        ks.trip("测试触发")
        assert ks.is_tripped()
        assert ks.reason() == "测试触发"
        assert ks.status()["tripped_at"] is not None
        ks.reset()
        assert not ks.is_tripped()
        assert ks.status()["tripped_at"] is None

    def test_trip_is_idempotent_keeps_first_time(self):
        ks = KillSwitch()
        ks.trip("第一次")
        first = ks.status()["tripped_at"]
        ks.trip("第二次")
        assert ks.status()["tripped_at"] == first
        assert ks.reason() == "第二次"

    def test_default_reason_when_empty(self):
        ks = KillSwitch()
        ks.trip()
        assert ks.reason() == "人工触发急停"

    def test_no_auto_expire(self):
        """急停不会自己恢复：这是与熔断的关键差别。"""
        ks = KillSwitch()
        ks.trip()
        for _ in range(3):
            assert ks.is_tripped()


class TestKillSwitchGuardIntegration:
    def _action(self):
        return Action(agent="t", type=ActionType.GUI, command="点击 确定",
                      target="invoke 确定")

    def test_guard_denies_after_trip(self):
        ks = KillSwitch()
        g = Guard(kill_switch=ks)
        assert g.evaluate(self._action()).decision == Decision.ALLOW
        ks.trip("operator")
        d = g.evaluate(self._action())
        assert d.decision == Decision.DENY
        assert "急停已触发" in d.reason and "operator" in d.reason

    def test_guard_recovers_after_reset(self):
        ks = KillSwitch()
        g = Guard(kill_switch=ks)
        ks.trip()
        assert g.evaluate(self._action()).decision == Decision.DENY
        ks.reset()
        assert g.evaluate(self._action()).decision == Decision.ALLOW

    def test_killswitch_beats_allowlist(self):
        """白名单是"少打扰"的便利，不能盖过人工急停。"""
        ks = KillSwitch()
        ks.trip("急停")
        g = Guard(kill_switch=ks, allowlist=SessionAllowlist([("risk", "low")]))
        d = g.evaluate(self._action())
        assert d.decision == Decision.DENY

    def test_killswitch_blocks_execute(self):
        ks = KillSwitch()
        ks.trip("急停")
        calls = []
        g = Guard(kill_switch=ks,
                  confirm_gate=ConfirmGate(CliConfirmHandler(input_fn=lambda p: "y")))
        r = g.execute(self._action(), executor=lambda a: calls.append(a))
        assert r.decision == Decision.DENY
        assert calls == [] and r.executed is False

    def test_guard_without_killswitch_unchanged(self):
        g = Guard()
        assert g.evaluate(self._action()).decision == Decision.ALLOW

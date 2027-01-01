"""P25 跨会话急停与可选开机自启测试。

覆盖三块：

1. **状态文件读写**（``killswitch_daemon``）：原子写入、目录自建、坏内容容错；
2. **Guard 只读接入**（``killswitch_state``）：默认不读文件；文件说按下即
   在判定链第 0 步 DENY，且文案标明来源是跨会话守护；读不到 / JSON 坏一律
   **fail-open**（不 DENY）——不能因为一个损坏的状态文件把系统锁死；
3. **自启注册**（``autostart``）：只写 HKCU、只删自己那一个值名、默认关闭。
   注册表用假实现注入，**不在真机写任何启动项**。

纯逻辑单测，不触碰真实注册表、不启动热键线程。
"""
import json
import os

import pytest

from ai_action_guard import autostart
from ai_action_guard import killswitch_daemon as kd
from ai_action_guard.guard import Guard
from ai_action_guard.killswitch import KillSwitch
from ai_action_guard.models import Action, ActionType, Decision


# ---------------------------------------------------------------- 夹具

class FakeClock:
    def __init__(self, t: float = 1700000000.0):
        self.t = float(t)

    def __call__(self) -> float:
        return self.t


class FakeKey:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeReg:
    """最小注册表替身：只实现 autostart 用到的 4 个方法。"""

    HKEY_CURRENT_USER = "HKCU"
    KEY_READ = 0x20019
    KEY_SET_VALUE = 0x0002
    REG_SZ = 1

    def __init__(self):
        self.store = {}
        self.opened_paths = []
        self.created_paths = []

    def OpenKey(self, root, path, reserved, access):
        self.opened_paths.append(path)
        return FakeKey()

    def CreateKeyEx(self, root, path, reserved, access):
        self.created_paths.append(path)
        return FakeKey()

    def QueryValueEx(self, key, name):
        if name not in self.store:
            raise FileNotFoundError(name)
        return self.store[name], FakeReg.REG_SZ

    def SetValueEx(self, key, name, reserved, typ, value):
        self.store[name] = value

    def DeleteValue(self, key, name):
        if name not in self.store:
            raise FileNotFoundError(name)
        del self.store[name]


def low_gui_action(name="确定"):
    return Action(type=ActionType.GUI,
                  metadata={"ui_pid": 1, "op": "click", "ui_name": name,
                            "ui_control_type": "Button",
                            "ui_rect_ltbr": [0, 0, 10, 10]})


# ---------------------------------------------------------------- 状态文件

class TestStateFile:
    def test_write_then_read(self, tmp_path):
        p = str(tmp_path / "ks.state")
        assert kd.write_state(True, "热键按下急停", p, pid=999, now=123.0) is True
        data = kd.read_state(p)
        assert data["tripped"] is True
        assert data["reason"] == "热键按下急停"
        assert data["ts"] == 123.0
        assert data["pid"] == 999

    def test_write_creates_parent_dir(self, tmp_path):
        p = str(tmp_path / "deep" / "nested" / "ks.state")
        assert kd.write_state(False, "", p) is True
        assert os.path.isfile(p)

    def test_read_missing_returns_empty(self, tmp_path):
        assert kd.read_state(str(tmp_path / "nope.state")) == {}

    def test_read_corrupt_returns_empty(self, tmp_path):
        p = tmp_path / "bad.state"
        p.write_text("{not json", encoding="utf-8")
        assert kd.read_state(str(p)) == {}

    def test_read_non_dict_returns_empty(self, tmp_path):
        p = tmp_path / "list.state"
        p.write_text("[1, 2, 3]", encoding="utf-8")
        assert kd.read_state(str(p)) == {}

    def test_no_tmp_file_left_behind(self, tmp_path):
        p = str(tmp_path / "ks.state")
        kd.write_state(True, "x", p)
        leftovers = [f for f in os.listdir(tmp_path) if f.endswith(".tmp")]
        assert leftovers == []

    def test_default_state_path_is_user_level(self):
        path = kd.default_state_path()
        assert path.endswith(os.path.join(kd.STATE_DIR_NAME, kd.STATE_FILE_NAME))
        assert "ai-action-guard" in path


class TestStateWriter:
    def test_toggle_semantics(self, tmp_path):
        p = str(tmp_path / "ks.state")
        w = kd.StateWriter(p, clock=FakeClock())
        assert w.tripped is False
        w.toggle()
        assert w.tripped is True
        assert kd.read_state(p)["tripped"] is True
        w.toggle()
        assert w.tripped is False
        assert kd.read_state(p)["tripped"] is False

    def test_trip_and_reset_reasons(self, tmp_path):
        p = str(tmp_path / "ks.state")
        w = kd.StateWriter(p, clock=FakeClock())
        w.trip("手按的")
        assert kd.read_state(p)["reason"] == "手按的"
        w.reset("复位了")
        assert kd.read_state(p)["tripped"] is False
        assert kd.read_state(p)["reason"] == "复位了"


# ---------------------------------------------------------------- Guard 接入

class TestGuardReadsStateFile:
    def test_default_none_reads_nothing(self):
        g = Guard()
        assert g.killswitch_state is None
        assert g._killswitch_active() is False
        assert g._killswitch_deny_reason() is None

    def test_tripped_file_denies_with_clear_reason(self, tmp_path):
        p = str(tmp_path / "ks.state")
        kd.write_state(True, "守护进程热键按下", p)
        g = Guard(killswitch_state=p)
        assert g._killswitch_active() is True
        d = g.evaluate(low_gui_action())
        assert d.decision == Decision.DENY
        assert "跨会话急停" in d.reason
        assert "守护进程热键按下" in d.reason

    def test_reset_file_clears_deny(self, tmp_path):
        p = str(tmp_path / "ks.state")
        kd.write_state(True, "按下", p)
        g = Guard(killswitch_state=p)
        assert g._killswitch_active() is True
        kd.write_state(False, "", p)
        assert g._killswitch_active() is False
        assert g._killswitch_deny_reason() is None

    def test_missing_file_is_not_tripped(self, tmp_path):
        g = Guard(killswitch_state=str(tmp_path / "absent.state"))
        assert g._killswitch_active() is False
        assert g._killswitch_deny_reason() is None

    def test_corrupt_file_fails_open(self, tmp_path):
        p = tmp_path / "bad.state"
        p.write_text("<<<garbage>>>", encoding="utf-8")
        g = Guard(killswitch_state=p and str(p))
        assert g._killswitch_active() is False
        assert g._killswitch_deny_reason() is None

    def test_tripped_false_field_is_not_tripped(self, tmp_path):
        p = str(tmp_path / "ks.state")
        kd.write_state(False, "复位过", p)
        g = Guard(killswitch_state=p)
        assert g._killswitch_active() is False

    def test_cache_updates_when_file_changes(self, tmp_path):
        p = str(tmp_path / "ks.state")
        kd.write_state(False, "", p)
        g = Guard(killswitch_state=p)
        assert g._killswitch_active() is False
        kd.write_state(True, "后按下", p, now=99.0)
        # 内容或 mtime 变化后必须重读，不能被旧缓存钉死
        assert g._killswitch_active() is True
        assert "后按下" in (g._killswitch_deny_reason() or "")

    def test_process_local_killswitch_still_wins(self, tmp_path):
        """进程内开关与状态文件是两路，任一路成立即 DENY。"""
        p = str(tmp_path / "ks.state")
        ks = KillSwitch(hotkey="ctrl+alt+shift+f12")
        ks.trip("进程内按下")
        g = Guard(kill_switch=ks, killswitch_state=p)
        assert g._killswitch_active() is True
        assert "进程内按下" in (g._killswitch_deny_reason() or "")


# ---------------------------------------------------------------- KillSwitch 回调

class TestKillSwitchHotkeyHook:
    def test_default_has_no_hook(self):
        ks = KillSwitch()
        assert ks.on_hotkey is None
        ks.trip("x")
        assert ks.is_tripped() is True

    def test_hook_is_stored(self):
        calls = []
        ks = KillSwitch(on_hotkey=lambda: calls.append(1))
        assert ks.on_hotkey is not None
        ks.on_hotkey()
        assert calls == [1]


# ---------------------------------------------------------------- 自启注册

class TestAutostart:
    def test_default_value_name(self):
        assert autostart.DEFAULT_VALUE_NAME == "AIActionGuardKillSwitch"
        assert "CurrentVersion\\Run" in autostart.RUN_KEY_PATH

    def test_build_command_is_absolute(self):
        cmd = autostart.build_command()
        assert os.path.isabs(autostart.DAEMON_SCRIPT)
        assert "killswitch_daemon.py" in cmd
        assert cmd.startswith('"')

    def test_build_command_with_options(self):
        cmd = autostart.build_command(python_exe=r"C:\py\python.exe",
                                      state_file=r"C:\tmp\ks.state",
                                      hotkey="ctrl+alt+f9")
        assert r"C:\py\python.exe" in cmd
        assert "--state-file" in cmd
        assert "--hotkey" in cmd
        assert "ctrl+alt+f9" in cmd

    def test_enable_then_is_enabled_then_disable(self):
        reg = FakeReg()
        ok, msg = autostart.enable("cmd /c echo hi", reg=reg)
        assert ok is True
        assert autostart.is_enabled(reg=reg) is True
        assert autostart.read_command(reg=reg) == "cmd /c echo hi"
        ok, _ = autostart.disable(reg=reg)
        assert ok is True
        assert autostart.is_enabled(reg=reg) is False

    def test_write_goes_to_hkcu_run_only(self):
        reg = FakeReg()
        autostart.enable("x", reg=reg)
        assert reg.created_paths == [autostart.RUN_KEY_PATH]
        assert all(p == autostart.RUN_KEY_PATH for p in reg.opened_paths
                   if reg.opened_paths)

    def test_disable_missing_is_ok(self):
        reg = FakeReg()
        ok, msg = autostart.disable(reg=reg)
        assert ok is True
        assert "本来就不存在" in msg

    def test_disable_does_not_touch_other_values(self):
        reg = FakeReg()
        reg.store["SomeOtherApp"] = "other.exe"
        autostart.enable("mine", reg=reg)
        autostart.disable(reg=reg)
        assert "SomeOtherApp" in reg.store
        assert autostart.DEFAULT_VALUE_NAME not in reg.store

    def test_enable_rejects_empty_command(self):
        reg = FakeReg()
        ok, msg = autostart.enable("   ", reg=reg)
        assert ok is False
        assert "为空" in msg
        assert reg.store == {}

    def test_status_snapshot(self):
        reg = FakeReg()
        s = autostart.status(reg=reg)
        assert s["enabled"] is False
        assert s["command"] == ""
        autostart.enable("mine", reg=reg)
        s = autostart.status(reg=reg)
        assert s["enabled"] is True
        assert s["command"] == "mine"

    def test_is_enabled_survives_reg_errors(self):
        class BoomReg(FakeReg):
            def OpenKey(self, *a, **kw):
                raise OSError("denied")

        assert autostart.is_enabled(reg=BoomReg()) is False

    def test_enable_surfaces_write_error(self):
        class BoomReg(FakeReg):
            def CreateKeyEx(self, *a, **kw):
                raise OSError("denied")

        ok, msg = autostart.enable("x", reg=BoomReg())
        assert ok is False
        assert "失败" in msg
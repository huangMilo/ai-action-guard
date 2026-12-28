"""P9：急停热键注册链路单测（纯离线，用假 ctypes.windll，绝不注册真实系统热键）。

背景
----
P8 收口时覆盖率报告显示 killswitch.py 仅 56%，缺口全部落在
`install` / `_hotkey_loop` / `uninstall` / `install_default` 这条"真的去注册全局热键"
的链路上（第 110-126、129-151、154-162、177-183 行）。这几段恰恰是安全关键路径：
注册失败要不要继续跑、按下热键能不能立刻 trip、卸载会不会漏掉注销。

本文件不碰真实 DLL：`ctypes.windll` 与 `ctypes.wintypes` 全部替换为内存假对象，
`RegisterHotKey` / `GetMessageW` / `PostThreadMessageW` 都只是记录调用。
"""
from __future__ import annotations

import ctypes
import sys
import threading
import types
import time

import pytest

from ai_action_guard import killswitch as ksmod
from ai_action_guard.killswitch import (
    DEFAULT_HOTKEYS,
    KillSwitch,
    install_default,
    parse_hotkey,
)

_HOTKEY_ID = 0xA1A6  # 与 _hotkey_loop 内部常量一致
_FAKE_TID = 4321


# ---------------------------------------------------------------- 假 ctypes 环境


class _FakeMSG(ctypes.Structure):
    _fields_ = [("message", ctypes.c_uint), ("wParam", ctypes.c_uint),
                ("lParam", ctypes.c_long), ("time", ctypes.c_uint),
                ("pt_x", ctypes.c_long), ("pt_y", ctypes.c_long)]

    last = None

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        type(self).last = self


class _FakeUser32:
    """假 user32：注册表与消息循环全部内存化。"""

    def __init__(self, register_result: int = 1, send_hotkey: bool = False):
        self.register_result = register_result
        self.send_hotkey = send_hotkey
        self.registered: list = []
        self.unregistered: list = []
        self.posted: list = []
        self.getmsg_calls: list = []
        self.quit_evt = threading.Event()
        self._sent_hotkey = False
        self.raise_on_unregister = False
        self.raise_on_post = False

    def RegisterHotKey(self, hwnd, hotkey_id, mods, vk):  # noqa: N802
        self.registered.append((hotkey_id, mods, vk))
        return self.register_result

    def GetMessageW(self, msg_ref, hwnd, msg_filter_min, msg_filter_max):  # noqa: N802
        if self.send_hotkey and not self._sent_hotkey:
            self._sent_hotkey = True
            msg = _FakeMSG.last
            if msg is not None:
                msg.message = ksmod.WM_HOTKEY
                msg.wParam = _HOTKEY_ID
            self.getmsg_calls.append("hotkey")
            return 1
        self.getmsg_calls.append("wait")
        self.quit_evt.wait(3.0)
        self.getmsg_calls.append("quit")
        return 0

    def UnregisterHotKey(self, hwnd, hotkey_id):  # noqa: N802
        if self.raise_on_unregister:
            raise OSError("模拟注销失败")
        self.unregistered.append(hotkey_id)
        return 1

    def PostThreadMessageW(self, tid, msg, wparam, lparam):  # noqa: N802
        if self.raise_on_post:
            raise OSError("模拟投递失败")
        self.posted.append((tid, msg))
        self.quit_evt.set()
        return 1


class _FakeKernel32:
    def GetCurrentThreadId(self):  # noqa: N802
        return _FAKE_TID


@pytest.fixture
def fake_win32(monkeypatch):
    """把 killswitch 依赖的 Windows 侧全部替换为假对象，并伪装平台。"""
    user32 = _FakeUser32()
    kernel32 = _FakeKernel32()
    windll = types.SimpleNamespace(user32=user32, kernel32=kernel32)

    fake_wintypes = types.ModuleType("ctypes.wintypes")
    fake_wintypes.MSG = _FakeMSG
    monkeypatch.setitem(sys.modules, "ctypes.wintypes", fake_wintypes)
    monkeypatch.setattr(ctypes, "wintypes", fake_wintypes, raising=False)
    monkeypatch.setattr(ctypes, "windll", windll, raising=False)
    monkeypatch.setattr(sys, "platform", "win32")

    assert ctypes.windll is windll, "假 windll 未生效，拒绝继续（避免注册真实热键）"
    return user32


def _wait_until(pred, timeout=2.0, interval=0.01):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return True
        time.sleep(interval)
    return pred()


def _join_thread(ks, timeout=2.0):
    t = ks._thread
    if t is not None:
        t.join(timeout=timeout)
    return t


# ---------------------------------------------------------------- parse_hotkey 边界


class TestParseHotkeyEdges:
    def test_multiple_main_keys_rejected(self):
        """"ctrl+f1+f2" 必须报错：多主键会让语义含糊。"""
        with pytest.raises(ValueError) as exc:
            parse_hotkey("ctrl+f1+f2")
        assert "多个主键" in str(exc.value)

    def test_f_key_boundaries(self):
        assert parse_hotkey("f1") == (0, 0x70)
        assert parse_hotkey("f24") == (0, 0x70 + 23)
        with pytest.raises(ValueError):
            parse_hotkey("f0")
        with pytest.raises(ValueError):
            parse_hotkey("f25")

    def test_win_and_control_aliases(self):
        assert parse_hotkey("win+q") == (0x8, ord("Q"))
        assert parse_hotkey("control+q") == (0x2, ord("Q"))

    def test_duplicate_modifier_is_idempotent(self):
        assert parse_hotkey("ctrl+ctrl+f1") == (0x2, 0x70)

    def test_spaces_are_tolerated(self):
        assert parse_hotkey("  ctrl + alt + f1  ") == (0x3, 0x70)

    def test_digit_zero(self):
        assert parse_hotkey("alt+0") == (0x1, ord("0"))

    @pytest.mark.parametrize("bad", ["+", "+ +", "ctrl++", None])
    def test_empty_or_blank_rejected(self, bad):
        with pytest.raises(ValueError):
            parse_hotkey(bad)


# ---------------------------------------------------------------- install 失败路径


class TestInstallFailures:
    def test_non_windows_platform(self, monkeypatch):
        monkeypatch.setattr(sys, "platform", "linux")
        ks = KillSwitch()
        assert ks.install() is False
        assert "非 Windows" in ks.install_error
        assert ks.status()["installed"] is False

    def test_invalid_hotkey_reports_error(self, fake_win32):
        ks = KillSwitch(hotkey="ctrl+f1+f2")
        assert ks.install() is False
        assert "多个主键" in ks.install_error
        assert fake_win32.registered == []

    def test_register_hotkey_conflict(self, fake_win32):
        """RegisterHotKey 返回 0（热键被占用）：install 必须返回 False 并写清原因。"""
        fake_win32.register_result = 0
        ks = KillSwitch(hotkey="ctrl+alt+shift+f12")
        assert ks.install(timeout=2.0) is False
        assert "RegisterHotKey 失败" in ks.install_error
        assert "占用" in ks.install_error
        assert ks.status()["installed"] is False
        # 注册失败不应留下注销动作，也不应把线程挂在消息循环里
        assert len(fake_win32.registered) == 1
        assert fake_win32.unregistered == []
        assert fake_win32.getmsg_calls == []


# ---------------------------------------------------------------- install 成功路径


class TestInstallSuccess:
    def test_register_ok_marks_installed(self, fake_win32):
        ks = KillSwitch(hotkey="ctrl+alt+shift+f11")
        assert ks.install(timeout=2.0) is True
        mods, vk = parse_hotkey("ctrl+alt+shift+f11")
        assert fake_win32.registered == [(_HOTKEY_ID, mods, vk)]
        assert ks.status()["installed"] is True
        assert ks.status()["hotkey"] == "ctrl+alt+shift+f11"
        assert ks._thread_id == _FAKE_TID
        # 二次 install 幂等：不重复注册
        assert ks.install(timeout=2.0) is True
        assert len(fake_win32.registered) == 1
        ks.uninstall()

    def test_hotkey_message_trips_killswitch(self, fake_win32):
        """按下热键 → 消息循环命中 → 立刻 trip，且 reason 写明热键。"""
        fake_win32.send_hotkey = True
        ks = KillSwitch(hotkey="ctrl+alt+shift+f12")
        assert ks.install(timeout=2.0) is True
        assert _wait_until(ks.is_tripped, timeout=2.0), "热键命中后应立刻 trip"
        assert "ctrl+alt+shift+f12" in ks.reason()
        assert "被按下" in ks.reason()
        _join_thread(ks)
        ks.uninstall()
        assert fake_win32.unregistered == [_HOTKEY_ID]

    def test_auto_install_calls_install(self, fake_win32, monkeypatch):
        calls = []
        monkeypatch.setattr(KillSwitch, "install",
                            lambda self, timeout=3.0: calls.append(self.hotkey) or True)
        ks = KillSwitch(hotkey="alt+f9", auto_install=True)
        assert calls == ["alt+f9"]
        assert ks.status()["hotkey"] == "alt+f9"


# ---------------------------------------------------------------- uninstall


class TestUninstall:
    def test_uninstall_posts_quit_and_joins(self, fake_win32):
        ks = KillSwitch()
        assert ks.install(timeout=2.0) is True
        thread = ks._thread
        assert thread is not None and thread.is_alive()
        ks.uninstall()
        assert fake_win32.posted == [(_FAKE_TID, ksmod.WM_QUIT)]
        assert thread.is_alive() is False
        assert ks._thread is None
        assert ks._install_ok is False
        assert fake_win32.unregistered == [_HOTKEY_ID]

    def test_uninstall_without_thread_is_safe(self):
        ks = KillSwitch()
        ks.uninstall()
        assert ks._thread is None
        assert ks.status()["installed"] is False

    def test_trip_state_survives_uninstall(self):
        """卸载热键不影响已触发的急停状态：物理开关失效不等于放行。"""
        ks = KillSwitch()
        ks.trip("人工")
        ks.uninstall()
        assert ks.is_tripped() is True
        assert ks.reason() == "人工"

    def test_unregister_failure_does_not_break_thread(self, fake_win32):
        """注销失败（DLL 异常）必须被吞掉：热键线程不能带着异常死掉。"""
        fake_win32.raise_on_unregister = True
        ks = KillSwitch()
        assert ks.install(timeout=2.0) is True
        thread = ks._thread
        fake_win32.quit_evt.set()
        assert _wait_until(lambda: not thread.is_alive(), timeout=2.0)
        ks.uninstall()
        assert thread.is_alive() is False
        assert ks._thread is None

    def test_post_thread_message_failure_is_swallowed(self, fake_win32):
        """投递 WM_QUIT 抛异常时 uninstall 不能崩，仍要 join 掉线程。"""
        fake_win32.raise_on_post = True
        ks = KillSwitch()
        assert ks.install(timeout=2.0) is True
        thread = ks._thread
        fake_win32.quit_evt.set()  # 先让消息循环自己退出，避免 join 等满超时
        assert _wait_until(lambda: not thread.is_alive(), timeout=2.0)
        ks.uninstall()
        assert fake_win32.posted == []
        assert thread.is_alive() is False
        assert ks._thread is None


# ---------------------------------------------------------------- install_default


class TestInstallDefault:
    def test_first_candidate_wins(self, monkeypatch):
        def fake_install(self, timeout=3.0):
            self._install_ok = self.hotkey == "ctrl+alt+shift+f11"
            if not self._install_ok:
                self.install_error = f"占用: {self.hotkey}"
            return self._install_ok

        monkeypatch.setattr(KillSwitch, "install", fake_install)
        ks, msg = install_default()
        assert ks.hotkey == "ctrl+alt+shift+f11"
        assert ks.status()["installed"] is True
        assert "ctrl+alt+shift+f11" in msg
        assert "已注册" in msg

    def test_all_fail_returns_usable_instance(self, monkeypatch):
        errors = []

        def fake_install(self, timeout=3.0):
            self.install_error = f"占用: {self.hotkey}"
            errors.append(self.hotkey)
            return False

        monkeypatch.setattr(KillSwitch, "install", fake_install)
        ks, msg = install_default()
        assert errors == list(DEFAULT_HOTKEYS), "必须按候选顺序逐个尝试"
        assert ks.hotkey == DEFAULT_HOTKEYS[0]
        assert "注册失败" in msg
        assert DEFAULT_HOTKEYS[-1] in msg
        # 即使没有物理热键，进程内 trip/reset 仍可用
        ks.trip("降级")
        assert ks.is_tripped() is True
        ks.reset()
        assert ks.is_tripped() is False

    def test_default_hotkeys_are_parseable(self):
        for hk in DEFAULT_HOTKEYS:
            mods, vk = parse_hotkey(hk)
            assert mods != 0 and vk > 0

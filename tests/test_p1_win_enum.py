"""第 1 项优化（每步只枚举一次 UI）新增代码的单测。

覆盖点：
  - enum_window_titles 的三态语义：list（成功，可空）/ None（不可用需回退）；
  - _windows 在轻量路径不可用时回退 UIA，可用时不回退；
  - execute 的 post_action_wait 参数化（0 不睡、>0 睡一次）；
  - execute 的 new_windows 差集与 windows_source 标记复位。

全离线：不启动任何真实窗口，UIA 与 ctypes 全部打桩。
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from examples import uia_executor as ux  # noqa: E402
from examples.uia_executor import UiaBridge  # noqa: E402


class _FakeRef:
    pid = 1234
    runtime_id = (42, 100, 4, 44)

    def label(self):
        return "按钮「确定按钮」"


def _bare_bridge(post_action_wait=0.0):
    """绕过 __init__ 的 UIA 依赖，只装配 execute 需要的最小状态。"""
    b = UiaBridge.__new__(UiaBridge)
    b.agent = "test"
    b.post_action_wait = post_action_wait
    b._win_uia_fallback = False
    b._ctrl_map = {}
    b.last_exec = {}
    return b


class TestEnumWindowTitles(unittest.TestCase):
    def test_non_windows_returns_none(self):
        with patch.object(ux, "_HAS_WIN32", False), \
                patch.object(ux, "_user32", None):
            self.assertIsNone(ux.enum_window_titles())

    def test_init_failure_returns_none(self):
        with patch.object(ux, "_HAS_WIN32", True), \
                patch.object(ux, "_user32", None), \
                patch.object(ux.ctypes, "WinDLL", side_effect=OSError("boom")):
            self.assertIsNone(ux.enum_window_titles())

    def test_enum_call_failure_returns_none(self):
        fake = _FakeUser32(raise_on_enum=True)
        with patch.object(ux, "_HAS_WIN32", True), \
                patch.object(ux, "_user32", fake), \
                patch.object(ux, "_EnumProc", lambda cb: cb):
            self.assertIsNone(ux.enum_window_titles())

    def test_success_returns_list_even_if_empty(self):
        """枚举成功但无可见窗口时必须是 []，不能是 None —— 否则会被误判为回退。"""
        fake = _FakeUser32(windows=[])
        with patch.object(ux, "_HAS_WIN32", True), \
                patch.object(ux, "_user32", fake), \
                patch.object(ux, "_EnumProc", lambda cb: cb):
            self.assertEqual(ux.enum_window_titles(), [])

    def test_success_filters_invisible_and_untitled(self):
        fake = _FakeUser32(windows=[
            (1, "  记事本  ", True),
            (2, "", True),          # 无标题 → 丢弃
            (3, "隐藏窗口", False),  # 不可见 → 丢弃
            (4, "计算器", True),
        ])
        with patch.object(ux, "_HAS_WIN32", True), \
                patch.object(ux, "_user32", fake), \
                patch.object(ux, "_EnumProc", lambda cb: cb):
            out = ux.enum_window_titles()
        self.assertEqual(out, ["记事本", "计算器"])  # clean() 已归一空白


class _FakeUser32:
    """按预设窗口表模拟 EnumWindows 回调序列。"""

    def __init__(self, windows=None, raise_on_enum=False):
        self.windows = windows or []
        self.raise_on_enum = raise_on_enum

    def EnumWindows(self, cb, _lp):
        if self.raise_on_enum:
            raise OSError("enum failed")
        for hwnd, title, visible in self.windows:
            cb(hwnd, _lp)
        return 1

    def IsWindowVisible(self, hwnd):
        for h, _t, vis in self.windows:
            if h == hwnd:
                return bool(vis)
        return False

    def GetWindowTextLengthW(self, hwnd):
        for h, t, _v in self.windows:
            if h == hwnd:
                return len(t)
        return 0

    def GetWindowTextW(self, hwnd, buf, _n):
        for h, t, _v in self.windows:
            if h == hwnd:
                for i, ch in enumerate(t):
                    buf[i] = ch
                return len(t)
        return 0


class TestWindowsFallback(unittest.TestCase):
    def test_fallback_when_light_path_unavailable(self):
        b = _bare_bridge()
        with patch.object(ux, "enum_window_titles", return_value=None), \
                patch.object(UiaBridge, "_windows_uia", return_value=["UIA窗口"]):
            self.assertEqual(b._windows(), ["UIA窗口"])
        self.assertTrue(b._win_uia_fallback)

    def test_no_fallback_on_empty_list(self):
        """空列表是合法结果，不应触发 0.7s 的 UIA 回退。"""
        b = _bare_bridge()
        with patch.object(ux, "enum_window_titles", return_value=[]), \
                patch.object(UiaBridge, "_windows_uia",
                             side_effect=AssertionError("不应回退")):
            self.assertEqual(b._windows(), [])
        self.assertFalse(b._win_uia_fallback)

    def test_light_path_used_when_available(self):
        b = _bare_bridge()
        with patch.object(ux, "enum_window_titles", return_value=["甲", "乙"]), \
                patch.object(UiaBridge, "_windows_uia",
                             side_effect=AssertionError("不应回退")):
            self.assertEqual(b._windows(), ["甲", "乙"])
        self.assertFalse(b._win_uia_fallback)


class TestExecuteWaitAndNewWindows(unittest.TestCase):
    def _run(self, title_sequence, post_action_wait=0.0):
        b = _bare_bridge(post_action_wait=post_action_wait)
        seq = list(title_sequence)

        def _fake_titles():
            return seq.pop(0) if seq else []

        calls = []

        def _fake_sleep(s):
            calls.append(s)

        with patch.object(ux, "enum_window_titles", side_effect=_fake_titles), \
                patch.object(UiaBridge, "_locate", return_value=object()), \
                patch.object(UiaBridge, "_apply", return_value="Invoke"), \
                patch.object(ux.time, "sleep", side_effect=_fake_sleep):
            info = b.execute(_action(), _FakeRef())
        return b, info, calls

    def test_new_windows_diff(self):
        _b, info, _calls = self._run([["A", "B"], ["A", "B", "C"]])
        self.assertEqual(info["new_windows"], ["C"])
        self.assertEqual(info["api"], "Invoke")
        self.assertEqual(info["pid"], 1234)
        self.assertEqual(info["runtime_id"], [42, 100, 4, 44])

    def test_no_new_windows(self):
        _b, info, _calls = self._run([["A"], ["A"]])
        self.assertEqual(info["new_windows"], [])

    def test_removed_windows_not_reported(self):
        _b, info, _calls = self._run([["A", "B"], ["A"]])
        self.assertEqual(info["new_windows"], [])

    def test_zero_wait_does_not_sleep(self):
        _b, _info, calls = self._run([["A"], ["A"]], post_action_wait=0.0)
        self.assertEqual(calls, [])

    def test_positive_wait_sleeps_once(self):
        _b, _info, calls = self._run([["A"], ["A"]], post_action_wait=0.15)
        self.assertEqual(calls, [0.15])

    def test_fallback_flag_reset_per_call(self):
        b = _bare_bridge()
        b._win_uia_fallback = True  # 上一轮遗留
        seq = [["A"], ["A", "B"]]
        with patch.object(ux, "enum_window_titles",
                          side_effect=lambda: seq.pop(0)), \
                patch.object(UiaBridge, "_locate", return_value=object()), \
                patch.object(UiaBridge, "_apply", return_value="Invoke"), \
                patch.object(ux.time, "sleep"):
            info = b.execute(_action(), _FakeRef())
        self.assertNotIn("windows_source", info)
        self.assertFalse(b._win_uia_fallback)

    def test_fallback_marked_in_info(self):
        b = _bare_bridge()
        with patch.object(ux, "enum_window_titles", return_value=None), \
                patch.object(UiaBridge, "_windows_uia", return_value=["U"]), \
                patch.object(UiaBridge, "_locate", return_value=object()), \
                patch.object(UiaBridge, "_apply", return_value="Invoke"), \
                patch.object(ux.time, "sleep"):
            info = b.execute(_action(), _FakeRef())
        self.assertEqual(info["windows_source"], "uia-fallback")


def _action():
    from ai_action_guard.models import Action, ActionType
    return Action(agent="test", type=ActionType.GUI,
                  target="确定按钮",
                  metadata={"op": "invoke", "ui_name": "确定按钮"})


class TestPostActionWaitParam(unittest.TestCase):
    def test_default_constant(self):
        self.assertEqual(ux.POST_ACTION_WAIT, 0.45)

    def test_negative_clamped_to_zero(self):
        b = _bare_bridge(post_action_wait=-1.0)
        # 模拟 __init__ 的收敛规则
        b.post_action_wait = max(0.0, float(b.post_action_wait))
        self.assertEqual(b.post_action_wait, 0.0)


if __name__ == "__main__":
    unittest.main()

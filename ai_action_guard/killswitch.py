"""一键掐断（急停）：全局热键触发后，护栏后续所有动作一律 DENY，直到人工复位。

为什么需要
----------
熔断（breaker）是"统计驱动"的：被拒次数到阈值才停，天然有延迟。
急停是"人的意志优先"：一旦按下，不看阈值、不看白名单、不看风险级，立即全停。
这是 P3 的第三件套，也是 GUI 真点击唯一可信的物理保险。

行为约定
--------
1. 触发后 `is_tripped()` 为 True → Guard.evaluate 第一顺位返回 DENY。
2. 只有显式 `reset()` 能恢复；不会自动过期，避免"手抖按了、过 30 秒又自己动起来"。
3. 热键注册失败不抛异常，只返回 False —— 急停不可用时上层必须自己决定是否继续跑。

仅依赖标准库（ctypes 仅 Windows 用于注册全局热键）。
"""
from __future__ import annotations

import ctypes
import sys
import threading
import time
from typing import List, Optional, Tuple

_MOD_ALT = 0x0001
_MOD_CONTROL = 0x0002
_MOD_SHIFT = 0x0004
_MOD_WIN = 0x0008

_MOD_MAP = {"ctrl": _MOD_CONTROL, "control": _MOD_CONTROL,
            "alt": _MOD_ALT, "shift": _MOD_SHIFT, "win": _MOD_WIN}

WM_QUIT = 0x0012
WM_HOTKEY = 0x0312


def parse_hotkey(hotkey: str) -> Tuple[int, int]:
    """把 "ctrl+alt+shift+f12" 解析成 (modifiers, vk)。非法输入抛 ValueError。"""
    parts = [p.strip().lower() for p in str(hotkey or "").split("+") if p.strip()]
    if not parts:
        raise ValueError("热键为空")
    mods = 0
    vk = None
    for p in parts:
        if p in _MOD_MAP:
            mods |= _MOD_MAP[p]
            continue
        if vk is not None:
            raise ValueError(f"热键含多个主键: {hotkey}")
        if len(p) == 1 and p.isalpha():
            vk = ord(p.upper())
        elif p.startswith("f") and p[1:].isdigit() and 1 <= int(p[1:]) <= 24:
            vk = 0x70 + int(p[1:]) - 1
        elif p.isdigit() and 0 <= int(p) <= 9:
            vk = ord(p)
        else:
            raise ValueError(f"无法识别的键: {p}")
    if vk is None:
        raise ValueError(f"热键缺少主键: {hotkey}")
    return mods, vk


class KillSwitch:
    """进程内急停开关 + 可选全局热键。"""

    def __init__(self, hotkey: str = "ctrl+alt+shift+f12", auto_install: bool = False,
                 on_hotkey=None):
        self.hotkey = hotkey
        # 可选热键回调：给定时热键触发改为调用它，不再自动 trip。
        # 用途是让守护进程实现「同一个键按一次急停、再按一次复位」的开关语义；
        # 默认 None 时行为与接入前逐字一致（按一次即 trip）。
        self.on_hotkey = on_hotkey
        self._tripped = False
        self._reason = ""
        self._tripped_at: Optional[float] = None
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        self._thread_id: Optional[int] = None
        self._ready = threading.Event()
        self._install_ok = False
        self.install_error = ""
        if auto_install:
            self.install()

    # ------------------------------------------------------------ 状态

    def trip(self, reason: str = "") -> None:
        with self._lock:
            if not self._tripped:
                self._tripped = True
                self._tripped_at = time.time()
            self._reason = reason or self._reason or "人工触发急停"

    def reset(self, reason: str = "") -> None:
        with self._lock:
            self._tripped = False
            self._reason = reason
            self._tripped_at = None

    def is_tripped(self) -> bool:
        return self._tripped

    def reason(self) -> str:
        return self._reason

    def status(self) -> dict:
        return {"tripped": self._tripped, "reason": self._reason,
                "tripped_at": self._tripped_at, "hotkey": self.hotkey,
                "installed": self._install_ok, "install_error": self.install_error}

    # ------------------------------------------------------------ 全局热键

    def install(self, timeout: float = 3.0) -> bool:
        """注册全局热键；成功返回 True。非 Windows 或注册失败返回 False。"""
        if self._install_ok:
            return True
        if sys.platform != "win32":
            self.install_error = "非 Windows 平台不支持全局热键"
            return False
        try:
            mods, vk = parse_hotkey(self.hotkey)
        except ValueError as exc:
            self.install_error = str(exc)
            return False
        self._ready.clear()
        self._thread = threading.Thread(
            target=self._hotkey_loop, args=(mods, vk), daemon=True,
            name="aag-killswitch")
        self._thread.start()
        self._ready.wait(timeout)
        return self._install_ok

    def _hotkey_loop(self, mods: int, vk: int) -> None:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        self._thread_id = kernel32.GetCurrentThreadId()
        hotkey_id = 0xA1A6
        ok = user32.RegisterHotKey(None, hotkey_id, mods, vk)
        if not ok:
            self.install_error = f"RegisterHotKey 失败（热键可能已被占用）: {self.hotkey}"
            self._ready.set()
            return
        self._install_ok = True
        self._ready.set()
        try:
            import ctypes.wintypes as wintypes
            msg = wintypes.MSG()
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                if msg.message == WM_HOTKEY and msg.wParam == hotkey_id:
                    if self.on_hotkey is not None:
                        try:
                            self.on_hotkey()
                        except Exception:  # noqa: BLE001 - 回调异常不得打死热键线程
                            self.trip(f"热键 {self.hotkey} 被按下")
                        continue
                    self.trip(f"热键 {self.hotkey} 被按下")
        finally:
            try:
                user32.UnregisterHotKey(None, hotkey_id)
            except Exception:  # noqa: BLE001
                pass
            self._install_ok = False

    def uninstall(self) -> None:
        if sys.platform == "win32" and self._thread_id:
            try:
                ctypes.windll.user32.PostThreadMessageW(self._thread_id, WM_QUIT, 0, 0)
            except Exception:  # noqa: BLE001
                pass
        if self._thread is not None:
            self._thread.join(timeout=1.0)
        self._thread = None
        self._install_ok = False


# ---------------------------------------------------------------- 快捷构造

DEFAULT_HOTKEYS: List[str] = ["ctrl+alt+shift+f12", "ctrl+alt+shift+f11",
                              "ctrl+alt+shift+f10"]


def install_default(timeout: float = 3.0) -> Tuple[Optional[KillSwitch], str]:
    """按默认候选顺序尝试注册急停热键；返回 (实例, 说明)。

    全部失败时仍返回实例（进程内 trip/reset 可用），说明里写明原因，
    由上层决定是否在"无物理急停"的情况下继续。
    """
    last_err = ""
    for hk in DEFAULT_HOTKEYS:
        ks = KillSwitch(hotkey=hk)
        if ks.install(timeout):
            return ks, f"急停热键已注册: {hk}"
        last_err = ks.install_error
    return KillSwitch(hotkey=DEFAULT_HOTKEYS[0]), f"急停热键注册失败: {last_err}"

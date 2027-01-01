"""跨会话急停的守护进程：独立进程持热键，状态写文件，任意 Guard 只读。

为什么需要独立进程
------------------
进程内 ``KillSwitch`` 随会话一起消失。agent 一旦跑在另一个进程里，
"当前会话按下急停"就管不住别人（这是 P3 遗留的已知缺口）。守护进程把这个
状态提到进程之外：按一次热键写 ``tripped=true``，任何配置了
``Guard(killswitch_state=...)`` 的实例立刻在判定链第 0 步 DENY。

热键语义：同一个键是开关
------------------------
第一次按下 = 急停，再按一次 = 复位。刻意只用一个组合键——"急停按 A、
复位按 B"的双键设计在真出事的时候想不起来哪个是哪个。

状态文件
--------
默认 ``%LOCALAPPDATA%\\ai-action-guard\\killswitch.state``，内容是 JSON::

    {"tripped": true, "reason": "...", "ts": 1700000000.0, "pid": 1234}

写入走「临时文件 + ``os.replace``」原子替换，避免 Guard 读到半截 JSON。
读取端（``Guard._killswitch_file_state``）解析失败一律按**未触发**处理，
理由见那里的说明。

本模块不写注册表、不设置自启。自启见 ``autostart.py``，默认关闭，
只有显式调用才会写入。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Any, Dict, Optional

# 允许以脚本方式直接运行（自启项里就是这么用的）：把包的父目录挂进 sys.path，
# 否则 ``from ai_action_guard.killswitch import KillSwitch`` 在任意 cwd 下会失败。
if __package__ in (None, ""):  # pragma: no cover - 只在脚本方式运行时走到
    _HERE = os.path.dirname(os.path.abspath(__file__))
    _PARENT = os.path.dirname(_HERE)
    if _PARENT not in sys.path:
        sys.path.insert(0, _PARENT)

from ai_action_guard.killswitch import DEFAULT_HOTKEYS, KillSwitch  # noqa: E402

DEFAULT_HOTKEY = DEFAULT_HOTKEYS[0]
STATE_FILE_NAME = "killswitch.state"
STATE_DIR_NAME = "ai-action-guard"


def default_state_path() -> str:
    """状态文件默认位置：用户级 LocalAppData 下，不写系统目录。"""
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, STATE_DIR_NAME, STATE_FILE_NAME)


def write_state(tripped: bool, reason: str = "", path: Optional[str] = None,
                pid: Optional[int] = None, now: Optional[float] = None) -> bool:
    """原子写入急停状态；成功返回 True。任何异常都吞掉并返回 False。

    写失败不抛异常的理由：守护进程是兜底机制，写不了状态文件时它自己还在，
    把异常打出去会直接结束进程，反而让热键彻底失效。
    """
    target = path or default_state_path()
    payload = {
        "tripped": bool(tripped),
        "reason": str(reason or ""),
        "ts": float(now if now is not None else time.time()),
        "pid": int(pid if pid is not None else os.getpid()),
    }
    tmp = None
    try:
        parent = os.path.dirname(target)
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        tmp = f"{target}.{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, target)
        return True
    except Exception:  # noqa: BLE001
        if tmp:
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except Exception:  # noqa: BLE001
                pass
        return False


def read_state(path: Optional[str] = None) -> Dict[str, Any]:
    """读急停状态；读不到或格式不对返回空 dict（调用方按未触发处理）。"""
    target = path or default_state_path()
    try:
        with open(target, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


class StateWriter:
    """守护进程侧的状态机：进程内布尔值与状态文件保持同步。

    单独抽出来是为了可测——热键线程本身依赖 Windows 消息循环，
    不好在单测里跑，而"按下 → 翻转 → 落盘"这段逻辑可以纯逻辑验证。
    """

    def __init__(self, path: Optional[str] = None, clock=None):
        self.path = path or default_state_path()
        self._clock = clock or time.time
        self.tripped = False

    def trip(self, reason: str = "热键按下急停") -> bool:
        self.tripped = True
        return self._flush(reason)

    def reset(self, reason: str = "") -> bool:
        self.tripped = False
        return self._flush(reason)

    def toggle(self, reason_trip: str = "热键按下急停",
               reason_reset: str = "热键按下复位") -> bool:
        """同一个键的开关语义：已触发则复位，未触发则急停。"""
        if self.tripped:
            return self.reset(reason_reset)
        return self.trip(reason_trip)

    def _flush(self, reason: str) -> bool:
        return write_state(self.tripped, reason, self.path, now=self._clock())


def daemon_main(hotkey: str = DEFAULT_HOTKEY, state_file: Optional[str] = None,
                ready_timeout: float = 3.0) -> int:
    """守护进程主循环。返回 0=正常退出，2=热键注册失败。

    启动时先落一次 ``tripped=false``：上一次异常退出可能留下 ``tripped=true``，
    不主动复位会让系统开机就处于"急停中"且没人知道为什么。
    """
    writer = StateWriter(state_file)
    writer.reset("守护进程启动，状态复位")

    def _on_hotkey() -> None:
        writer.toggle()

    ks = KillSwitch(hotkey=hotkey, on_hotkey=_on_hotkey)
    if not ks.install(ready_timeout):
        writer.reset(f"热键注册失败: {ks.install_error}")
        return 2
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:  # pragma: no cover - 交互式退出
        pass
    finally:
        ks.uninstall()
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="ai_action_guard.killswitch_daemon",
        description="跨会话急停守护：全局热键按下即写状态文件，再按一次复位")
    ap.add_argument("--hotkey", default=DEFAULT_HOTKEY,
                    help=f"全局热键，默认 {DEFAULT_HOTKEY}")
    ap.add_argument("--state-file", default=None,
                    help="状态文件路径，默认 %LOCALAPPDATA%\\ai-action-guard\\killswitch.state")
    ap.add_argument("--ready-timeout", type=float, default=3.0,
                    help="热键注册等待秒数")
    args = ap.parse_args(argv)
    return daemon_main(args.hotkey, args.state_file, args.ready_timeout)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
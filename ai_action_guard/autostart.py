"""可选开机自启：把急停守护写进**当前用户**的 Run 项。

设计立场（三条，任何一条被改都算安全回退）
------------------------------------------
1. **默认关闭、零自动调用**。本模块只在被显式调用时读写注册表；``import``
   本身不产生任何副作用，包初始化也不会调用它。是否自启由老板决定。
2. **只写 HKCU**（``HKEY_CURRENT_USER\\...\\Run``）。用户级自启不需要管理员，
   也不碰 ``HKLM`` / 计划任务 / 服务——"改系统启动项"这件事必须限制在最小、
   最可见的范围内，且随时能在任务管理器的"启动"页看到和关掉。
3. **只删自己那一个值名**。``disable()`` 不会遍历、不会清理别的启动项。

失败不抛异常，统一返回 ``(是否成功, 说明)``，由调用方决定怎么提示。
"""
from __future__ import annotations

import os
import sys
from typing import Any, Optional, Tuple

RUN_KEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
DEFAULT_VALUE_NAME = "AIActionGuardKillSwitch"

# 守护进程脚本的绝对路径：Run 项在开机时不保证 cwd，必须写死绝对路径
DAEMON_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "killswitch_daemon.py")


def _winreg():
    """懒导入 winreg：非 Windows 平台 import 本模块也不会炸。"""
    import winreg  # noqa: PLC0415 - 必须延迟到调用时
    return winreg


def build_command(python_exe: Optional[str] = None,
                  state_file: Optional[str] = None,
                  hotkey: Optional[str] = None) -> str:
    """构造自启命令行：``"<python>" "<daemon.py>" [--hotkey ...] [--state-file ...]``。

    默认用当前解释器的绝对路径与守护脚本的绝对路径，保证开机时 cwd 任意也能起来。
    """
    exe = python_exe or sys.executable or "python"
    parts = [f'"{exe}"', f'"{DAEMON_SCRIPT}"']
    if hotkey:
        parts += ["--hotkey", str(hotkey)]
    if state_file:
        parts += ["--state-file", str(state_file)]
    return " ".join(parts)


def is_enabled(value_name: str = DEFAULT_VALUE_NAME, reg: Any = None) -> bool:
    """当前用户是否已配置自启。任何异常都按"未启用"返回。"""
    try:
        r = reg or _winreg()
    except Exception:  # noqa: BLE001
        return False
    try:
        with r.OpenKey(r.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, r.KEY_READ) as key:
            value, _ = r.QueryValueEx(key, value_name)
        return bool(value)
    except Exception:  # noqa: BLE001
        return False


def read_command(value_name: str = DEFAULT_VALUE_NAME, reg: Any = None) -> str:
    """读回已配置的自启命令；没有则返回空串。用于核对与排障。"""
    try:
        r = reg or _winreg()
    except Exception:  # noqa: BLE001
        return ""
    try:
        with r.OpenKey(r.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, r.KEY_READ) as key:
            value, _ = r.QueryValueEx(key, value_name)
        return str(value or "")
    except Exception:  # noqa: BLE001
        return ""


def enable(command: Optional[str] = None,
           value_name: str = DEFAULT_VALUE_NAME,
           reg: Any = None) -> Tuple[bool, str]:
    """写入自启项。返回 ``(是否成功, 说明)``。

    **只在显式调用时执行**；本模块不提供任何自动触发路径。
    """
    cmd = command if command is not None else build_command()
    if not str(cmd).strip():
        return False, "启动命令为空，未写入"
    try:
        r = reg or _winreg()
    except Exception as exc:  # noqa: BLE001
        return False, f"当前平台不支持注册表自启: {exc}"
    try:
        with r.CreateKeyEx(r.HKEY_CURRENT_USER, RUN_KEY_PATH, 0,
                           r.KEY_SET_VALUE) as key:
            r.SetValueEx(key, value_name, 0, r.REG_SZ, str(cmd))
        return True, f"已写入自启项 {value_name}: {cmd}"
    except Exception as exc:  # noqa: BLE001
        return False, f"写入自启项失败: {exc}"


def disable(value_name: str = DEFAULT_VALUE_NAME,
            reg: Any = None) -> Tuple[bool, str]:
    """删除自启项（只删自己那一个值名）。返回 ``(是否成功, 说明)``。"""
    try:
        r = reg or _winreg()
    except Exception as exc:  # noqa: BLE001
        return False, f"当前平台不支持注册表自启: {exc}"
    try:
        with r.OpenKey(r.HKEY_CURRENT_USER, RUN_KEY_PATH, 0,
                       r.KEY_SET_VALUE) as key:
            r.DeleteValue(key, value_name)
        return True, f"已删除自启项 {value_name}"
    except FileNotFoundError:
        return True, f"自启项 {value_name} 本来就不存在，无需删除"
    except Exception as exc:  # noqa: BLE001
        return False, f"删除自启项失败: {exc}"


def status(value_name: str = DEFAULT_VALUE_NAME, reg: Any = None) -> dict:
    """自启现状快照，供 CLI / 交接文档核对。"""
    enabled = is_enabled(value_name, reg)
    return {"value_name": value_name, "enabled": enabled,
            "command": read_command(value_name, reg) if enabled else "",
            "run_key": RUN_KEY_PATH, "default_command": build_command()}
"""系统回收站删除执行器（Windows）。

为什么单独一个模块：`BackupManager.recycle()` 做的是**本地可还原副本**（把目标或副本
留在 `<backup_dir>/recycle/`），它没有、也不应该把文件送进 Windows 系统回收站。
「删除后能从资源管理器里还原」是**执行器侧**的语义，接入方真删时用的 `os.remove` /
`shutil.rmtree` 在 Windows 上是物理销毁，不进系统回收站（P1 删除链路实盘报告第 9 节
第 1 条剩余风险）。本模块给生产接入方一个可直接复用的实现。

实现选择：零第三方依赖，走 PowerShell + `Microsoft.VisualBasic.FileIO`，优先用
`RecycleOption.SendToRecycleBin` 让系统自己搬运（系统回收站才有「还原」按钮，
私有目录 `move` 不算）。装了 `send2trash` 的接入方也可以直接用那个库，语义等价。

三条纪律：

1. **路径走环境变量传参**，不拼进命令行字符串。文件名里的 ``'`` / ``` ` ``` / ``$`` /
   ``;`` / ``&`` 在 PowerShell 里都是元字符，拼字符串就等于给自己开一个命令注入口。
2. **失败要如实返回**：不存在、非 Windows、超时、PowerShell 报错、以及最阴的
   「回 0 但文件还在」，全部落 `ok=False` 并按 `reason` 区分，不要假装删成功。
3. **仍兵底线检查**：盘符根目录与系统核心路径直接拒绝。Guard 才是判定层，这里只是
   执行器侧的兜底——它们不该同时失效。

用法::

    from ai_action_guard.recycle_bin import send_to_recycle_bin

    result = send_to_recycle_bin(r"D:\\tmp\\old.log")
    if not result.ok:
        raise RuntimeError(f"删除失败（{result.reason}）：{result.detail}")
"""
from __future__ import annotations

import os
import subprocess
import time
from dataclasses import dataclass, field
from typing import Optional, Tuple

__all__ = [
    "RecycleResult",
    "is_supported",
    "send_to_recycle_bin",
    "recycle_bin_contains",
    "FORBIDDEN_PREFIXES",
]

# 执行器侧的兜底拒绝名单：与 Guard 的 WINDOWS_BLACKLIST 同源，但**不能**替代它。
# 这一层只保证「即使判定层被绕过，一个手滑的 rm -rf C:\ 也不会真把系统目录送走」。
FORBIDDEN_PREFIXES: Tuple[str, ...] = (
    r"c:\windows",
    r"c:\program files",
    r"c:\program files (x86)",
    r"c:\programdata",
)

_PS_DELETE = (
    "$ErrorActionPreference='Stop';"
    "Add-Type -AssemblyName Microsoft.VisualBasic;"
    "$t=$env:AAG_RECYCLE_TARGET;"
    "if(Test-Path -LiteralPath $t -PathType Container){"
    "[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory("
    "$t,[Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs,"
    "[Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin)"
    "}else{"
    "[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile("
    "$t,[Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs,"
    "[Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin)"
    "}"
)

# 枚举回收站，判断某个原始路径是否真的躺在里面。
# 0xA = RecycleBin 虚拟目录；GetDetailsOf(item, 1) 是「原位置」列。
# 两处实测坑：
# 1) 常量用 AAG_HIT / AAG_MISS 而不是 FOUND / NOTFOUND——后者是子串关系，
#    `"FOUND" in "NOTFOUND"` 为真，会让「没删也报回收站里有」的假阳性混进取证；
# 2) 回收站里文件条目的 Name 不带扩展名（rb_e1_121413.txt 显示为 rb_e1_121413），
#    只比全名会漏判文件、却能命中目录，所以要同时比对「去扩展名的基名」。
_PS_CONTAINS = (
    "$ErrorActionPreference='Stop';"
    "$t=$env:AAG_RECYCLE_TARGET;"
    "$base=[System.IO.Path]::GetFileNameWithoutExtension($t);"
    "$leaf=[System.IO.Path]::GetFileName($t);"
    "$dir=[System.IO.Path]::GetDirectoryName($t);"
    "$shell=New-Object -ComObject Shell.Application;"
    "$rb=$shell.Namespace(0xA);"
    "$hit=$false;"
    "foreach($i in @($rb.Items())){"
    "$loc=$rb.GetDetailsOf($i,1);"
    "if(-not $loc){continue}"
    "if($loc -ine $dir){continue}"
    "if(($i.Name -ieq $leaf) -or ($i.Name -ieq $base)){$hit=$true;break}"
    "};"
    "if($hit){'AAG_HIT'}else{'AAG_MISS'}"
)


@dataclass
class RecycleResult:
    """一次系统回收站删除的结果。`ok=True` 才算真删成功。"""

    ok: bool
    path: str
    method: str = "vb-fileio-recycle"
    reason: str = ""
    detail: str = ""
    disappeared: bool = False
    returncode: Optional[int] = None
    elapsed: float = 0.0
    extra: dict = field(default_factory=dict)

    def __bool__(self) -> bool:  # 让 `if result:` 读起来像直觉
        return self.ok

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "path": self.path,
            "method": self.method,
            "reason": self.reason,
            "detail": self.detail,
            "disappeared": self.disappeared,
            "returncode": self.returncode,
            "elapsed": round(self.elapsed, 3),
            **({"extra": self.extra} if self.extra else {}),
        }


def is_supported(platform_name: Optional[str] = None) -> bool:
    """当前平台是否支持系统回收站（只有 Windows 有）。"""
    if platform_name is not None:
        return platform_name.lower().startswith("win")
    return os.name == "nt"


def _is_drive_root(path: str) -> bool:
    drive, tail = os.path.splitdrive(path)
    return bool(drive) and tail in ("", "\\", "/")


def _refuse(path: str) -> Optional[str]:
    """执行器侧的兜底拒绝，返回拒绝原因（空 = 放行）。"""
    if _is_drive_root(path):
        return "refused_drive_root"
    low = path.replace("/", "\\").lower()
    for prefix in FORBIDDEN_PREFIXES:
        if low == prefix or low.startswith(prefix + "\\"):
            return "refused_system_path"
    return None


def _run_ps(script: str, target: str, timeout: float) -> Tuple[Optional[subprocess.CompletedProcess], str]:
    """跑一段 PowerShell，目标路径经环境变量传入。返回 (proc, 错误说明)。"""
    env = dict(os.environ)
    env["AAG_RECYCLE_TARGET"] = target
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-Command", script],
            capture_output=True, text=True, errors="replace", timeout=timeout, env=env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, "timeout"
    except (OSError, subprocess.SubprocessError) as exc:  # pragma: no cover - 环境异常
        return None, f"spawn_failed: {exc}"
    return proc, ""


def send_to_recycle_bin(path: str, timeout: float = 60.0,
                        platform_name: Optional[str] = None) -> RecycleResult:
    """把一个文件/目录送进 Windows 系统回收站。

    参数：
    - `path`：目标路径，相对路径会先转绝对路径（cwd 漂移是这套代码踩过的老坑）。
    - `timeout`：秒。超时按失败处理——`OnlyErrorDialogs` 在极端情况下仍可能弹窗卡住，
      宁可杀掉进程报错，也不让 agent 的主循环悬在这里。
    - `platform_name`：测试注入用，生产不要传。

    返回 `RecycleResult`；`ok=True` 的判定是「PowerShell 返回 0 **且** 原路径确实消失」，
    光看返回码会被「假删除」骗过去（回 0 但文件还在，第 8 节删除后校验同一课）。
    """
    started = time.monotonic()
    if not path or not isinstance(path, str):
        return RecycleResult(False, str(path), reason="empty_path", detail="path 为空")

    target = os.path.abspath(path)
    base = RecycleResult(False, target)

    if not is_supported(platform_name):
        base.reason = "unsupported_platform"
        base.detail = "只有 Windows 有系统回收站；非 Windows 请用备份目录副本回滚"
        return base

    refused = _refuse(target)
    if refused:
        base.reason = refused
        base.detail = "执行器兜底拒绝：盘符根目录/系统核心路径不送回收站"
        return base

    if not os.path.exists(target):
        base.reason = "not_found"
        base.detail = f"路径不存在: {target}"
        return base

    proc, err = _run_ps(_PS_DELETE, target, timeout)
    base.elapsed = time.monotonic() - started
    if proc is None:
        base.reason = err
        base.detail = f"PowerShell 未能完成（{err}）"
        return base

    base.returncode = proc.returncode
    base.disappeared = not os.path.exists(target)
    if proc.returncode != 0:
        base.reason = "powershell_error"
        base.detail = (proc.stderr or proc.stdout or "")[-800:]
        return base
    if not base.disappeared:
        # 最阴的一种：命令回 0，目标还在。不能记成功。
        base.reason = "not_disappeared"
        base.detail = "PowerShell 返回 0，但原路径仍存在（疑似静默失败/被占用）"
        return base

    base.ok = True
    base.reason = "ok"
    return base


def recycle_bin_contains(path: str, timeout: float = 60.0,
                         platform_name: Optional[str] = None) -> Optional[bool]:
    """查回收站里是否存在该原始路径的条目。

    返回 True=在回收站里 / False=不在 / None=无法判定（非 Windows、枚举失败、超时）。
    用于实盘取证：证明删除不是物理销毁，也不是搬进了某个私有目录。

    取证粒度是「路径级」而不是「文件级」：回收站条目只暴露原位置+名称，没有唯一 ID，
    所以同名同目录的历史条目会和本轮条目无法区分。做对照实验时请用带时间戳的唯一文件名，
    否则「本轮没删」也可能被历史同名条目误判成在回收站里。
    """
    if not is_supported(platform_name):
        return None
    target = os.path.abspath(path)
    proc, _err = _run_ps(_PS_CONTAINS, target, timeout)
    if proc is None or proc.returncode != 0:
        return None
    out = (proc.stdout or "").strip()
    if "AAG_HIT" in out:
        return True
    if "AAG_MISS" in out:
        return False
    return None

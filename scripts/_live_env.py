"""实盘脚本共用环境解析：仓库根、Node/npx 定位、stdout 编码。

设计原则：脚本可被任意工作目录下的解释器调用，不写死安装路径。
- 仓库根：由本文件位置推导（scripts/ 的上一级）。
- Node：优先读环境变量 ``AIAG_NODE_DIR``（含 npx 的目录），其次 ``AIAG_NPX``
  直接指定可执行文件；都没给时退回 PATH 查找。
"""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Dict, Optional

ENV_NODE_DIR = "AIAG_NODE_DIR"
ENV_NPX = "AIAG_NPX"


def repo_root() -> Path:
    """返回仓库根目录（scripts/ 的上一级）。"""
    return Path(__file__).resolve().parents[1]


def ensure_repo_on_path() -> Path:
    """把仓库根塞进 sys.path，供 import ai_action_guard。"""
    root = repo_root()
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    return root


def init_stdout() -> None:
    """Windows 控制台按 UTF-8 输出，避免中文乱码。"""
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):  # 非 TTY 或被替换过的流
        pass


def node_dir() -> Optional[str]:
    """返回显式指定的 Node 目录；未指定则 None。"""
    d = os.environ.get(ENV_NODE_DIR, "").strip()
    return d or None


def npx_path() -> str:
    """定位 npx 可执行文件；找不到返回空串。"""
    explicit = os.environ.get(ENV_NPX, "").strip()
    if explicit and Path(explicit).exists():
        return explicit

    d = node_dir()
    if d:
        for name in ("npx.cmd", "npx"):
            cand = Path(d) / name
            if cand.exists():
                return str(cand)

    for name in ("npx.cmd", "npx"):
        found = shutil.which(name)
        if found:
            return found
    return ""


def require_npx() -> str:
    """取 npx 路径，取不到时抛出带排查提示的异常。"""
    path = npx_path()
    if not path:
        raise RuntimeError(
            "找不到 npx：请设置环境变量 "
            f"{ENV_NODE_DIR}=<含 npx.cmd 的 Node 目录> 或 {ENV_NPX}=<npx 完整路径>，"
            "或确保 Node 已加入 PATH。"
        )
    return path


def subprocess_env() -> Dict[str, str]:
    """子进程环境：显式给了 Node 目录时把该目录前插到 PATH。"""
    d = node_dir()
    if not d:
        return {}
    return {"PATH": d + os.pathsep + os.environ.get("PATH", "")}
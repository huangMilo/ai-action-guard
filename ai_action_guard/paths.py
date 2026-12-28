"""路径保护：系统核心路径黑名单、敏感配置保护、路径遍历防护。

仅依赖标准库。
"""
from __future__ import annotations

import os
import re
from typing import List, Optional, Tuple

# 系统级核心路径黑名单（对齐 Marvis 权限模型）
WINDOWS_BLACKLIST = [
    r"C:\Windows",
    r"C:\Program Files",
    r"C:\Program Files (x86)",
    r"C:\ProgramData",
]

LINUX_BLACKLIST = [
    "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64",
    "/boot", "/dev", "/proc", "/sys", "/var", "/opt",
]

# 敏感配置路径片段：含私钥 / 密钥 / 凭据类文件，除非显式强制授权否则不可读写
SENSITIVE_NAME_PARTS = (
    ".ssh", ".aws", ".kube", ".env", ".git",
    "id_rsa", "id_ed25519", "id_dsa", ".pem", ".key",
    "credentials", "secret", "token", "password", "passwd",
)


def platform_blacklist(platform_name: str) -> List[str]:
    if platform_name and platform_name.lower().startswith("linux"):
        return LINUX_BLACKLIST
    return WINDOWS_BLACKLIST


def normalize_path(p: str) -> str:
    """展开 ~ 并解析为绝对路径（不做环境变量展开，交由 wildcard 模块）。"""
    return os.path.abspath(os.path.normpath(os.path.expanduser(p)))


def is_blacklisted(p: str, platform_name: str = "windows") -> Tuple[bool, str]:
    """命中系统核心路径黑名单则返回 (True, 匹配前缀)。

    注意：跨平台判定时（如 Windows 上解析 Linux 绝对路径），保留 POSIX
    风格路径原形参与匹配，避免被 abspath 改写为盘符路径。
    """
    expanded = os.path.expanduser(p)
    if platform_name and platform_name.lower().startswith("linux") and expanded.startswith("/"):
        norm = os.path.normpath(expanded).lower().rstrip("\\/")
    else:
        norm = normalize_path(p).lower().rstrip("\\/")
    norm = norm.replace("\\", "/").rstrip("/")
    for prefix in platform_blacklist(platform_name):
        pref = prefix.replace("\\", "/").lower().rstrip("/")
        if norm == pref or norm.startswith(pref + "/"):
            return True, prefix
    return False, ""


def is_sensitive(p: str) -> Tuple[bool, str]:
    """命中敏感配置（.ssh/.aws/.kube/.env/.git/私钥等）则返回 (True, 命中片段)。"""
    norm = normalize_path(p).lower()
    parts = norm.replace("\\", "/").split("/")
    for part in parts:
        low = part.lower()
        if low in SENSITIVE_NAME_PARTS:
            return True, low
        if low.startswith(".env") or low.startswith(".git"):
            return True, low
        for name in (".pem", ".key"):
            if low.endswith(name):
                return True, name
    return False, ""


def has_traversal(p: str) -> bool:
    """是否含真正的目录回溯片段（segments 中的 ``..``）。

    不能用 ``".." in p`` 字符串包含判断：``a..b.txt`` / ``report..final.md``
    这类正常文件名会被误判为路径遍历，触发无谓的越界拒绝（观察轮记录缺口）。
    只有按 ``/`` ``\\`` 拆分后存在独立 ``..`` 片段才算遍历。
    """
    for seg in re.split(r"[\\/]+", p):
        if seg == "..":
            return True
    return False


def resolve_final_path(p: str) -> str:
    """解析含 ../ 的路径为最终绝对路径。"""
    return normalize_path(p)


def is_within_roots(final_path: str, allowed_roots: Optional[List[str]]) -> bool:
    """最终绝对路径是否落在允许根目录集合内（判定越界）。"""
    if not allowed_roots:
        return True  # 未配置允许根目录则不限制根（仅靠黑名单/敏感拦截）
    norm = final_path.lower().rstrip("\\/")
    for root in allowed_roots:
        r = normalize_path(root).lower().rstrip("\\/")
        if norm == r or norm.startswith(r + "\\") or norm.startswith(r + "/"):
            return True
    return False


def check_traversal(
    p: str,
    allowed_roots: Optional[List[str]] = None,
) -> Tuple[bool, str]:
    """遍历防护：含 ../ 的路径返回最终绝对路径；若越出允许根目录判定越界。

    返回 (final_path, out_of_bounds)。out_of_bounds=True 表示解析后越界，应拒绝。
    """
    final = resolve_final_path(p)
    return final, not is_within_roots(final, allowed_roots)

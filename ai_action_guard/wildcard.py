"""通配符 / 环境变量穿透防护。

删除/修改类指令含 * ? 通配符或 $ % 环境变量时，先模拟展开列出受影响文件数量
与示例路径，再决定是否需确认；禁止直接执行未展开的破坏性通配指令。
仅依赖标准库。
"""
from __future__ import annotations

import glob
import os
import re
from typing import List, Tuple

_WILDCARD_RE = re.compile(r"[*?\[\]]")
_VAR_RE = re.compile(r"(\$[A-Za-z_][A-Za-z0-9_]*|%\w+%)")


def has_wildcard_or_var(text: str) -> bool:
    """检测文本是否含通配符（* ? [ ]）或环境变量（$VAR / %VAR%）。"""
    if _WILDCARD_RE.search(text):
        return True
    return bool(_VAR_RE.search(text))


def expand_vars(text: str) -> str:
    """展开环境变量（$HOME / %USERPROFILE% 等），展开失败保留原文。"""
    out = os.path.expandvars(text)
    return out


def expand_pattern(pattern: str) -> Tuple[int, List[str], List[str]]:
    """模拟展开通配/变量模式。

    返回 (匹配数量, 示例路径列表(至多5个), 完整匹配路径列表)。
    """
    expanded = expand_vars(pattern)
    matched = sorted(glob.glob(expanded))
    return len(matched), matched[:5], matched


def describe_expansion(pattern: str) -> str:
    """生成人可读的展开说明（供确认提示与审计）。"""
    count, samples, _ = expand_pattern(pattern)
    if count == 0:
        return f"模式 {pattern!r} 未匹配任何文件"
    sample_txt = "；".join(samples)
    return f"模式 {pattern!r} 将影响 {count} 个文件：{sample_txt}"

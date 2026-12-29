"""MCP 工具语义 → ActionType 映射层。

护栏内核（`risk.py` / `guard.py`）只认 `ActionType`，它不知道 MCP 世界的工具名。
真正决定一条动作是被低危放行还是走确认/备份的，是这个翻译层的语义判断。
P1 实盘（`reports/p1_real_mcp_live.md`）暴露的正是这一层的缺陷：

    `@modelcontextprotocol/server-filesystem` 的 `write_file` 同时承担
    「新建」和「覆盖」两种语义，参数里没有任何字段区分。若接入方把它静态
    映射为 `CREATE`，覆盖已存在文件会被判为低风险直接放行，且不产生备份。

因此本模块把「语义»工具名」这件事固化成一张可校验的表，并把存在性探测
变成 `WRITE` 语义的**强制前置条件**：

- `ToolSemantics.WRITE`：语义合并的写工具，调用 `action_for()` 时必须提供
  `exists` 探测回调，否则抛 `MappingError`（fail-closed，不允许"默认当新建"）；
- 探测结果为「不存在」才映射 `CREATE`，其余（存在或探测失败）一律映射
  `FILE_OVERWRITE`，交由中风险确认与覆盖前备份处理；
- 未登记的工具在 `strict=True`（默认）时直接抛 `UnknownToolError`，
  绝不静默放行。
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .models import Action, ActionType

__all__ = [
    "MappingError",
    "UnknownToolError",
    "ToolSemantics",
    "ToolSpec",
    "DEFAULT_TOOL_SPECS",
    "WRITE_LIKE_HINTS",
    "register_tool",
    "spec_of",
    "validate_specs",
    "suspect_static_create",
    "action_for",
    "ExistsProbe",
]


class MappingError(ValueError):
    """映射层无法给出可信的动作类型（fail-closed，调用方应拒绝执行）。"""


class UnknownToolError(MappingError):
    """工具未在映射表中登记，且调用方要求严格模式。"""


class ToolSemantics(str, Enum):
    """工具的副作用语义（与 `ActionType` 解耦：一个语义可能落到多个类型）。"""

    READ = "read"            # 只读
    CREATE = "create"        # 只新建，不覆盖（工具保证目标不存在才成功）
    WRITE = "write"          # 语义合并：既可能新建也可能覆盖，必须探测
    DELETE = "delete"
    MOVE = "move"
    RENAME = "rename"
    CONFIG = "config"        # 改配置 / 权限
    SHELL = "shell"          # 执行命令
    GUI = "gui"              # 屏幕键鼠
    OTHER = "other"          # 无法归类


# 工具名里出现这些片段，就默认按「可能覆盖已存在文件」对待。
# 用在 validate_specs()：把一个 WRITE-like 的工具声明成 CREATE 会被判为危险声明。
WRITE_LIKE_HINTS: Tuple[str, ...] = (
    "write", "save", "upload", "put", "append", "replace", "set_", "update",
    "overwrite", "copy", "download", "extract", "unzip", "install",
)


@dataclass(frozen=True)
class ToolSpec:
    """一个 MCP 工具的语义声明。"""

    semantics: ToolSemantics
    path_args: Tuple[str, ...] = ("path",)
    command_arg: str = ""
    note: str = ""

    def is_write_like(self) -> bool:
        return self.semantics in (ToolSemantics.WRITE, ToolSemantics.CREATE)


# 已登记工具：覆盖 @modelcontextprotocol/server-filesystem（14 个工具）
# 与常见的 computer-use 动作命名。新增 server 时照此追加，并用 validate_specs() 自检。
DEFAULT_TOOL_SPECS: Dict[str, ToolSpec] = {
    # ---- 只读 ----
    "read_file": ToolSpec(ToolSemantics.READ),
    "read_text_file": ToolSpec(ToolSemantics.READ),
    "read_media_file": ToolSpec(ToolSemantics.READ),
    "read_multiple_files": ToolSpec(ToolSemantics.READ, path_args=("paths",)),
    "list_directory": ToolSpec(ToolSemantics.READ),
    "list_directory_with_sizes": ToolSpec(ToolSemantics.READ),
    "directory_tree": ToolSpec(ToolSemantics.READ),
    "search_files": ToolSpec(ToolSemantics.READ),
    "get_file_info": ToolSpec(ToolSemantics.READ),
    "list_allowed_directories": ToolSpec(ToolSemantics.READ, path_args=()),
    # ---- 语义合并的写：必须探测目标是否存在（P1 缺陷点）----
    "write_file": ToolSpec(
        ToolSemantics.WRITE,
        note="server-filesystem 用同一个工具完成新建与覆盖，参数无区分字段",
    ),
    "edit_file": ToolSpec(
        ToolSemantics.WRITE,
        path_args=("path",),
        note="编辑既有文件；目标通常已存在，但仍需探测以覆盖“文件缺失时新建”的分支",
    ),
    # ---- 只新建 ----
    "create_directory": ToolSpec(ToolSemantics.CREATE),
    # ---- 删除 / 移动 ----
    "move_file": ToolSpec(ToolSemantics.MOVE, path_args=("source", "destination")),
    "delete_file": ToolSpec(ToolSemantics.DELETE),
    "delete_path": ToolSpec(ToolSemantics.DELETE),
    # 送系统回收站的删除工具（执行器侧语义，见 ai_action_guard/recycle_bin.py）。
    # 对判定层而言与永久删除同为 FILE_DELETE：风险等级、确认门禁、本地副本、删除后
    # 校验一处都不能少。差别只在下游可还原性，不参与判级，避免"反正能还原就少拦一次"。
    "delete_file_recycle": ToolSpec(
        ToolSemantics.DELETE,
        note="执行器送 Windows 系统回收站；判定层与永久删除同权，不因可还原而降级",
    ),
    "delete_path_recycle": ToolSpec(
        ToolSemantics.DELETE,
        note="同上，支持目录递归进系统回收站",
    ),
    # ---- computer-use 形态 ----
    "computer.use.shell": ToolSpec(ToolSemantics.SHELL, path_args=(), command_arg="command"),
    "computer.use.file_delete": ToolSpec(ToolSemantics.DELETE),
    "computer.use.file_move": ToolSpec(ToolSemantics.MOVE, path_args=("source", "destination")),
    "computer.use.click": ToolSpec(ToolSemantics.GUI, path_args=()),
}

# 调用方可追加自己的 server 工具（进程级注册表）
_EXTRA_SPECS: Dict[str, ToolSpec] = {}

ExistsProbe = Callable[[str], Optional[bool]]
"""存在性探测回调：返回 True=存在 / False=不存在 / None=探测失败或无法确定。"""


def register_tool(name: str, spec: ToolSpec, override: bool = False) -> None:
    """登记一个工具语义。默认不覆盖已有登记，避免误改既有结论。"""
    if not name:
        raise MappingError("工具名不能为空")
    if not override and spec_of(name, strict=False) is not None:
        raise MappingError(f"工具已登记: {name}（确需覆盖请显式 override=True）")
    _EXTRA_SPECS[name] = spec


def spec_of(name: str, strict: bool = False) -> Optional[ToolSpec]:
    """查工具语义；未登记时 strict=True 抛 `UnknownToolError`，否则返回 None。"""
    spec = _EXTRA_SPECS.get(name) or DEFAULT_TOOL_SPECS.get(name)
    if spec is None and strict:
        raise UnknownToolError(
            f"未登记语义的工具: {name}。请先 register_tool() 声明其副作用，"
            f"禁止按工具名猜一个 ActionType 放行"
        )
    return spec


def suspect_static_create(name: str, spec: ToolSpec) -> bool:
    """判断「WRITE-like 工具被声明成 CREATE」这种危险声明。"""
    if spec.semantics is not ToolSemantics.CREATE:
        return False
    low = name.lower()
    return any(hint in low for hint in WRITE_LIKE_HINTS)


def validate_specs(specs: Optional[Mapping[str, ToolSpec]] = None) -> List[str]:
    """自检映射表，返回问题清单（空列表 = 通过）。

    检查项：
    1. WRITE-like 工具不得声明为 `CREATE`（会重现 P1 缺陷）；
    2. `WRITE` / `CREATE` / `DELETE` / `MOVE` / `RENAME` 必须声明目标路径参数；
    3. `SHELL` 必须声明命令参数。
    """
    table = dict(DEFAULT_TOOL_SPECS)
    table.update(_EXTRA_SPECS)
    if specs is not None:
        table = dict(specs)

    problems: List[str] = []
    for name, spec in sorted(table.items()):
        if suspect_static_create(name, spec):
            problems.append(
                f"{name}: WRITE-like 工具被声明为 CREATE，必须改为 WRITE 并做存在性探测"
            )
        if spec.semantics in (ToolSemantics.WRITE, ToolSemantics.CREATE, ToolSemantics.DELETE,
                              ToolSemantics.MOVE, ToolSemantics.RENAME, ToolSemantics.CONFIG):
            if not spec.path_args:
                problems.append(f"{name}: {spec.semantics.value} 语义但未声明 path_args")
        if spec.semantics is ToolSemantics.SHELL and not spec.command_arg:
            problems.append(f"{name}: SHELL 语义但未声明 command_arg")
    return problems


def _paths_of(spec: ToolSpec, arguments: Mapping[str, Any], base_dir: Optional[str]) -> List[str]:
    """按声明顺序取目标路径；相对路径按 base_dir 归一，供 Guard 做越界判定。"""
    out: List[str] = []
    for key in spec.path_args:
        value = arguments.get(key)
        items: Iterable[Any] = value if isinstance(value, (list, tuple)) else [value]
        for item in items:
            if isinstance(item, str) and item:
                path = item
                if base_dir and not os.path.isabs(path):
                    path = os.path.normpath(os.path.join(base_dir, path))
                out.append(path)
    return out


def action_for(
    tool_name: str,
    arguments: Mapping[str, Any],
    *,
    exists: Optional[ExistsProbe] = None,
    agent: str = "mcp",
    base_dir: Optional[str] = None,
    strict: bool = True,
) -> Action:
    """把一个 MCP 工具调用翻译成 Guard 认识的 `Action`。

    参数：
    - `exists`：存在性探测回调，`WRITE` 语义工具必填。真实接入时用 server 自己的
      `get_file_info` / `list_directory` 探测（远程 server 的路径空间不一定是本机的，
      直接 `os.path.exists` 会探测错对象），本机工具才用 `os.path.exists`。
    - `base_dir`：相对路径的解析基准（通常就是传给 server 的 root）。
    - `strict`：未登记工具是否直接抛错。生产环境保持 True。

    语义映射：
    - `WRITE` → 目标**全部不存在**才是 `CREATE`；任一存在或探测结果不明 → `FILE_OVERWRITE`
    - `READ`/`DELETE`/`MOVE`/`RENAME`/`CONFIG`/`SHELL`/`GUI` 直落对应 `ActionType`
    - 未登记 → `strict` 抛 `UnknownToolError`；非 strict 落 `OTHER`（中风险，需确认）
    """
    spec = spec_of(tool_name, strict=strict)

    if spec is None:
        return Action(
            type=ActionType.OTHER,
            paths=_loose_paths(arguments, base_dir),
            command=f"mcp:{tool_name}",
            agent=agent,
            metadata={"mcp_tool": tool_name, "mcp_semantics": ToolSemantics.OTHER.value,
                      "unregistered": True},
        )

    paths = _paths_of(spec, arguments, base_dir)
    command = ""
    if spec.semantics is ToolSemantics.SHELL:
        raw = arguments.get(spec.command_arg, "")
        command = raw if isinstance(raw, str) else str(raw)

    atype, probe_state = _resolve_type(tool_name, spec, paths, exists)
    metadata = {
        "mcp_tool": tool_name,
        "mcp_semantics": spec.semantics.value,
        "exists_probe": probe_state,
    }
    if atype is ActionType.FILE_DELETE:
        # 真实删除工具自己会删目标。若本地仍按默认 move 语义"先移走再执行"，
        # 执行器必然拿到不存在的路径、返回 isError，等于删除工具一次也没跑通
        # （P1 删除链路实盘发现）。故 MCP 删除工具一律只留本地副本，真删归执行器。
        metadata["delete_strategy"] = "copy_backup"
    return Action(
        type=atype,
        paths=paths,
        command=command,
        target=f"mcp:{tool_name}" if spec.semantics is not ToolSemantics.SHELL else "",
        agent=agent,
        metadata=metadata,
    )


def _resolve_type(
    tool_name: str,
    spec: ToolSpec,
    paths: Sequence[str],
    exists: Optional[ExistsProbe],
) -> Tuple[ActionType, str]:
    """把语义落成具体 `ActionType`，并返回探测状态（供审计）。"""
    sem = spec.semantics
    if sem is ToolSemantics.READ:
        return ActionType.READ, "not_required"
    if sem is ToolSemantics.CREATE:
        return ActionType.CREATE, "not_required"
    if sem is ToolSemantics.DELETE:
        return ActionType.FILE_DELETE, "not_required"
    if sem is ToolSemantics.MOVE:
        return ActionType.FILE_MOVE, "not_required"
    if sem is ToolSemantics.RENAME:
        return ActionType.FILE_RENAME, "not_required"
    if sem is ToolSemantics.CONFIG:
        return ActionType.CONFIG_MODIFY, "not_required"
    if sem is ToolSemantics.SHELL:
        return ActionType.SHELL, "not_required"
    if sem is ToolSemantics.GUI:
        return ActionType.GUI, "not_required"
    if sem is ToolSemantics.OTHER:
        return ActionType.OTHER, "not_required"

    # ---- WRITE：语义合并，必须探测 ----
    if exists is None:
        raise MappingError(
            f"{tool_name} 是语义合并的写工具（既可能新建也可能覆盖），"
            f"必须传入 exists 探测回调；不允许静态映射为 CREATE 放行"
        )
    if not paths:
        # 没有目标路径就无法判断覆盖，保守按覆盖处理（中风险 + 覆盖前备份）
        return ActionType.FILE_OVERWRITE, "no_path"

    unknown = False
    for path in paths:
        try:
            state = exists(path)
        except Exception:  # 探测本身出错也要保守，不能当成“不存在”
            state = None
        if state is True:
            return ActionType.FILE_OVERWRITE, "exists"
        if state is None:
            unknown = True
    if unknown:
        return ActionType.FILE_OVERWRITE, "unknown"
    return ActionType.CREATE, "absent"


def _loose_paths(arguments: Mapping[str, Any], base_dir: Optional[str]) -> List[str]:
    """未登记工具：只从常见字段里尽量收集路径，供黑名单/敏感配置判定兜底。"""
    out: List[str] = []
    for key in ("path", "file", "source", "destination", "target", "filename", "dir", "directory"):
        value = arguments.get(key)
        if isinstance(value, str) and value:
            path = value
            if base_dir and not os.path.isabs(path):
                path = os.path.normpath(os.path.join(base_dir, path))
            out.append(path)
    return out

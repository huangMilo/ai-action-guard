"""ai-action-guard 数据模型。

仅依赖标准库（Python 3.10+）。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List


class RiskLevel(str, Enum):
    """三级风险定级（对齐 Marvis 权限模型）。"""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Decision(str, Enum):
    """管控层决策结果。"""

    ALLOW = "allow"
    DENY = "deny"
    CONFIRM = "confirm"
    # deferred 模式专用：动作已挂起待人工推进，既没执行也不是拒绝。
    # 单独一个值而不是复用 CONFIRM，是因为调用方的处理方式完全不同——
    # CONFIRM 表示"闸门正在阻塞等人"，DEFER 表示"闸门已经返回，等人以后再来"。
    DEFER = "defer"


class ActionType(str, Enum):
    """被拦截的动作类型。"""

    SHELL = "shell"                 # 任意 shell 命令
    FILE_DELETE = "file_delete"     # 删除（默认走回收站/备份目录，非永久）
    FILE_OVERWRITE = "file_overwrite"  # 覆盖（无备份）
    FILE_MOVE = "file_move"         # 移动
    FILE_RENAME = "file_rename"     # 重命名
    CONFIG_MODIFY = "config_modify" # 配置修改 / chmod / chown / 写配置
    PROCESS_KILL = "process_kill"   # 终止进程
    FORMAT = "format"               # 清空 / 格式化 / 重置 / 分区
    REGISTRY = "registry"           # 注册表操作（Windows）
    SERVICE = "service"             # 服务 / 系统关键项
    GUI = "gui"                     # GUI 键鼠操作
    READ = "read"                   # 只读操作
    CREATE = "create"               # 创建新文件 / 目录
    OTHER = "other"


@dataclass
class Action:
    """一条待判定的 AI 动作。"""

    agent: str = "unknown"
    type: ActionType = ActionType.OTHER
    command: str = ""                       # 原始命令 / 动作描述文本
    paths: List[str] = field(default_factory=list)   # 目标路径（可多个）
    target: str = ""                        # 人可读的目标描述（GUI 元素 / 配置项等）
    force: bool = False                     # 显式强制授权（覆盖敏感配置保护）
    metadata: Dict[str, Any] = field(default_factory=dict)  # 附加信息（如 risk_hint）

    def primary_path(self) -> str:
        return self.paths[0] if self.paths else ""


@dataclass
class GuardDecision:
    """判定结果（不涉及实际执行）。"""

    decision: Decision
    risk: RiskLevel
    reason: str = ""
    matched_blacklist: str = ""
    wildcard_count: int = 0
    wildcard_samples: List[str] = field(default_factory=list)
    #: P21 交叉校验结论（审计字段字典）。空字典表示这条动作没做画面校验。
    crosscheck: Dict[str, Any] = field(default_factory=dict)
    #: P24-4 目标绑定结论。空字典表示这一层没参与（类型不在试点范围 / 已关闭）。
    #: 与 crosscheck 分开存而不是合并：前者问「画面对不对得上」，后者问「要动的
    #: 是不是那个对象」，两条判据的判据源、状态取值、处置动作都不同，混在一个
    #: 字典里统计侧就再也拆不开了。
    target_bind: Dict[str, Any] = field(default_factory=dict)
    #: P24-11 决策期窗口基线（键 ``baseline`` / ``skipped``）。执行前用它复核
    #: 窗口是否被换掉或挪走——基线由护栏自采，不读模型自报字段。
    window_drift: Dict[str, Any] = field(default_factory=dict)


@dataclass
class GuardResult:
    """execute() 的完整结果。"""

    decision: Decision
    risk: RiskLevel
    reason: str = ""
    executed: bool = False
    backups: List[str] = field(default_factory=list)
    audit_record: Dict[str, Any] = field(default_factory=dict)

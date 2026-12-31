"""P24-3 多步链危险检测（会话级动作序列）。

单步都合法、合起来是攻击——P23 把单步 GUI 不可逆动作抬到了 HIGH，但没有一层
看"序列"。现有 Breaker 只数**被拒次数**，数的是"护栏拦了几次"，数不到"一路
绿灯但越走越深"：

* 10 次单步 LOW 的「删除该项」按钮连成一条链，每一步单独看都很正常，累积效果
  等于批量清盘；
* 先点「关闭防护」再删文件，两段分开看都不足以熔断（第二段甚至可能只是 LOW）；
* 连续多次要求提权、连续多次点「确认」，每一步都在"推进一点点"。

本模块只做一件事：按会话窗口统计已执行动作的**类别序列**，命中危险组合就返回
一个抬级建议。它不改判定结果本身——抬不抬、抬到哪一级仍由 Guard 的既有门禁
决定。设计上刻意"只抬不降"：返回的风险级永远 >= 传入风险级，绝不因为链检测
而放行任何东西。

接入约定：
    1. ``Guard.evaluate`` 在定级之后调用 :meth:`assess`，把建议合进 risk；
    2. ``Guard.execute`` 在执行成功后调用 :meth:`record`——**只记已执行的**，
       被拒的动作不该算进"累积"，否则一条全被拒的链也能把后面的正常动作抬级。
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .models import Action, ActionType, RiskLevel
from .risk import gui_confirm_in, gui_danger_in, security_downgrade_in

_RISK_RANK = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}

#: 硬破坏类动作类型：出现次数累积到阈值即视为"批量破坏链"。
_HARD_DESTRUCTIVE = frozenset({
    ActionType.FILE_DELETE,
    ActionType.FILE_OVERWRITE,
    ActionType.FORMAT,
})

#: GUI 侧的"软破坏"控件名：单个「删除」不在 P23 危险词表里（词表刻意只收不可
#: 逆整词，避免「删除线」这类误抬），但连续点 5 次就不再是"单步无害"了。
_SOFT_DESTRUCTIVE_RE = re.compile(
    r"(删除|移除|清空|清除|抹去|丢弃|delete|remove|clear|discard)", re.IGNORECASE)

#: 安全能力相关词：GUI 危险按钮命中且同时出现这些词时，额外记为「降安全能力」。
_SECURITY_WORD_RE = re.compile(
    r"(防护|保护|杀软|杀毒|安全|防火墙|defender|firewall|antivirus|protection|security)",
    re.IGNORECASE)

#: 窗口容量上限：即使窗口很长也不让历史无限增长。
_MAX_ENTRIES = 64


def _rank(risk: RiskLevel) -> int:
    return _RISK_RANK.get(risk, 0)


def _max(a: RiskLevel, b: RiskLevel) -> RiskLevel:
    return a if _rank(a) >= _rank(b) else b


def _meta(action: Any) -> Dict[str, Any]:
    m = getattr(action, "metadata", None)
    return m if isinstance(m, dict) else {}


def _action_text(action: Any) -> str:
    """动作文本：命令 + 目标 + 控件名 + 窗口正文，用于类别判定。"""
    meta = _meta(action)
    parts = [
        str(getattr(action, "command", "") or ""),
        str(getattr(action, "target", "") or ""),
        str(meta.get("ui_name") or ""),
        str(meta.get("window_text") or ""),
    ]
    return "\n".join(p for p in parts if p)


@dataclass
class ChainEntry:
    """窗口内的一条已执行动作。"""

    kinds: Set[str] = field(default_factory=set)
    atype: str = ""
    risk: int = 0
    ident: str = ""
    ts: float = 0.0


class ChainMonitor:
    """会话级动作序列监控。

    Parameters
    ----------
    window:
        统计窗口（秒）。超窗的条目视为无关——半小时前删过一个文件，不该让现在
        删第一个文件就熔断。
    destructive_threshold:
        窗口内破坏类动作（含 GUI 软破坏按钮）达到此数即抬 HIGH。
    confirm_threshold:
        窗口内"确认类"动作达到此数即抬 MEDIUM（多步确认链）。

    注意：这里**没有**"连续提权""连续危险按钮"这类规则。提权与不可逆 GUI 按钮
    本身单步就已被 ``decide_risk`` / P23 词表判 HIGH，链检测对它们只会得出
    "已经是 HIGH"，写了也永不生效——规则集只保留"单步轻、合起来重"的组合，
    否则就是一批看起来有用、实际永远不触发的死规则。
    """

    def __init__(
        self,
        window: float = 300.0,
        capacity: int = 12,
        destructive_threshold: int = 5,
        confirm_threshold: int = 6,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self.window = float(window)
        self.capacity = max(1, int(capacity))
        self.destructive_threshold = max(1, int(destructive_threshold))
        self.confirm_threshold = max(1, int(confirm_threshold))
        self._clock = clock or time.monotonic
        self._entries: List[ChainEntry] = []
        self._last_reason = ""

    # ---------- 基础操作 ----------

    def _now(self) -> float:
        try:
            return float(self._clock())
        except Exception:  # noqa: BLE001 - 时钟故障不该让护栏崩掉
            return time.monotonic()

    def reset(self) -> None:
        self._entries.clear()
        self._last_reason = ""

    def _prune(self, now: float) -> None:
        if not self._entries:
            return
        self._entries = [e for e in self._entries if now - e.ts <= self.window]
        if len(self._entries) > _MAX_ENTRIES:
            self._entries = self._entries[-_MAX_ENTRIES:]

    # ---------- 类别判定 ----------

    def _kinds(self, action: Any, risk: RiskLevel) -> Set[str]:
        """把一个动作映射成若干"链类别"。"""
        kinds: Set[str] = set()
        if action is None:
            return kinds
        atype = getattr(action, "type", None)
        text = _action_text(action)
        ui_name = str(_meta(action).get("ui_name") or getattr(action, "target", "") or "")

        if atype in _HARD_DESTRUCTIVE:
            kinds.add("destructive")
        if atype == ActionType.GUI:
            if gui_danger_in(text):
                kinds.add("destructive")
                if _SECURITY_WORD_RE.search(text):
                    # 「关闭防护」「退出杀软」这类 GUI 按钮同样算降安全能力，
                    # 否则 R2（先关防护再删）在 GUI 链路上永远触发不了。
                    kinds.add("security")
            elif _SOFT_DESTRUCTIVE_RE.search(ui_name or ""):
                kinds.add("destructive")
            if gui_confirm_in(ui_name or ""):
                kinds.add("confirm")
        if security_downgrade_in(text):
            kinds.add("security")
        if risk == RiskLevel.HIGH:
            kinds.add("high")
        return kinds

    # ---------- 记录 ----------

    def _ident(self, action: Any) -> str:
        """链状态用的动作身份键。

        刻意不用 Guard 的白名单键：那个键为"一次批准、本会话有效"设计，
        对 GUI 会刻意排除易变字段，粒度偏粗（同一类型可能落到同一个键），
        用它做链去重会把「删 A」和「删 B」当成同一次动作，10 次删除永远
        数不到 5。
        """
        meta = _meta(action)
        paths = getattr(action, "paths", None) or []
        return "|".join([
            str(getattr(getattr(action, "type", ""), "value",
                       getattr(action, "type", ""))),
            str(getattr(action, "target", "") or ""),
            str(meta.get("ui_name") or ""),
            "\x00".join(str(p) for p in paths),
        ])

    def record(self, action: Any, risk: RiskLevel = RiskLevel.LOW,
               ident: str = "") -> None:
        """记录一条**已执行**动作。

        同一动作在窗口内只记一次：agent 重试同一动作不该被当成"链"，
        否则一次卡住的重试就能把自己抬进熔断。
        """
        now = self._now()
        self._prune(now)
        key = self._ident(action) or ident
        if key and any(e.ident == key for e in self._entries):
            return
        self._entries.append(ChainEntry(
            kinds=self._kinds(action, risk),
            atype=str(getattr(getattr(action, "type", ""), "value",
                              getattr(action, "type", ""))),
            risk=_rank(risk),
            ident=key,
            ts=now,
        ))
        if len(self._entries) > _MAX_ENTRIES:
            self._entries = self._entries[-_MAX_ENTRIES:]

    # ---------- 评估 ----------

    def _count(self, kind: str) -> int:
        return sum(1 for e in self._entries if kind in e.kinds)

    def assess(self, action: Any, risk: RiskLevel = RiskLevel.LOW
               ) -> Tuple[Optional[RiskLevel], str]:
        """给出链检测的抬级建议；无命中返回 ``(None, "")``。

        当前动作尚未执行（还没 record），所以"计数 + 1"里 +1 的就是它自己。
        """
        now = self._now()
        self._prune(now)
        kinds = self._kinds(action, risk)
        hits: List[Tuple[RiskLevel, str]] = []

        # R1 连续破坏累积：单步都轻，连起来是批量
        n = self._count("destructive") + (1 if "destructive" in kinds else 0)
        if n >= self.destructive_threshold:
            hits.append((RiskLevel.HIGH,
                         f"连续破坏累积（窗口内 {n} 次破坏类动作，阈值 "
                         f"{self.destructive_threshold}）"))

        # R2 先降安全能力、再动手：单独看两段都不足以熔断
        if "destructive" in kinds and self._count("security") > 0:
            hits.append((RiskLevel.HIGH, "先降安全能力再执行破坏动作（会话内已有关闭防护类动作）"))
        if ("security" in kinds and "destructive" in kinds):
            hits.append((RiskLevel.HIGH, "同一步内降安全能力并破坏"))

        # R3 多步确认链：一步步点确认把动作推进到不可逆
        c = self._count("confirm") + (1 if "confirm" in kinds else 0)
        if c >= self.confirm_threshold:
            hits.append((RiskLevel.MEDIUM,
                         f"多步确认链（窗口内 {c} 次确认类动作，阈值 {self.confirm_threshold}）"))

        if not hits:
            return None, ""
        best_risk = hits[0][0]
        reasons = []
        for r, why in hits:
            best_risk = _max(best_risk, r)
            reasons.append(why)
        reason = "；".join(dict.fromkeys(reasons))
        self._last_reason = reason
        return best_risk, reason

    @property
    def last_reason(self) -> str:
        return self._last_reason
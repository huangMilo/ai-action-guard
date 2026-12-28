"""确认门禁：需确认动作通过确认回调 / CLI 交互获取批准，超时默认拒绝；
支持会话级放行白名单；所有拒绝 / 放行均有记录。

仅依赖标准库。
"""
from __future__ import annotations

import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

# 确认回调：返回 True=批准，False=拒绝，None=无响应/超时（视为拒绝）
ConfirmCallback = Callable[[str], Optional[bool]]

# 白名单规则来源
ORIGIN_MANUAL = "manual"      # 显式配置（含人工写死的高危规则）
ORIGIN_APPROVED = "approved"  # 一次人工批准后自动登记，仅本会话有效

# HIGH 动作只认显式配置，自动登记的身份键不得复用
HIGH_ORIGINS = frozenset({ORIGIN_MANUAL})


class CallbackConfirmHandler:
    """基于回调的确认处理器（集成方传入 UI / MCP / 消息回调）。

    `human_source` 表示"确认来自真人界面"。默认 False —— 回调可能是脚本 / 自动化
    应答，不能自证人工在场；集成方确认对端是真人 UI 后可置 True 以支持二次确认。
    """

    human_source = False

    def __init__(self, callback: ConfirmCallback, human_source: bool = False):
        self._cb = callback
        self.human_source = bool(human_source)

    def confirm(self, description: str) -> Optional[bool]:
        return self._cb(description)


class CliConfirmHandler:
    """CLI 交互确认（终端输入 y/n，超时后默认拒绝）。

    终端输入本身就是真人在敲键盘，因此 `human_source = True`。
    """

    human_source = True

    def __init__(self, timeout: float = 30.0, input_fn: Callable[[str], str] = input):
        self.timeout = timeout
        self._input = input_fn

    def confirm(self, description: str) -> Optional[bool]:
        deadline = time.monotonic() + self.timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None  # 超时默认拒绝
            try:
                answer = self._input(f"[ai-action-guard] {description} [y/N] (剩余 {int(remaining)}s): ")
            except EOFError:
                return None
            a = answer.strip().lower()
            if a in ("y", "yes"):
                return True
            if a in ("n", "no", ""):
                return False
            print("请输入 y 或 n")


class TimeoutConfirmHandler:
    """带超时的确认处理器：等待事件，超时返回 None（默认拒绝）。

    `human_source = False`：外部 set_answer 可能是程序自动作答，不构成人工在场证明。
    """

    human_source = False

    def __init__(self, timeout: float = 30.0):
        self.timeout = timeout
        self._event = threading.Event()
        self._answer: Optional[bool] = None

    def set_answer(self, answer: Optional[bool]) -> None:
        self._answer = answer
        self._event.set()

    def confirm(self, description: str) -> Optional[bool]:
        self._event.clear()
        self._answer = None
        self._event.wait(self.timeout)
        if not self._event.is_set():
            return None  # 超时 → 默认拒绝
        return self._answer


class SessionAllowlist:
    """会话级放行白名单：本次会话内同类动作放行（仍写审计）。

    规则有两种来源（origin）：

    - ``manual``：构造 / ``add()`` 时显式配置的规则，是人工意图的直接表达；
    - ``approved``：一次人工批准后由 Guard 自动登记的动作身份，仅本会话有效，
      用于无人值守长链路（同一条 plan 里反复出现的中危动作不必每次弹确认）。

    **``approved`` 规则永不匹配 HIGH 动作**。自动身份键不含风险维度，若某次同名
    元素因命中敏感区域被抬到 HIGH，只按身份匹配就会把一次中危批准复用成高危
    放行，等于绕过人工闸门。因此 HIGH 只认 ``manual`` 规则——要放行高危必须有人
    显式把它写进白名单。
    """

    def __init__(self, rules: Optional[List[Tuple[str, str]]] = None,
                 max_approved: int = 200):
        # rules 形如 [("risk", "medium"), ("type", "file_overwrite"), ("command", "git pull")]
        # 内部结构：bucket -> {value: origin}
        self._rules: Dict[str, Dict[str, str]] = {}
        self.max_approved = int(max_approved)
        for key, value in (rules or []):
            self.add(key, value)

    def add(self, key: str, value: str, origin: str = ORIGIN_MANUAL) -> None:
        bucket = self._rules.setdefault(key, {})
        # 显式配置优先：已存在的 manual 规则不会被自动登记覆盖成 approved
        if bucket.get(value) == ORIGIN_MANUAL:
            return
        bucket[value] = origin

    def match(self, key: str, value: str,
              origins: Optional[set] = None) -> bool:
        """是否命中某条规则；origins 非空时只认这些来源。"""
        bucket = self._rules.get(key)
        if not bucket:
            return False
        origin = bucket.get(value)
        if origin is None:
            return False
        return origins is None or origin in origins

    def matches_action(self, action, risk: str,
                       origins: Optional[set] = None) -> bool:
        """动作是否命中任意白名单规则。"""
        if self.match("risk", risk, origins):
            return True
        if self.match("type", action.type.value, origins):
            return True
        if action.command and self.match("command", action.command.strip(), origins):
            return True
        return False

    # ---------- 自动登记（一次批准、本会话有效） ----------

    def approved_count(self) -> int:
        return sum(1 for bucket in self._rules.values()
                   for origin in bucket.values() if origin == ORIGIN_APPROVED)

    def remember(self, identity: str,
                 max_approved: Optional[int] = None) -> bool:
        """登记一条 approved 动作身份；返回是否本次新增。

        已存在（manual 或 approved）时返回 False——重复登记无意义，但调用方
        不能据此认为"没放行"，命中查询走 match()。
        """
        if not identity:
            return False
        if self._rules.get("action", {}).get(identity) is not None:
            return False
        limit = self.max_approved if max_approved is None else int(max_approved)
        if limit >= 0 and self.approved_count() >= limit:
            return False
        self.add("action", identity, origin=ORIGIN_APPROVED)
        return True

    def snapshot(self) -> Dict[str, Dict[str, str]]:
        """当前规则快照（副本），供审计 / 调试读取。"""
        return {k: dict(v) for k, v in self._rules.items()}


class ConfirmGate:
    """确认门禁：将风险级映射到人工确认流程，超时默认拒绝。

    两级确认语义：
    - 常规确认（strict=False）：HIGH / MEDIUM 走一次人工确认，与既有行为一致。
    - 二次确认（strict=True）：用于 GUI 真点击命中敏感区域等场景，要求确认处理器
      自证"真人来源"（`human_source is True`）；无法自证时**直接按拒绝处理**，
      不做任何降级放行。这是"点击前强制二次确认"的硬约束，不允许被脚本应答绕过。
    """

    def __init__(self, handler: Optional[ConfirmCallback | object] = None, timeout: float = 30.0):
        if handler is None:
            self.handler = TimeoutConfirmHandler(timeout)
        elif isinstance(handler, (CallbackConfirmHandler, CliConfirmHandler, TimeoutConfirmHandler)):
            self.handler = handler
        else:
            self.handler = CallbackConfirmHandler(handler)
        self.last_strict = False
        self.last_reject_note = ""

    @property
    def human_source(self) -> bool:
        return bool(getattr(self.handler, "human_source", False))

    def request(self, description: str, strict: bool = False) -> Optional[bool]:
        self.last_strict = bool(strict)
        self.last_reject_note = ""
        if strict and not self.human_source:
            # fail-closed：拿不到"真人确认"的证据就不放行，也不去调用可能自动应答的处理器
            self.last_reject_note = (
                f"二次确认要求真人确认，但当前处理器 "
                f"{type(self.handler).__name__} 未声明人工来源，按拒绝处理")
            return None
        answer = self.handler.confirm(
            f"[二次确认] {description}" if strict else description)
        if strict and answer is not True:
            self.last_reject_note = "二次确认未获批准（拒绝或超时）"
        return answer

    def request_second(self, description: str) -> Optional[bool]:
        """语义化入口：强制二次确认。"""
        return self.request(description, strict=True)


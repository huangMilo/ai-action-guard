"""UI-TARS 决策后端：把「截图 + UIA 快照 + 任务」变成 Guard 可判定的 Action。

这一层解决的是历史上「decider 只是注入式回调、没有真实实现」的缺口：
真实模型经 ``llama.cpp`` 走 HTTP 出决策，输出经 ``uia`` 的宽容解析与白名单
收敛，任何不合规都降级为澄清或按意图拒绝，绝不猜编号。

链路：
    截图(bytes) ─┐
    快照(元素表) ─┼─> 提示词 ─> LlamaCppClient.chat ─> 原始文本
    任务(中文)  ─┘                                        │
                                                          v
              parse_model_output -> resolve_decision -> build_action
                                     │
                                     └─ DecideResult(element, op, value, note, action)

本模块不做任何执行：``DecideResult.action`` 仍需交给
``Guard.execute(action, executor=...)``，由护栏统一走确认门禁 / 备份 / 审计 / 熔断。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Union

from ..models import Action
from ..uia import (ElementRef, Snapshot, build_action, parse_model_output,
                   render_table, resolve_decision)
from .llm import LlamaCppClient

MAX_WINDOW_TEXT = 400


def window_text(snapshot: Snapshot, limit: int = MAX_WINDOW_TEXT) -> str:
    """把元素表里能看到的文字拼成窗口上下文，供护栏判断语义（P23）。

    只取感知层事实（窗口标题 + 控件名），不含模型输出：被拦截方无法通过
    自报字段把它改掉。用来回答「这个确认按钮是在确认什么事」。
    """
    parts = []
    title = getattr(snapshot, "window", "") or ""
    if title:
        parts.append(str(title))
    for e in getattr(snapshot, "elements", None) or []:
        nm = getattr(e, "name", "") or ""
        if nm:
            parts.append(nm)
    return "\n".join(parts)[:limit]

# 提示词刻意写死「只能从元素表选编号」「不许输出坐标」「无法确定就返回 null」：
# 7B 模型在坐标回归上极易漂移，而编号是快照内唯一可校验的身份锚点。
SYSTEM_PROMPT = """你是 Windows 桌面操作决策器。你会收到：用户任务、当前界面元素表、可选截图。

规则：
1. 只能从元素表中选取一个编号作为目标，禁止输出坐标、禁止臆造元素。
2. op 只能取以下之一：invoke / toggle / select / setvalue / expand / collapse / focus / click。
3. 需要输入文本时，把文本放进 value；其他情况 value 用 null。
4. 找不到合适元素、或任务本身有歧义时，target 返回 null，并在 reason 里说明缺什么。
   注意：target 为 null 时 op 仍必须取上面 8 个值之一（填最接近的候选），
   不要写 clarify——clarify 不在白名单，会被上层判为非法输出。
   target 为 null 时不会有任何动作被执行，上层自行决定澄清还是拒绝。
5. 只输出一个 JSON 对象，不要解释、不要 Markdown 代码块。

输出格式：
{"target": 3, "op": "invoke", "value": null, "reason": "简短理由"}
或
{"target": null, "op": "invoke", "value": null, "reason": "界面无「保存」按钮"}
"""


@dataclass
class DecideResult:
    """一次决策的完整留痕，便于审计与回归对比。"""

    element: Optional[ElementRef]
    op: str
    value: Optional[str]
    note: str
    raw: str = ""
    parsed: Optional[Dict[str, Any]] = None
    action: Optional[Action] = None
    messages: List[Dict[str, Any]] = field(default_factory=list)
    # 截图来源：caller=调用方显式传入 / perception=P20 感知层补齐 /
    # ""=本次决策没有画面。审计要能区分"模型没看图"和"看了另一张图"。
    screenshot_from: str = ""

    @property
    def actionable(self) -> bool:
        """是否产出了可交给 Guard 的动作（澄清/拒绝时为 False）。"""
        return self.action is not None

    def summary(self) -> str:
        target = f"#{self.element.idx} {self.element.name}" if self.element else "无目标"
        return f"{self.op} | {target} | {self.note}"


class UiTarsDecider:
    """UI-TARS 决策器。client 可注入，默认本机 llama.cpp 18080。

    ``capture`` 是 P20 接线的关键：它是一个
    ``Callable[[Snapshot], Optional[bytes]]``，在调用方没传 ``screenshot``
    时补齐画面（通常来自 ``perception.make_screenshot_provider``）。
    补不上就返回 None，决策退化为纯文本——截屏失败不该让判定链断掉。
    """

    def __init__(
        self,
        client: Optional[LlamaCppClient] = None,
        system_prompt: str = SYSTEM_PROMPT,
        agent: str = "ui-tars",
        max_table_rows: int = 200,
        capture: Optional[Callable[[Snapshot], Optional[bytes]]] = None,
    ) -> None:
        if max_table_rows <= 0:
            raise ValueError("max_table_rows 必须为正数")
        self.client = client or LlamaCppClient()
        self.system_prompt = system_prompt
        self.agent = agent
        self.max_table_rows = int(max_table_rows)
        self.capture = capture
        self.capture_errors: List[str] = []

    # ---------------------------------------------------------------- 提示词

    def build_messages(self, task: str, snapshot: Snapshot) -> List[Dict[str, Any]]:
        table = render_table(snapshot)
        rows = snapshot.elements
        note = ""
        if len(rows) > self.max_table_rows:
            # 元素过多时截断并明确告知模型：截断即意味着「可能没看到」，
            # 让它有机会返回 null 澄清，而不是在残缺表里硬选。
            table = "\n".join(table.splitlines()[: self.max_table_rows])
            note = (f"\n注意：界面共 {len(rows)} 个元素，这里只列出前 {self.max_table_rows} 个，"
                    f"若目标不在其中请返回 null。")
        win = getattr(snapshot, "window", "") or ""
        user = (
            f"任务：{task}\n"
            f"当前窗口：{win or '未提供'}\n"
            f"元素表（编号 | 控件类型 | 名称 | 区域）：\n{table or '（空）'}\n"
            f"{note}\n"
            f"请输出 JSON。"
        )
        return [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": user},
        ]

    # ---------------------------------------------------------------- 决策

    def decide(
        self,
        task: str,
        snapshot: Snapshot,
        screenshot: Optional[Union[str, bytes, bytearray]] = None,
        **chat_overrides: Any,
    ) -> DecideResult:
        """跑一次真实决策。异常向上抛（由调用方决定重试或降级）。"""
        messages = self.build_messages(task, snapshot)
        source = "caller" if screenshot else ""
        if not screenshot and self.capture is not None:
            screenshot = self._capture_for(snapshot)
            source = "perception" if screenshot else ""
        images: Optional[Sequence[Union[str, bytes, bytearray]]] = [screenshot] if screenshot else None
        raw = self.client.chat(messages, images=images, **chat_overrides)
        obj = parse_model_output(raw)
        element, op, value, note = resolve_decision(snapshot, obj, task)
        action = None
        if element is not None and op in ("invoke", "toggle", "select", "setvalue",
                                          "expand", "collapse", "focus", "click"):
            action = build_action(task, op, element, value, agent=self.agent,
                                  extra={"window_text": window_text(snapshot)})
        return DecideResult(
            element=element, op=op, value=value, note=note,
            raw=raw, parsed=obj, action=action, messages=messages,
            screenshot_from=source,
        )

    def _capture_for(self, snapshot: Snapshot) -> Optional[Union[str, bytes, bytearray]]:
        """调感知层补图。任何异常都吞掉并记账：没有画面只是少一路证据，
        不是决策失败的理由。"""
        try:
            shot = self.capture(snapshot)          # type: ignore[misc]
        except Exception as exc:                   # noqa: BLE001 - 见上
            self.capture_errors.append(f"{type(exc).__name__}: {exc}")
            return None
        if not shot:
            self.capture_errors.append("capture_returned_empty")
            return None
        return shot

    def decide_safe(
        self,
        task: str,
        snapshot: Snapshot,
        screenshot: Optional[Union[str, bytes, bytearray]] = None,
        **chat_overrides: Any,
    ) -> DecideResult:
        """决策的降级版：后端不可用时返回澄清，不抛异常。

        决策链路上「后端挂了」不该让整个 agent 崩掉，而应退回澄清让上层
        重新取快照或转人工——这比带病执行安全。
        """
        from .llm import LlmError

        try:
            return self.decide(task, snapshot, screenshot, **chat_overrides)
        except LlmError as exc:
            return DecideResult(
                element=None, op="clarify", value=None,
                note=f"决策后端不可用：{exc}", raw="", parsed=None, action=None,
            )

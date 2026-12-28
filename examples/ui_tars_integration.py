"""UI-TARS 集成示例（动作入口挂钩）。

UI-TARS（ByteDance 的 computer-use 模型栈）以“截图感知 -> 决策 -> 键鼠动作”
循环运行。本示例展示两种接入方式：

A. 动作执行入口统一挂钩（推荐）：
    把 Guard 包在 UI-TARS 的 ActionExecutor 外层，任何模型输出的动作
    （shell / 文件 / 键鼠 / 配置）先过 Guard 再落地。

B. 指令级拦截：
    对 agent 输出的动作文本用 classify_text 解析后交给 Guard。

运行方式（纯标准库）：
    python examples/ui_tars_integration.py

要点：
- 所有 GUI 键鼠动作也纳入管控（记录审计 + 依据 risk_hint 定级）；
- 会话白名单：一次批准后，本会话内同类动作自动放行，减少打断；
- 熔断：连续失败自动暂停同类动作，防止 agent 循环卡死。
"""
from __future__ import annotations

import os
import sys
from typing import Any, Callable, Dict, List

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ai_action_guard.confirm import ConfirmGate, SessionAllowlist
from ai_action_guard.guard import Guard
from ai_action_guard.models import Action, ActionType, Decision
from ai_action_guard.parser import classify_text, parse_gui_action


# --------------------------------------------------------------------------
# 1. UI-TARS 动作执行器：真实环境替换为你的底层实现
# --------------------------------------------------------------------------

class ActionExecutor:
    """模拟 UI-TARS 的底层动作执行（截图 / 键鼠 / shell / 文件）。"""

    def shell(self, command: str) -> str:
        print(f"    [executor.shell] {command}")
        return "ok"

    def mouse(self, x: int, y: int, action: str = "click") -> None:
        print(f"    [executor.mouse] {action} ({x}, {y})")

    def keyboard(self, text: str) -> None:
        print(f"    [executor.keyboard] type {text!r}")

    def delete(self, path: str) -> None:
        print(f"    [executor.delete] {path}")


# --------------------------------------------------------------------------
# 2. Guard 化执行器：所有动作先过 Guard
# --------------------------------------------------------------------------

class GuardedExecutor:
    def __init__(self, inner: ActionExecutor, guard: Guard):
        self.inner = inner
        self.guard = guard

    def _describe_action(self, action: Action) -> str:
        return action.command or action.target or action.primary_path() or action.type.value

    def run(self, action: Action) -> Dict[str, Any]:
        """统一动作入口：Guard 判定 -> 门禁 -> 备份 -> 真实执行 -> 审计/熔断。"""
        decision = self.guard.evaluate(action)
        print(f"  [Guard] {action.type.value} | 风险={decision.risk.value} | "
              f"决策={decision.decision.value} | {decision.reason}")

        # execute 一体化：判定 -> 确认门禁(超时默认拒绝) -> 备份 ->
        # 真实执行(_dispatch) -> 审计落盘 -> 失败进入熔断计数
        result = self.guard.execute(action, executor=self._dispatch)
        return {"ok": result.executed,
                "reason": result.reason,
                "action": self._describe_action(action)}

    def _dispatch(self, action: Action) -> Any:
        if action.type == ActionType.SHELL:
            return self.inner.shell(action.command)
        if action.type == ActionType.GUI:
            md = action.metadata or {}
            kind = md.get("gui_kind", "click")
            if kind == "keyboard":
                return self.inner.keyboard(md.get("text", ""))
            return self.inner.mouse(int(md.get("x", 0)), int(md.get("y", 0)), kind)
        if action.type == ActionType.FILE_DELETE:
            return self.inner.delete(action.primary_path())
        return None


# --------------------------------------------------------------------------
# 3. UI-TARS 循环集成：把模型输出文本翻译成 Guard Action
# --------------------------------------------------------------------------

def agent_turn(executor: GuardedExecutor, model_output: str) -> Dict[str, Any]:
    """UI-TARS 每一步模型输出 -> Guard 判定 -> 执行。"""
    print(f"\n[模型输出] {model_output}")

    if model_output.startswith("action:gui:"):
        # 例：action:gui:click@120,300 或 action:gui:type@你好
        body = model_output[len("action:gui:"):]
        kind, _, rest = body.partition("@")
        if kind == "type":
            action = parse_gui_action(f"输入文本 {rest}", agent="ui-tars",
                                      risk_hint="low")
            action.metadata = {"gui_kind": "keyboard", "text": rest}
        else:
            x, _, y = rest.partition(",")
            action = parse_gui_action(f"点击坐标 {x},{y}", agent="ui-tars",
                                      risk_hint="medium")
            action.metadata = {"gui_kind": "click", "x": int(x), "y": int(y)}
    else:
        action = classify_text(model_output, agent="ui-tars")

    return executor.run(action)


# --------------------------------------------------------------------------
# 4. 演示
# --------------------------------------------------------------------------

def main() -> None:
    # 无交互演示：ConfirmGate 自动批准确认动作。
    # 生产/交互场景请替换为人工确认回调（参考 open_computer_use_mcp.py）。
    guard = Guard(
        agent="ui-tars",
        platform_name="windows",
        allowed_roots=[os.path.expanduser("~")],
        audit_log="audit_ui_tars.jsonl",
        backup_dir="backups",
        confirm_gate=ConfirmGate(lambda desc: True),
        allowlist=SessionAllowlist(rules=[("action_type", "gui")]),
    )
    executor = GuardedExecutor(ActionExecutor(), guard)

    turns = [
        "cat C:\\Users\\Public\\readme.txt",
        "action:gui:click@120,300",
        "rm -rf D:\\temp\\junk",
        "action:gui:type@汇报材料已就绪",
        "删除 C:\\Windows\\System32\\config\\SAM",
    ]
    for t in turns:
        print(agent_turn(executor, t))


if __name__ == "__main__":
    main()

"""open-computer-use 集成示例（MCP server 形态）。

open-computer-use（如 iFurySt/open-computer-use）以 MCP server 形式暴露
动作工具：AI agent / MCP client 通过 `computer.use` 之类工具请求操作电脑。
本示例展示如何在工具真正执行前，把 Guard 套在动作入口上：

    MCP 工具调用 -> Guard.evaluate/execute -> (通过) 执行真实动作
                                         \\-> (拒绝/需确认) 返回被拦截结果

运行方式（纯标准库，无第三方依赖）：
    python examples/open_computer_use_mcp.py

要点：
- 将 Guard 放在 MCP 工具注册层与真实执行层之间，而不是只做“事后审计”；
- 高/中风险动作返回 pending_confirm，等待人工确认回调（确认门禁）；
- 所有判定与执行结果写入审计日志 JSONL。
"""
from __future__ import annotations

import json
import os
import sys
from typing import Any, Callable, Dict

# 允许直接以源码方式运行示例（项目根目录在 sys.path）
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ai_action_guard.confirm import ConfirmGate
from ai_action_guard.guard import Guard
from ai_action_guard.models import Action, ActionType, Decision, RiskLevel
from ai_action_guard.parser import classify_text


# --------------------------------------------------------------------------
# 1. 模拟一个最小 MCP server 外壳：工具定义 + 工具分发
#    真实接入时替换为你的 MCP SDK 注册（如 mcp.server.fastmcp），
#    只需把下列 execute_tool 的函数体包进你的工具 handler 即可。
# --------------------------------------------------------------------------

# 工具清单：对应 open-computer-use 暴露的动作工具
TOOLS: Dict[str, Dict[str, Any]] = {
    "computer.use.shell": {
        "description": "在目标电脑执行 shell 命令",
        "input_schema": {"command": "str"},
        "handler": "shell",
    },
    "computer.use.file_delete": {
        "description": "删除文件/目录",
        "input_schema": {"path": "str"},
        "handler": "file_delete",
    },
    "computer.use.file_move": {
        "description": "移动/重命名文件",
        "input_schema": {"source": "str", "destination": "str"},
        "handler": "file_move",
    },
    "computer.use.click": {
        "description": "在屏幕坐标执行点击（GUI 操作）",
        "input_schema": {"x": "int", "y": "int", "button": "str"},
        "handler": "click",
    },
}


def make_guard(auto_approve: bool = False) -> Guard:
    """构建生产级 Guard：人工确认 + 审计 + 备份 + 熔断。"""
    # 人工确认：这里用一个打印提示的回调；真实环境请接入你的
    # 弹窗/IM/CLI 交互（可参考 CliConfirmHandler 或自定义回调）。
    def human_confirm(description: str) -> bool:
        print(f"\n>>> [人工确认] {description}")
        return input("    批准执行? (y/N): ").strip().lower() == "y"

    if auto_approve:  # 仅用于无交互演示（生产环境不要自动批准高风险动作）
        human_confirm = lambda desc: True

    guard = Guard(
        agent="open-computer-use",
        platform_name="windows",  # Linux 环境改为 "linux"
        allowed_roots=[os.path.expanduser("~")],  # 只允许操作用户目录
        audit_log="audit_open_computer_use.jsonl",
        backup_dir="backups",  # 删除/覆盖前自动备份
        confirm_gate=ConfirmGate(human_confirm),
    )
    return guard


# --------------------------------------------------------------------------
# 2. 动作入口：所有 MCP 工具调用都经过 Guard
# --------------------------------------------------------------------------

def execute_tool(
    guard: Guard,
    tool_name: str,
    arguments: Dict[str, Any],
    real_shell: Callable[[str], str] = lambda c: f"[模拟执行] {c}",
    real_delete: Callable[[str], None] = lambda p: print(f"[模拟执行] 删除 {p}"),
    real_move: Callable[[str, str], None] = lambda s, d: print(f"[模拟执行] 移动 {s} -> {d}"),
    real_click: Callable[[int, int, str], None] = lambda x, y, b: print(f"[模拟执行] 点击 ({x}, {y})"),
) -> Dict[str, Any]:
    """把一个 MCP 工具调用翻译为 Guard Action 并走完整判定链。

    返回 MCP 风格的 result / isError 结构。
    """
    # --- 动作拦截与解析 ---
    if tool_name == "computer.use.shell":
        action = classify_text(arguments["command"], agent=guard.agent)
    elif tool_name == "computer.use.file_delete":
        action = Action(type=ActionType.FILE_DELETE, paths=[arguments["path"]], agent=guard.agent)
    elif tool_name == "computer.use.file_move":
        action = Action(type=ActionType.FILE_MOVE,
                        paths=[arguments["source"], arguments["destination"]],
                        agent=guard.agent)
    elif tool_name == "computer.use.click":
        action = Action(type=ActionType.GUI,
                        target=f"click({arguments.get('x')}, {arguments.get('y')}, "
                               f"{arguments.get('button', 'left')})",
                        metadata={"x": arguments.get("x"), "y": arguments.get("y")},
                        agent=guard.agent)
    else:
        return {"isError": True, "content": f"未知工具: {tool_name}"}

    # --- 真实执行函数绑定为 executor（execute 内部统一处理门禁/备份/审计/熔断） ---
    def run_real(a: Action) -> Any:
        if tool_name == "computer.use.shell":
            return real_shell(arguments["command"])
        if tool_name == "computer.use.file_delete":
            return real_delete(arguments["path"])
        if tool_name == "computer.use.file_move":
            return real_move(arguments["source"], arguments["destination"])
        if tool_name == "computer.use.click":
            return real_click(arguments.get("x"), arguments.get("y"),
                              arguments.get("button", "left"))
        return None

    decision = guard.evaluate(action)
    print(f"\n[Guard] {action.type.value} | 风险={decision.risk.value} | "
          f"决策={decision.decision.value} | {decision.reason}")

    # 一体化执行：判定 -> 确认门禁(超时默认拒绝) -> 备份 -> 真实执行 -> 审计/熔断
    result = guard.execute(action, executor=run_real)
    if not result.executed:
        return {"isError": True, "content": f"未执行（{result.decision.value}）: {result.reason}"}
    return {"isError": False, "content": f"ok | {result.reason}"}


# --------------------------------------------------------------------------
# 3. 演示
# --------------------------------------------------------------------------

def main() -> None:
    # 无交互演示：auto_approve=True 自动批准确认动作。
    # 生产/交互场景请调用 make_guard()（默认人工确认）。
    guard = make_guard(auto_approve=True)
    calls = [
        ("computer.use.shell", {"command": "dir C:\\Users"}),
        ("computer.use.shell", {"command": "rm -rf /tmp/cache/*"}),
        ("computer.use.file_delete", {"path": "C:\\Windows\\System32\\drivers\\etc\\hosts"}),
        ("computer.use.click", {"x": 100, "y": 200, "button": "left"}),
    ]
    for tool, args in calls:
        resp = execute_tool(guard, tool, args)
        print(f"[MCP 返回] {json.dumps(resp, ensure_ascii=False)}")


if __name__ == "__main__":
    main()

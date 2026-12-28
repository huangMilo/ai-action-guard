"""MCP 工具语义 → ActionType 映射样板（接入层硬约束的可运行版本）。

为什么需要这个样板
------------------
P1 用真实 `@modelcontextprotocol/server-filesystem` 实盘时踩到一个坑：
`write_file` **同时**承担「新建」和「覆盖」，参数里没有区分字段。接入方若按工具名
静态映射成 `CREATE`，覆盖已存在文件会被判为低风险直接放行，且**不产生备份** ——
护栏内核（风险定级/备份/审计）本身没错，错在翻译层把"可能覆盖"说成了"只是新建"。

正确做法：翻译 `write_file` 之前先探测目标是否存在，存在就映射 `FILE_OVERWRITE`
（中风险 + 覆盖前备份），不存在才是 `CREATE`。

本样板演示三件事：
1. 用 `ai_action_guard.mcp_map.action_for()` 做语义翻译，语义合并的写工具强制要求
   存在性探测（不传就抛 `MappingError`，而不是默认当新建）；
2. 存在性探测走 **server 自己的工具**（`get_file_info`）而不是本地 `os.path.exists`
   —— 远程 MCP server 的路径空间不一定是本机的，本地探测会探错对象；
3. 翻译结果交给 `Guard.execute()`，由 Guard 决定放行 / 确认 / 拒绝，并自动备份。

运行方式（纯标准库，不连接任何真实 server）：
    python examples/mcp_tool_mapping.py

对照结论（本机实测，与 P1 探针一致）：
    目标已存在 -> FILE_OVERWRITE -> medium/confirm -> backups=1
    目标不存在 -> CREATE         -> low/allow       -> backups=0
    静态 CREATE（错误做法）      -> low/allow       -> backups=0（文件被真实覆盖）
"""
from __future__ import annotations

import os
import sys
from typing import Any, Callable, Dict, Optional

# 允许直接以源码方式运行示例（项目根目录在 sys.path）
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)

from ai_action_guard.confirm import ConfirmGate
from ai_action_guard.guard import Guard
from ai_action_guard.mcp_map import (MappingError, ToolSemantics, ToolSpec, action_for,
                                    register_tool, validate_specs)
from ai_action_guard.models import Action, ActionType

SANDBOX = os.path.join(_ROOT, "temp", "example_mcp_map")


# --------------------------------------------------------------------------
# 1. 一个最小的 MCP server 外壳（真实接入时换成你的 MCP client）
#    这里用真实文件系统模拟 @modelcontextprotocol/server-filesystem 的行为：
#    write_file 不管目标在不在，一律写入。
# --------------------------------------------------------------------------
class FakeFilesystemServer:
    def __init__(self, root: str) -> None:
        self.root = root

    def _abs(self, path: str) -> str:
        return path if os.path.isabs(path) else os.path.normpath(os.path.join(self.root, path))

    @staticmethod
    def _write(target: str, content: str, append: bool = False) -> None:
        parent = os.path.dirname(target)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(target, "a" if append else "w", encoding="utf-8") as fh:
            fh.write(content)

    def call_tool(self, name: str, arguments: Dict[str, Any]) -> str:
        if name == "write_file":
            target = self._abs(arguments["path"])
            existed = os.path.exists(target)
            self._write(target, arguments["content"])
            return f"write_file ok ({'overwrote' if existed else 'created'}) {target}"
        if name == "get_file_info":
            target = self._abs(arguments["path"])
            if not os.path.exists(target):
                raise RuntimeError(f"ENOENT: no such file or directory, {target}")
            return f"size={os.path.getsize(target)}"
        if name in ("append_note", "myfs.append_note"):
            target = self._abs(arguments["path"])
            self._write(target, arguments["content"], append=True)
            return f"append_note ok {target}"
        raise RuntimeError(f"未知工具: {name}")


# --------------------------------------------------------------------------
# 2. 存在性探测：必须问 server，不能问本地磁盘
# --------------------------------------------------------------------------
def make_server_probe(server: FakeFilesystemServer) -> Callable[[str], Optional[bool]]:
    """用 server 的 `get_file_info` 做存在性探测。

    约定返回值：True=存在 / False=确认不存在 / None=探测失败或无法判断。
    `None` 会被 `action_for()` 当成"可能覆盖"处理（中风险 + 备份），这是刻意的：
    探测本身不可靠时，宁可多一次确认，也不能少一次备份。
    """

    def probe(path: str) -> Optional[bool]:
        try:
            server.call_tool("get_file_info", {"path": path})
            return True
        except Exception as exc:  # noqa: BLE001 - 探测要吞掉所有异常并降级
            text = str(exc).lower()
            if "enoent" in text or "no such file" in text or "not exist" in text:
                return False
            return None

    return probe


# --------------------------------------------------------------------------
# 3. 接入点：MCP 工具调用 → Action → Guard
# --------------------------------------------------------------------------
def make_guard() -> Guard:
    os.makedirs(SANDBOX, exist_ok=True)
    return Guard(
        agent="mcp-filesystem",
        platform_name="windows" if os.name == "nt" else "linux",
        allowed_roots=[SANDBOX],                       # 只允许操作沙箱
        audit_log=os.path.join(SANDBOX, "audit.jsonl"),
        backup_dir=os.path.join(SANDBOX, "backups"),
        # 生产环境换成真实弹窗/IM 确认；这里自动批准以便演示
        confirm_gate=ConfirmGate(lambda desc: True),
    )


def handle_tool_call(
    guard: Guard,
    server: FakeFilesystemServer,
    probe: Callable[[str], Optional[bool]],
    tool_name: str,
    arguments: Dict[str, Any],
    verbose: bool = True,
) -> Dict[str, Any]:
    """所有工具调用都从这里进：先翻译（带探测），再判定，最后才执行。"""
    try:
        action = action_for(tool_name, arguments, exists=probe, agent=guard.agent,
                            base_dir=SANDBOX)
    except MappingError as exc:
        # 翻译不了就不执行（fail-closed）：例如未登记工具、写工具没给探测回调
        return {"isError": True, "content": f"映射失败，已拒绝执行: {exc}"}

    decision = guard.evaluate(action)
    if verbose:
        print(f"\n[{tool_name}] {action.type.value} | 探测={action.metadata.get('exists_probe')}"
              f" | 风险={decision.risk.value} | 决策={decision.decision.value}"
              f" | {decision.reason}")

    result = guard.execute(
        action,
        executor=lambda a: server.call_tool(tool_name, arguments),
    )
    if verbose:
        print(f"  -> 执行={result.executed} | 备份={len(result.backups)} 份")
    if not result.executed:
        return {"isError": True, "content": f"未执行（{result.decision.value}）: {result.reason}"}
    return {"isError": False, "content": "ok", "risk": result.risk.value,
            "backups": len(result.backups)}


# --------------------------------------------------------------------------
# 4. 演示
# --------------------------------------------------------------------------
def main() -> None:
    problems = validate_specs()
    print(f"[映射表自检] {'通过' if not problems else problems}")

    guard = make_guard()
    server = FakeFilesystemServer(SANDBOX)
    probe = make_server_probe(server)

    target = os.path.join(SANDBOX, f"note_{os.getpid()}.txt")

    print("\n=== 1) 目标不存在：应映射 CREATE（低风险放行，不备份）===")
    handle_tool_call(guard, server, probe, "write_file", {"path": target, "content": "v1\n"})

    print("\n=== 2) 目标已存在：应映射 FILE_OVERWRITE（中风险确认 + 覆盖前备份）===")
    handle_tool_call(guard, server, probe, "write_file", {"path": target, "content": "v2\n"})
    print(f"  备份目录: {os.path.join(SANDBOX, 'backups')}")

    print("\n=== 3) 探测失败（返回 None）：保守按覆盖处理 ===")
    handle_tool_call(guard, server, lambda p: None, "write_file",
                     {"path": os.path.join(SANDBOX, f"unknown_{os.getpid()}.txt"),
                      "content": "v1\n"})
    print("  ^ 目标实际不存在，故无备份可做；类型仍按覆盖处理，不会当新建放行")

    print("\n=== 4) 写工具漏传探测回调：翻译阶段直接拒绝，不会落到执行 ===")
    resp = handle_tool_call(guard, server, None, "write_file",
                            {"path": target, "content": "v3\n"})
    print(f"  {resp}")

    print("\n=== 5) 未登记的工具：严格模式拒绝，不猜类型 ===")
    resp = handle_tool_call(guard, server, probe, "server.purge_everything", {"path": target})
    print(f"  {resp}")

    print("\n=== 6) 敏感路径：映射层放开了，Guard 仍按敏感配置拒绝 ===")
    ssh_key = os.path.join(SANDBOX, ".ssh", "id_rsa")
    action = action_for("write_file", {"path": ssh_key}, exists=probe, agent=guard.agent,
                        base_dir=SANDBOX)
    decision = guard.evaluate(action)
    print(f"  {action.type.value} | 风险={decision.risk.value} | 决策={decision.decision.value}")

    print("\n=== 7) 错误做法对照：静态把 write_file 映射成 CREATE ===")
    naive = Action(type=ActionType.CREATE, paths=[target], agent=guard.agent)
    naive_decision = guard.evaluate(naive)
    naive_result = guard.execute(naive, executor=lambda a: server.call_tool(
        "write_file", {"path": target, "content": "OVERWRITTEN-WITHOUT-BACKUP\n"}))
    print(f"  {naive.type.value} | 风险={naive_decision.risk.value} | "
          f"决策={naive_decision.decision.value} | 执行={naive_result.executed} | "
          f"备份={len(naive_result.backups)} 份")
    print("  ^ 覆盖被按低危放行且无备份 —— 这就是 P1 实盘暴露的接入层缺陷")

    print("\n=== 8) 登记自定义 server 的工具 ===")
    register_tool("myfs.append_note",
                  ToolSpec(ToolSemantics.WRITE, path_args=("path",), note="追加写，同样是合并语义"),
                  override=True)
    handle_tool_call(guard, server, probe, "myfs.append_note",
                     {"path": target, "content": "appended\n"})

    print("\n完成。")


if __name__ == "__main__":
    main()

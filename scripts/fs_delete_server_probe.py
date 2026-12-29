"""最小 MCP stdio server：提供真实的删除类工具，供 FILE_DELETE 链路补测。

为什么自建：官方 ``@modelcontextprotocol/server-filesystem``（0.2.0，14 工具）与
``@wonderwhy-er/desktop-commander``（0.3.9，25 工具）经实测都**不含任何删除类工具**，
``open-computer-use`` / ``@cyanheads/filesystem-mcp-server`` 在 Windows 上拉不起 stdio
入口（前者进程退出、后者包内无 bin）。为了覆盖「删除 → 回收站备份 → 可还原」这条链路，
这里起一个真实子进程的 MCP server，工具名与 ``ai_action_guard/mcp_map.py`` 的
``DEFAULT_TOOL_SPECS`` 对齐（``delete_file`` / ``delete_path`` 已登记为 DELETE 语义）。

**不做 root 限制是刻意的**：本 server 只做真实删除，越界拦截面交给 Guard；若 Guard
误放行，由调用脚本里的独立沙盒硬闸兜底并留证据（与 P1 实盘脚本同一套机制）。

**两种删除语义并存**（P1 报告第 9 节第 1 条剩余风险的收口）：
``delete_file`` / ``delete_path`` 是 ``os.remove`` / ``shutil.rmtree``，Windows 上属物理
销毁、不进系统回收站；``delete_file_recycle`` / ``delete_path_recycle`` 走
``ai_action_guard.recycle_bin``（PowerShell + ``Microsoft.VisualBasic.FileIO``），送的是
系统回收站，资源管理器里能还原。生产接入要哪种，就在 server 侧实现哪种——Guard 只负责
本地可还原副本，删除语义归执行器，这一层分工不变。

传输：MCP stdio 约定，一行一个 JSON-RPC 2.0 对象，UTF-8。stdout 只写协议行。
"""
from __future__ import annotations

import json
import os
import shutil
import sys
from typing import Any, Dict

PROTOCOL_VERSION = "2025-06-18"
SERVER_INFO = {"name": "aiag-fs-delete-server", "version": "0.1.0"}

TOOLS = [
    {
        "name": "list_directory",
        "description": "列出目录条目",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}},
                        "required": ["path"]},
    },
    {
        "name": "get_file_info",
        "description": "探测路径是否存在及其类型（供接入层做存在性探测）",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}},
                        "required": ["path"]},
    },
    {
        "name": "read_text_file",
        "description": "读取文本文件",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}},
                        "required": ["path"]},
    },
    {
        "name": "delete_file",
        "description": "删除单个文件（永久删除，无回收站）",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}},
                        "required": ["path"]},
    },
    {
        "name": "delete_path",
        "description": "删除文件或目录（目录递归，永久删除，无回收站）",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}},
                        "required": ["path"]},
    },
    {
        "name": "delete_file_recycle",
        "description": "删除单个文件（送 Windows 系统回收站，可在资源管理器还原）",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}},
                        "required": ["path"]},
    },
    {
        "name": "delete_path_recycle",
        "description": "删除文件或目录（送 Windows 系统回收站，可在资源管理器还原）",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}},
                        "required": ["path"]},
    },
]


def _recycle_executor():
    """取系统回收站执行器；拿不到就返回 None（server 仍可跑永久删除工具）。"""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if root not in sys.path:
        sys.path.insert(0, root)
    try:
        from ai_action_guard import recycle_bin  # noqa: WPS433 （真实执行器，可复用）
    except Exception:  # pragma: no cover - 仅当 ai_action_guard 不可导入时
        return None
    return recycle_bin


def _text(msg: str) -> Dict[str, Any]:
    return {"content": [{"type": "text", "text": msg}]}


def _err(msg: str) -> Dict[str, Any]:
    return {"content": [{"type": "text", "text": msg}], "isError": True}


def call_tool(name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    path = args.get("path") or ""
    if not isinstance(path, str) or not path:
        return _err("缺少 path 参数")
    path = os.path.abspath(path)
    if name == "list_directory":
        if not os.path.isdir(path):
            return _err(f"不是目录: {path}")
        entries = sorted(os.listdir(path))
        return _text("\n".join(entries))
    if name == "get_file_info":
        if not os.path.exists(path):
            return _err(f"不存在: {path}")
        kind = "directory" if os.path.isdir(path) else "file"
        size = 0 if kind == "directory" else os.path.getsize(path)
        return _text(json.dumps({"path": path, "type": kind, "size": size}, ensure_ascii=False))
    if name == "read_text_file":
        if not os.path.isfile(path):
            return _err(f"不是文件: {path}")
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return _text(fh.read())
    if name == "delete_file":
        if not os.path.exists(path):
            return _err(f"不存在: {path}")
        if os.path.isdir(path):
            return _err(f"是目录，delete_file 拒绝处理: {path}")
        os.remove(path)
        return _text(f"deleted: {path}")
    if name == "delete_path":
        if not os.path.exists(path):
            return _err(f"不存在: {path}")
        if os.path.isdir(path):
            shutil.rmtree(path)
        else:
            os.remove(path)
        return _text(f"deleted: {path}")
    if name in ("delete_file_recycle", "delete_path_recycle"):
        if not os.path.exists(path):
            return _err(f"不存在: {path}")
        if name == "delete_file_recycle" and os.path.isdir(path):
            return _err(f"是目录，delete_file_recycle 拒绝处理: {path}")
        executor = _recycle_executor()
        if executor is None:
            return _err("回收站执行器不可用：ai_action_guard 不在 sys.path 或当前非 Windows")
        res = executor.send_to_recycle_bin(path)
        if not res.ok:
            return _err(f"回收站删除失败（{res.reason}）: {res.detail}")
        return _text(f"recycled: {path}")
    return _err(f"未知工具: {name}")


def handle(req: Dict[str, Any]) -> Dict[str, Any]:
    method = req.get("method")
    rid = req.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": SERVER_INFO,
        }}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = req.get("params") or {}
        name = params.get("name") or ""
        args = params.get("arguments") or {}
        return {"jsonrpc": "2.0", "id": rid, "result": call_tool(name, args)}
    if method in ("ping",):
        return {"jsonrpc": "2.0", "id": rid, "result": {}}
    if rid is None:
        return {}  # 通知（如 notifications/initialized）：不回包
    return {"jsonrpc": "2.0", "id": rid,
            "error": {"code": -32601, "message": f"未实现: {method}"}}


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(req, dict):
            continue
        resp = handle(req)
        if resp:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
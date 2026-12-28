"""MCP stdio 客户端（JSON-RPC 2.0，仅标准库）。

用途：把真实 MCP server 的工具接到 Guard 的执行路径上——工具调用前先由
``guard.evaluate`` / ``guard.execute`` 判定，判定通过后本客户端才真正把
``tools/call`` 发给 server。

传输为 MCP stdio 约定：一行一个 JSON 对象，UTF-8；服务端在 stdout 写响应，
stderr 由本客户端接管丢弃（避免污染协议流）。
不发 ``notifications/initialized`` 以外的主动通知；对服务端反向请求
（sampling / elicitation 等）一律回 ``-32601``，避免握手卡死。
"""
from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Sequence

DEFAULT_PROTOCOL_VERSION = "2025-06-18"


class McpError(RuntimeError):
    """MCP 通信或协议错误。"""


class McpStdioClient:
    """一个子进程 = 一个 MCP server 连接。"""

    def __init__(
        self,
        command: Sequence[str],
        env: Optional[Dict[str, str]] = None,
        cwd: Optional[str] = None,
        timeout: float = 20.0,
        client_info: Optional[Dict[str, str]] = None,
    ) -> None:
        if not command:
            raise ValueError("command 不能为空")
        if timeout <= 0:
            raise ValueError("timeout 必须为正数")
        self.command = list(command)
        self.env = dict(env) if env else None
        self.cwd = cwd
        self.timeout = float(timeout)
        self.client_info = client_info or {"name": "ai-action-guard", "version": "0.1.0"}
        self._proc: Optional[subprocess.Popen] = None
        self._reader: Optional[threading.Thread] = None
        self._lines: "queue.Queue[Optional[str]]" = queue.Queue()
        self._next_id = 0
        self.server_info: Dict[str, Any] = {}
        self.protocol_version: str = ""

    # ---------------------------------------------------------------- 生命周期

    def start(self) -> "McpStdioClient":
        if self._proc is not None:
            return self
        try:
            self._proc = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                cwd=self.cwd,
                env={**os.environ, **self.env} if self.env else None,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except (OSError, ValueError) as exc:
            raise McpError(f"启动 MCP server 失败：{exc}") from exc
        self._reader = threading.Thread(target=self._pump, name="mcp-stdout", daemon=True)
        self._reader.start()
        return self

    def _pump(self) -> None:
        proc = self._proc
        assert proc is not None and proc.stdout is not None
        for line in proc.stdout:
            self._lines.put(line)
        self._lines.put(None)  # 进程结束哨兵

    def close(self, timeout: float = 5.0) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:  # pragma: no cover
                pass

    def __enter__(self) -> "McpStdioClient":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # ---------------------------------------------------------------- 协议

    def _write(self, payload: Dict[str, Any]) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            raise McpError("MCP server 未启动")
        try:
            proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
            proc.stdin.flush()
        except (BrokenPipeError, ValueError, OSError) as exc:
            raise McpError(f"写入 MCP server 失败：{exc}") from exc

    def _read_json(self, deadline: float) -> Dict[str, Any]:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise McpError(f"等待 MCP 响应超时（{self.timeout}s）")
            try:
                line = self._lines.get(timeout=remaining)
            except queue.Empty:
                raise McpError(f"等待 MCP 响应超时（{self.timeout}s）") from None
            if line is None:
                raise McpError("MCP server 已退出")
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                # 非协议行的噪声（部分 server 会往 stdout 打印日志）直接跳过
                continue
            if isinstance(obj, dict):
                return obj
        # unreachable

    def _request(self, method: str, params: Optional[Dict[str, Any]] = None,
                 timeout: Optional[float] = None) -> Dict[str, Any]:
        self._next_id += 1
        req_id = self._next_id
        payload: Dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        self._write(payload)
        deadline = time.monotonic() + (timeout or self.timeout)
        while True:
            msg = self._read_json(deadline)
            if msg.get("id") == req_id:
                if "error" in msg and msg["error"] is not None:
                    err = msg["error"]
                    if isinstance(err, dict):
                        raise McpError(f"{method} 失败：[{err.get('code')}] {err.get('message')}")
                    raise McpError(f"{method} 失败：{err}")
                result = msg.get("result")
                return result if isinstance(result, dict) else {"value": result}
            if "id" in msg and "method" in msg:
                # 服务端反向请求：本项目不提供 sampling/elicitation，直接拒绝
                self._write({"jsonrpc": "2.0", "id": msg["id"],
                             "error": {"code": -32601, "message": "client 不支持该方法"}})
            # 其余为通知或带 id 的迟到响应，继续等

    def _notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        payload: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self._write(payload)

    # ---------------------------------------------------------------- 高层方法

    def initialize(self, protocol_version: str = DEFAULT_PROTOCOL_VERSION,
                   capabilities: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        result = self._request("initialize", {
            "protocolVersion": protocol_version,
            "capabilities": capabilities or {},
            "clientInfo": self.client_info,
        })
        self.server_info = result.get("serverInfo", {}) if isinstance(result, dict) else {}
        self.protocol_version = str(result.get("protocolVersion", "")) if isinstance(result, dict) else ""
        self._notify("notifications/initialized")
        return result

    def list_tools(self) -> List[Dict[str, Any]]:
        result = self._request("tools/list", {})
        tools = result.get("tools") if isinstance(result, dict) else None
        if not isinstance(tools, list):
            raise McpError("tools/list 响应缺少 tools 数组")
        return [t for t in tools if isinstance(t, dict)]

    def call_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None,
                  timeout: Optional[float] = None) -> Dict[str, Any]:
        if not name:
            raise ValueError("工具名不能为空")
        return self._request("tools/call", {"name": name, "arguments": arguments or {}},
                             timeout=timeout)

    @staticmethod
    def text_of(result: Dict[str, Any]) -> str:
        """从 tools/call 结果里抽出纯文本（content 数组中的 text 段）。"""
        content = result.get("content") if isinstance(result, dict) else None
        if not isinstance(content, list):
            return ""
        parts = [str(c.get("text", "")) for c in content
                 if isinstance(c, dict) and c.get("type") == "text"]
        return "\n".join(p for p in parts if p)

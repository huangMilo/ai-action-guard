"""P1 连通性探测：真实 @modelcontextprotocol/server-filesystem 是否可握手 + 工具清单。

实盘跑 12 例之前先跑这个，确认 npx 能拉起 server、协议版本与工具数量符合预期
（实测协议 ``2025-06-18``、14 个工具）。工具清单变化时先看这里，再动实盘脚本。

用法::

    python scripts/p1_probe.py
    AIAG_NODE_DIR=D:\\path\\to\\node python scripts/p1_probe.py
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _live_env  # noqa: E402  （同目录助手模块，需先补 sys.path）

ROOT = str(_live_env.ensure_repo_on_path())
_live_env.init_stdout()

from ai_action_guard.backends.mcp_stdio import McpStdioClient

SANDBOX = os.path.join(ROOT, "temp", "sandbox_p1")


def main() -> int:
    try:
        npx = _live_env.require_npx()
    except RuntimeError as exc:
        print(f"[env] {exc}")
        return 2

    os.makedirs(SANDBOX, exist_ok=True)
    cmd = [npx, "-y", "@modelcontextprotocol/server-filesystem", SANDBOX]
    print(f"[cmd] {' '.join(cmd)}")
    with McpStdioClient(cmd, env=_live_env.subprocess_env(), timeout=120.0) as client:
        info = client.initialize()
        print("[serverInfo]", json.dumps(info.get("serverInfo", {}), ensure_ascii=False))
        print("[protocolVersion]", client.protocol_version)
        tools = client.list_tools()
        print(f"[tools] 共 {len(tools)} 个")
        for t in tools:
            schema = t.get("inputSchema") or {}
            props = list((schema.get("properties") or {}).keys())
            print(f"  - {t.get('name')}: {props}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
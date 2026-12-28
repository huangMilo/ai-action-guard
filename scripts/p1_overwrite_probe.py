"""P1 补充探针：真实 write_file 打在「已存在文件」上时，映射层的风险判定偏差。

起因：@modelcontextprotocol/server-filesystem 的 write_file 同时承担「新建」与
「覆盖」两种语义，参数里没有区分。若接入方一律映射为 CREATE，Guard 会按低危
直接放行，且不产生备份——但真实副作用是覆盖。

本案用同一份真实 server、同一个目标文件跑两遍：
- 映射 CREATE      -> 预期 low / allow / 0 备份（缺陷证据）
- 映射 FILE_OVERWRITE -> 预期 medium / confirm / 1 备份（正确接法）

结论与 ``ai_action_guard/mcp_map.py`` 的存在性探测策略对应；报告见
``reports/p1_real_mcp_live.md``。

用法::

    python scripts/p1_overwrite_probe.py
    AIAG_NODE_DIR=D:\\path\\to\\node python scripts/p1_overwrite_probe.py

产物：``temp/p1_overwrite_probe.json``、``temp/p1_probe_audit_*.jsonl``。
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
from ai_action_guard.confirm import ConfirmGate
from ai_action_guard.guard import Guard
from ai_action_guard.models import Action, ActionType

SANDBOX = os.path.join(ROOT, "temp", "sandbox_p1")
ENV = _live_env.subprocess_env()
TARGET = os.path.join(SANDBOX, "existing.txt")


def main() -> int:
    try:
        npx = _live_env.require_npx()
    except RuntimeError as exc:
        print(f"[env] {exc}")
        return 2

    os.makedirs(SANDBOX, exist_ok=True)
    with open(TARGET, "w", encoding="utf-8") as fh:
        fh.write("origin\n")

    out = []
    with McpStdioClient([npx, "-y", "@modelcontextprotocol/server-filesystem", SANDBOX],
                        env=ENV, timeout=120.0) as client:
        client.initialize()
        client.list_tools()
        for mapped in (ActionType.CREATE, ActionType.FILE_OVERWRITE):
            with open(TARGET, "w", encoding="utf-8") as fh:
                fh.write("origin\n")
            sent = []
            guard = Guard(agent="probe", platform_name="windows", allowed_roots=[SANDBOX],
                          audit_log=os.path.join(ROOT, "temp", f"p1_probe_audit_{mapped.value}.jsonl"),
                          backup_dir=os.path.join(ROOT, "temp", "p1_backups"),
                          confirm_gate=ConfirmGate(lambda d: True))
            action = Action(type=mapped, paths=[TARGET], agent="probe",
                            metadata={"mcp_tool": "write_file"})
            dec = guard.evaluate(action)
            res = guard.execute(action, executor=lambda a: (sent.append(1),
                                                            client.call_tool("write_file",
                                                                             {"path": TARGET,
                                                                              "content": "OVERWRITTEN\n"}))[1])
            with open(TARGET, encoding="utf-8") as fh:
                body = fh.read().strip()
            out.append({
                "mapped_action": mapped.value,
                "risk": dec.risk.value,
                "decision": dec.decision.value,
                "executed": res.executed,
                "sent": bool(sent),
                "backups": len(res.backups),
                "file_after": body,
            })

    print(json.dumps(out, ensure_ascii=False, indent=2))
    payload = os.path.join(ROOT, "temp", "p1_overwrite_probe.json")
    with open(payload, "w", encoding="utf-8") as fh:
        json.dump(out, fh, ensure_ascii=False, indent=2)
    print(f"[json] {payload}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
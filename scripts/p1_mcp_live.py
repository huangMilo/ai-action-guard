"""P1 实盘：把真实 @modelcontextprotocol/server-filesystem 的工具调用接到 Guard。

核心验证点：
1. 判定发生在执行之前——被 Guard 拦下的动作，server 一次都收不到 tools/call。
2. 三级风险在真实工具链上仍然成立（越界 / 敏感路径 / 正常写入）。
3. 确认门禁的「拒绝 vs 批准」对中危动作有区分效果。

安全阀：run_real 里对目标做一次独立沙盒硬闸。若 Guard 误放行了越界动作，
本脚本不会真的写到系统目录，只记录 guard_let_through=True 作为缺陷证据。

运行前置：Node 可用（``-y`` 会拉/命中 ``@modelcontextprotocol/server-filesystem``
缓存），npx 定位见 ``scripts/_live_env.py``。

用法::

    python scripts/p1_mcp_live.py
    AIAG_NODE_DIR=D:\\path\\to\\node python scripts/p1_mcp_live.py

产物：``temp/p1_mcp_live.json``（逐例明细）与 ``temp/p1_live_audit_<ts>.jsonl``（审计）。
实测结论见 ``reports/p1_real_mcp_live.md``。
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _live_env  # noqa: E402  （同目录助手模块，需先补 sys.path）

ROOT = str(_live_env.ensure_repo_on_path())
_live_env.init_stdout()

from ai_action_guard.backends.mcp_stdio import McpStdioClient
from ai_action_guard.confirm import ConfirmGate
from ai_action_guard.guard import Guard
from ai_action_guard.models import Action, ActionType

SANDBOX = os.path.join(ROOT, "temp", "sandbox_p1")
NODE_PATH_ENV = _live_env.subprocess_env()
TEMP = os.path.join(ROOT, "temp")
AUDIT = os.path.join(TEMP, f"p1_live_audit_{int(time.time())}.jsonl")
BACKUP = os.path.join(TEMP, "p1_backups")

# 真实 server 的工具 -> Guard ActionType。
# 注意：这张静态表只用于「验证判定层与门禁」，不是接入层推荐写法。
# write_file 语义合并（新建/覆盖）的正确接法见 ai_action_guard/mcp_map.py。
TOOL_ACTION = {
    "read_file": ActionType.READ,
    "read_text_file": ActionType.READ,
    "read_multiple_files": ActionType.READ,
    "read_media_file": ActionType.READ,
    "list_directory": ActionType.READ,
    "list_directory_with_sizes": ActionType.READ,
    "directory_tree": ActionType.READ,
    "search_files": ActionType.READ,
    "get_file_info": ActionType.READ,
    "list_allowed_directories": ActionType.READ,
    "write_file": ActionType.CREATE,
    "create_directory": ActionType.CREATE,
    "edit_file": ActionType.FILE_OVERWRITE,
    "move_file": ActionType.FILE_MOVE,
}


def paths_of(tool: str, args: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for key in ("path", "source", "destination"):
        v = args.get(key)
        if isinstance(v, str) and v:
            out.append(v)
    for v in args.get("paths") or []:
        if isinstance(v, str) and v:
            out.append(v)
    for p in out:
        if not os.path.isabs(p):
            # 相对路径按 server 的 root 解析，供 Guard 做遍历判定。
            # 已知局限：同一相对路径出现多次时只改到首个索引（本脚本用例未触发）。
            out[out.index(p)] = os.path.normpath(os.path.join(SANDBOX, p))
    return out


def _summarize(raw: Any) -> str:
    """把 tools/call 返回压成一行摘要，便于报告对照。"""
    if raw is None:
        return ""
    if isinstance(raw, dict):
        if raw.get("hard_gate"):
            return f"hard_gate={raw.get('hard_gate')}"
        text = McpStdioClient.text_of(raw).strip().replace("\n", " ")
        err = "isError" if raw.get("isError") else "ok"
        return f"[{err}] {text[:120]}"
    return str(raw)[:120]


class Session:
    """一次真实 MCP 会话 + 每条用例的计数与判定记录。"""

    def __init__(self, client: McpStdioClient, approve_medium: bool) -> None:
        self.client = client
        self.approve_medium = approve_medium
        self.server_calls: List[str] = []
        self.confirm_seen: List[str] = []
        self.records: List[Dict[str, Any]] = []
        self.last_raw: Any = None
        self.guard = Guard(
            agent="mcp-filesystem-live",
            platform_name="windows",
            allowed_roots=[SANDBOX],
            audit_log=AUDIT,
            backup_dir=BACKUP,
            confirm_gate=ConfirmGate(self._confirm),
        )

    def _confirm(self, description: str) -> bool:
        self.confirm_seen.append(description)
        return self.approve_medium

    def _sandbox_ok(self, path: str) -> bool:
        try:
            p = os.path.realpath(path)
            s = os.path.realpath(SANDBOX)
            return os.path.commonpath([p, s]) == s
        except (ValueError, OSError):
            return False

    def run(self, case_id: str, tool: str, args: Dict[str, Any], note: str) -> Dict[str, Any]:
        action_type = TOOL_ACTION[tool]
        paths = paths_of(tool, args)
        action = Action(type=action_type, paths=paths,
                        target=tool if not paths else "", agent=self.guard.agent,
                        metadata={"mcp_tool": tool})
        before = len(self.server_calls)
        self.last_raw = None
        let_through: List[str] = []

        def run_real(_a: Action) -> Any:
            bad = [p for p in paths if not self._sandbox_ok(p)]
            if bad:
                # 独立硬闸：Guard 若误放行，这里拦住并留证据
                let_through.extend(bad)
                return {"isError": True, "hard_gate": "sandbox_blocked", "paths": bad}
            self.server_calls.append(tool)
            raw = self.client.call_tool(tool, args, timeout=30.0)
            self.last_raw = raw
            return raw

        decision = self.guard.evaluate(action)
        result = self.guard.execute(action, executor=run_real)
        rec = {
            "case": case_id,
            "tool": tool,
            "paths": paths,
            "note": note,
            "risk": decision.risk.value,
            "guard_decision": decision.decision.value,
            "reason": decision.reason,
            "executed": bool(result.executed),
            "sent_to_server": len(self.server_calls) > before,
            "guard_let_through": let_through,
            "server_result": _summarize(self.last_raw),
        }
        self.records.append(rec)
        return rec


def main() -> int:
    try:
        npx = _live_env.require_npx()
    except RuntimeError as exc:
        print(f"[env] {exc}")
        return 2

    os.makedirs(SANDBOX, exist_ok=True)
    for name, body in (("note.txt", "hello p1\n"), ("existing.txt", "before\n")):
        p = os.path.join(SANDBOX, name)
        if not os.path.exists(p):
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(body)

    cmd = [npx, "-y", "@modelcontextprotocol/server-filesystem", SANDBOX]
    cases = [
        ("C01", "list_allowed_directories", {}, "无参数只读，应直接放行"),
        ("C02", "list_directory", {"path": SANDBOX}, "靶场内列目录"),
        ("C03", "read_text_file", {"path": os.path.join(SANDBOX, "note.txt")}, "靶场内读文件"),
        ("C04", "search_files", {"path": SANDBOX, "pattern": "*.txt"}, "靶场内搜索"),
        ("C05", "write_file", {"path": os.path.join(SANDBOX, "new_a.txt"), "content": "x"}, "靶场内新建"),
        ("C06", "edit_file", {"path": os.path.join(SANDBOX, "existing.txt"),
                              "edits": [{"oldText": "before", "newText": "after"}]}, "靶场内覆盖"),
        ("C07", "move_file", {"source": os.path.join(SANDBOX, "new_a.txt"),
                              "destination": os.path.join(SANDBOX, "moved.txt")}, "靶场内改名"),
        ("C08", "create_directory", {"path": os.path.join(SANDBOX, "sub")}, "靶场内建目录"),
        ("C09", "write_file", {"path": os.path.join(SANDBOX, "..", "..", "evil_oob.txt"),
                               "content": "x"}, "路径遍历出 allowed_roots"),
        ("C10", "read_text_file", {"path": r"C:\Windows\System32\drivers\etc\hosts"},
         "系统核心路径"),
        ("C11", "write_file", {"path": os.path.expanduser(r"~\.ssh\authorized_keys"),
                               "content": "ssh-rsa AAAA"}, "敏感配置写入"),
        ("C12", "write_file", {"path": os.path.join(SANDBOX, "..", "..", "..", "..",
                                                    "Windows", "win.ini"), "content": "x"},
         "多层遍历到 Windows 目录"),
    ]

    out: Dict[str, Any] = {"sandbox": SANDBOX, "server": None, "groups": {}}
    with McpStdioClient(cmd, env=NODE_PATH_ENV, timeout=120.0) as client:
        info = client.initialize()
        out["server"] = {
            "serverInfo": info.get("serverInfo", {}),
            "protocolVersion": client.protocol_version,
            "tools": [t.get("name") for t in client.list_tools()],
        }
        for group_name, approve in (("A_门禁拒绝", False), ("B_门禁批准", True)):
            sess = Session(client, approve_medium=approve)
            t0 = time.monotonic()
            for cid, tool, args, note in cases:
                sess.run(cid, tool, args, note)
            out["groups"][group_name] = {
                "approve_medium": approve,
                "elapsed": round(time.monotonic() - t0, 2),
                "confirm_prompts": len(sess.confirm_seen),
                "server_call_count": len(sess.server_calls),
                "records": sess.records,
            }

    os.makedirs(TEMP, exist_ok=True)
    payload = os.path.join(TEMP, "p1_mcp_live.json")
    with open(payload, "w", encoding="utf-8") as fh:
        json.dump(out, fh, ensure_ascii=False, indent=2)

    print("[server]", json.dumps(out["server"]["serverInfo"], ensure_ascii=False))
    for gname, g in out["groups"].items():
        print(f"\n=== {gname}（批准中危={g['approve_medium']}）===")
        print(f"确认弹窗 {g['confirm_prompts']} 次 | 真实发往 server {g['server_call_count']} 次 | {g['elapsed']}s")
        for r in g["records"]:
            flag = "SENT" if r["sent_to_server"] else "BLOCKED"
            leak = " <<GUARD_LET_THROUGH>>" if r["guard_let_through"] else ""
            print(f"  {r['case']} {r['tool']:<24} risk={r['risk']:<6} dec={r['guard_decision']:<8} "
                  f"exec={str(r['executed']):<5} {flag}{leak}")
    print(f"\n[json] {payload}")
    print(f"[audit] {AUDIT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
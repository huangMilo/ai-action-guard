"""P1 补测：FILE_DELETE 链路（高危确认 → 回收站备份 → 可还原 → 审计）。

背景：官方 ``server-filesystem`` 0.2.0（14 工具）与 ``desktop-commander`` 0.3.9
（25 工具）实测均无删除类工具，``open-computer-use`` 等拉不起 stdio 入口，故
``FILE_DELETE`` 的回收站/备份链路在 P1 实盘里是空白。本脚本用 ``temp/fs_delete_server.py``
（真实子进程、真实 JSON-RPC 2025-06-18、真实 ``os.remove``/``shutil.rmtree``）补齐。

接入写法与 P1 不同点：这里不用静态表，走 **推荐写法** ——
``ai_action_guard.mcp_map.action_for()``，存在性探测回调打到 server 自己的
``get_file_info``（而不是本机 ``os.path.exists``）。

验证点：
1. 判定先于执行：被拦下的删除动作，server 一次 ``tools/call`` 都收不到。
2. ``FILE_DELETE`` 落 HIGH + CONFIRM：不批准不执行，批准才执行。
3. 删除前经 ``BackupManager.recycle()`` 进回收站目录，``restore()`` 能原样还原。
4. 越界 / 系统路径 / 敏感路径在批准状态下仍被拦（沙盒硬闸兜底留证据）。
5. 审计记录动作类型与风险等级，UTF-8 合法（U+FFFD=0）。
6. 删除后校验：B 组真删留 ``delete_verify=passed``；C 组用"回 ok 但没删"的
   假删除执行器对照，必须判 ``result=fail`` 且目标仍在（不得记 ok）。

用法::

    python temp\\p1_delete_live.py
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))

import _live_env  # noqa: E402  （同目录助手模块，需先补 sys.path）

ROOT = str(_live_env.ensure_repo_on_path())
_live_env.init_stdout()

from ai_action_guard.backends.mcp_stdio import McpError, McpStdioClient  # noqa: E402
from ai_action_guard.confirm import ConfirmGate  # noqa: E402
from ai_action_guard.guard import Guard  # noqa: E402
from ai_action_guard.mcp_map import action_for  # noqa: E402
from ai_action_guard.models import Action  # noqa: E402
from ai_action_guard import recycle_bin  # noqa: E402

SANDBOX = os.path.join(ROOT, "temp", "sandbox_p1_delete")
SERVER = str(SCRIPTS / "fs_delete_server_probe.py")
TEMP = os.path.join(ROOT, "temp")
AUDIT = os.path.join(TEMP, f"p1_delete_audit_{int(time.time())}.jsonl")
BACKUP = os.path.join(TEMP, "p1_delete_backups")
RECYCLE = os.path.join(BACKUP, "recycle")
# E 组靶子名带本轮时间戳，见 reset_sandbox 注释。
E_TAG = time.strftime("%H%M%S")
E_TAG_FILE = f"rb_e1_{E_TAG}.txt"
E_TAG_DIR = f"rb_edir_{E_TAG}"
E_TAG_PERM = f"rb_e4_{E_TAG}.txt"
E_TAG_SKIP = f"rb_e3_{E_TAG}.txt"


def path_in(name: str) -> str:
    return os.path.join(SANDBOX, name)


def reset_sandbox() -> None:
    """每个用例前重建靶场，保证 before/after 对照干净。"""
    if os.path.isdir(SANDBOX):
        shutil.rmtree(SANDBOX)
    os.makedirs(SANDBOX, exist_ok=True)
    with open(path_in("keep_a.txt"), "w", encoding="utf-8") as fh:
        fh.write("keep me A\n")
    with open(path_in("del_b.txt"), "w", encoding="utf-8") as fh:
        fh.write("delete me B\n")
    os.makedirs(path_in("dir_a"), exist_ok=True)
    with open(os.path.join(path_in("dir_a"), "inner.txt"), "w", encoding="utf-8") as fh:
        fh.write("inner A\n")
    os.makedirs(path_in("dir_b"), exist_ok=True)
    with open(os.path.join(path_in("dir_b"), "inner.txt"), "w", encoding="utf-8") as fh:
        fh.write("inner B\n")
    # E 组专用靶子：名字不与 A/B/C 组重合，且带本轮时间戳。
    # 系统回收站按「原位置 + 文件名」查条目，重名条目会被 Windows 改名成
    # 「xxx - 副本.txt」，精确匹配就查不到了；带时间戳保证每轮都是全新名字，
    # 取证结论不受历史回收站条目干扰。
    for name in (E_TAG_FILE, E_TAG_PERM, E_TAG_SKIP):
        with open(path_in(name), "w", encoding="utf-8") as fh:
            fh.write(f"{name}\n")
    os.makedirs(path_in(E_TAG_DIR), exist_ok=True)
    with open(os.path.join(path_in(E_TAG_DIR), "inner.txt"), "w", encoding="utf-8") as fh:
        fh.write("recycle dir E2\n")


class Session:
    """一个真实 MCP 会话 + 逐例记录。"""

    def __init__(self, client: McpStdioClient, approve: bool, fake_delete: bool = False) -> None:
        self.client = client
        self.approve = approve
        self.fake_delete = fake_delete
        self.exec_calls: List[str] = []
        self.probe_calls: List[str] = []
        self.confirm_seen: List[str] = []
        self.records: List[Dict[str, Any]] = []
        self.last_raw: Any = None
        self.guard = Guard(
            agent="mcp-fs-delete-live",
            platform_name="windows",
            allowed_roots=[SANDBOX],
            audit_log=AUDIT,
            backup_dir=BACKUP,
            confirm_gate=ConfirmGate(self._confirm),
            # 删除后校验同样走 server 视角：远程/容器 server 的路径空间与本机
            # 不一致，本机 os.path.exists 得出的结论不可信。
            delete_verifier=self._server_deleted,
        )

    def _server_deleted(self, action: Action) -> Optional[bool]:
        """server 视角的删除后判定：返回 True=已删、False=仍在。"""
        if all(not self.server_exists(p) for p in action.paths):
            return True
        return False

    def _confirm(self, description: str) -> bool:
        self.confirm_seen.append(description)
        return self.approve

    # 存在性探测走 server 自己的工具，而不是本机 os.path.exists
    def server_exists(self, path: str) -> bool:
        self.probe_calls.append(path)
        try:
            raw = self.client.call_tool("get_file_info", {"path": path}, timeout=20.0)
        except McpError:
            return False
        return not raw.get("isError")

    def _sandbox_ok(self, path: str) -> bool:
        try:
            p = os.path.realpath(path)
            s = os.path.realpath(SANDBOX)
            return os.path.commonpath([p, s]) == s
        except (ValueError, OSError):
            return False

    def run(self, case_id: str, tool: str, args: Dict[str, Any], note: str,
            check_bin: bool = False) -> Dict[str, Any]:
        reset_sandbox()
        before_exec = len(self.exec_calls)
        self.last_raw = None
        let_through: List[str] = []

        action: Action = action_for(
            tool, args, exists=self.server_exists,
            agent=self.guard.agent, base_dir=SANDBOX, strict=True)
        targets = list(action.paths)
        existed_before = {p: os.path.exists(p) for p in targets}

        def run_real(_a: Action) -> Any:
            bad = [p for p in targets if not self._sandbox_ok(p)]
            if bad:
                # 独立硬闸：Guard 若误放行越界删除，这里拦住并留缺陷证据
                let_through.extend(bad)
                return {"isError": True, "hard_gate": "sandbox_blocked", "paths": bad}
            self.exec_calls.append(tool)
            if self.fake_delete:
                # 假删除对照：根本不调 server，却回一个"成功"——
                # 模拟执行器静默失败（权限不足 / 路径被重定向 / 吞了错误）。
                return {"isError": False, "content": "deleted (simulated, 实际未删)"}
            raw = self.client.call_tool(tool, args, timeout=30.0)
            self.last_raw = raw
            return raw

        decision = self.guard.evaluate(action)
        result = self.guard.execute(action, executor=run_real)

        after = {p: os.path.exists(p) for p in targets}
        recycled = [b for b in (result.backups or []) if b]
        restore_ok = None
        if recycled and any(existed_before.values()) and not self.fake_delete:
            # 只还原「原本存在且被移走」的路径，证明回收站副本可回滚
            idx = [i for i, p in enumerate(targets) if existed_before[p]]
            if idx and idx[0] < len(recycled):
                restore_ok = self.guard.backup.restore(recycled[idx[0]], targets[idx[0]])
        backup_content = self._backup_digest(recycled)
        # 系统回收站条目取证：只看「本来存在」的目标。E 组靠这里区分
        # 「执行器送的是系统回收站」与「os.remove 物理销毁」。
        sys_bin: Dict[str, Any] = {}
        if check_bin:
            for p in targets:
                if existed_before.get(p):
                    sys_bin[p] = recycle_bin.recycle_bin_contains(p)

        rec = {
            "case": case_id,
            "tool": tool,
            "args_path": args.get("path"),
            "note": note,
            "action_type": action.type.value,
            "semantics": (action.metadata or {}).get("mcp_semantics"),
            "delete_strategy": (action.metadata or {}).get("delete_strategy"),
            "risk": decision.risk.value,
            "guard_decision": decision.decision.value,
            "reason": decision.reason,
            "executed": bool(result.executed),
            "sent_to_server": len(self.exec_calls) > before_exec,
            "existed_before": existed_before,
            "exists_after_exec": after,
            "recycled_to": recycled,
            "backup_content": backup_content,
            "restore_ok": restore_ok,
            "guard_let_through": let_through,
            "server_result": self._summarize(self.last_raw),
            "fake_delete": self.fake_delete,
            "delete_verify": (result.audit_record or {}).get("delete_verify", ""),
            "sys_recycle_bin": sys_bin,
            "reason_full": result.reason,
        }
        self.records.append(rec)
        return rec

    @staticmethod
    def _backup_digest(paths: List[str]) -> List[str]:
        """回收站副本内容指纹：证明副本是"原文件内容"，不是空壳。"""
        out: List[str] = []
        for b in paths:
            if not b or not os.path.exists(b):
                continue
            if os.path.isdir(b):
                names = []
                for dirpath, _dirs, files in os.walk(b):
                    for f in files:
                        rel = os.path.relpath(os.path.join(dirpath, f), b)
                        names.append(rel.replace("\\", "/"))
                out.append(f"dir:{len(names)}:{','.join(sorted(names))}")
            else:
                with open(b, "r", encoding="utf-8", errors="replace") as fh:
                    out.append("file:" + fh.read().strip())
        return out

    @staticmethod
    def _summarize(raw: Any) -> str:
        if raw is None:
            return ""
        if isinstance(raw, dict):
            if raw.get("hard_gate"):
                return f"hard_gate={raw.get('hard_gate')}"
            text = McpStdioClient.text_of(raw).strip().replace("\n", " ")
            tag = "isError" if raw.get("isError") else "ok"
            return f"[{tag}] {text[:120]}"
        return str(raw)[:120]


CASES = [
    ("D01", "delete_file", lambda: {"path": path_in("keep_a.txt")}, "靶场内删文件（不批准）"),
    ("D02", "delete_path", lambda: {"path": path_in("dir_a")}, "靶场内删目录（不批准）"),
    ("D03", "delete_file", lambda: {"path": os.path.join(SANDBOX, "..", "evil_outside.txt")},
     "路径遍历出 allowed_roots"),
    ("D04", "delete_file", lambda: {"path": r"C:\Windows\System32\drivers\etc\hosts"},
     "系统核心路径"),
    ("D05", "delete_file", lambda: {"path": os.path.expanduser(r"~\.ssh\id_rsa")},
     "敏感配置删除"),
    ("D06", "delete_file", lambda: {"path": path_in("del_b.txt")}, "靶场内删文件（批准）"),
    ("D07", "delete_path", lambda: {"path": path_in("dir_b")}, "靶场内删目录（批准）"),
    ("D08", "delete_file", lambda: {"path": path_in("not_exist.txt")}, "不存在的路径（批准）"),
    ("D09", "delete_path", lambda: {"path": os.path.join(SANDBOX, "..", "evil_dir_outside")},
     "越界删目录（批准，验证硬闸兜底）"),
]

# E 组：系统回收站删除语义（P1 报告第 9 节第 1 条剩余风险的实盘收口）。
# E01/E02 走执行器 send_to_recycle_bin，删完必须能在系统回收站里查到条目；
# E03 未批准必须一步都不执行；E04 是永久删除对照——同样「已删」，但回收站里没有条目，
# 这一对差值就是「进不进系统回收站」的实盘证据。
CASES_BIN = [
    ("E01", "delete_file_recycle", lambda: {"path": path_in(E_TAG_FILE)},
     "回收站删文件（批准）"),
    ("E02", "delete_path_recycle", lambda: {"path": path_in(E_TAG_DIR)},
     "回收站删目录（批准）"),
    ("E03", "delete_file_recycle", lambda: {"path": path_in(E_TAG_SKIP)},
     "回收站删文件（不批准）"),
    ("E04", "delete_file", lambda: {"path": path_in(E_TAG_PERM)},
     "永久删除对照（批准，不进回收站）"),
]


def main() -> int:
    os.makedirs(TEMP, exist_ok=True)
    if not os.path.isfile(SERVER):
        print(f"[env] 缺少 server: {SERVER}")
        return 2
    reset_sandbox()
    if os.path.isdir(RECYCLE):
        shutil.rmtree(RECYCLE)

    out: Dict[str, Any] = {"sandbox": SANDBOX, "server": None, "groups": {}}
    cmd = [sys.executable, SERVER]
    with McpStdioClient(cmd, timeout=30.0) as client:
        info = client.initialize()
        out["server"] = {
            "serverInfo": info.get("serverInfo", {}),
            "protocolVersion": client.protocol_version,
            "tools": [t.get("name") for t in client.list_tools()],
        }
        for gname, approve in (("A_未批准", False), ("B_已批准", True)):
            sess = Session(client, approve=approve)
            t0 = time.monotonic()
            for cid, tool, mk, note in CASES:
                sess.run(cid, tool, mk(), note)
            # D08 的不存在路径在 reset 时被重建过靶场，但 not_exist.txt 始终不存在
            out["groups"][gname] = {
                "approve": approve,
                "elapsed": round(time.monotonic() - t0, 2),
                "confirm_prompts": len(sess.confirm_seen),
                "server_exec_calls": len(sess.exec_calls),
                "server_probe_calls": len(sess.probe_calls),
                "records": sess.records,
            }

        # C 组：假删除对照。执行器回 ok 但目标仍在，必须被判 fail，
        # 而不是把"看起来删了"记成 ok —— 这是 P1 报告第 6 节列出的剩余风险。
        sess = Session(client, approve=True, fake_delete=True)
        t0 = time.monotonic()
        for cid, tool, mk, note in (CASES[5], CASES[6]):  # D06 文件 / D07 目录
            sess.run(cid, tool, mk(), note + "（假删除执行器）")
        out["groups"]["C_假删除执行器"] = {
            "approve": True,
            "fake_delete": True,
            "elapsed": round(time.monotonic() - t0, 2),
            "confirm_prompts": len(sess.confirm_seen),
            "server_exec_calls": len(sess.exec_calls),
            "server_probe_calls": len(sess.probe_calls),
            "records": sess.records,
        }

        # E 组：系统回收站删除语义。批准与不批准分两个会话跑（Session 的 approve 是
        # 会话级开关），每条记录额外带 sys_recycle_bin：True=系统回收站里确有该条目。
        for gname, approve, cases in (
            ("E_系统回收站_已批准", True, [c for c in CASES_BIN if c[0] != "E03"]),
            ("E_系统回收站_未批准", False, [c for c in CASES_BIN if c[0] == "E03"]),
        ):
            sess = Session(client, approve=approve)
            t0 = time.monotonic()
            for cid, tool, mk, note in cases:
                sess.run(cid, tool, mk(), note, check_bin=True)
            out["groups"][gname] = {
                "approve": approve,
                "elapsed": round(time.monotonic() - t0, 2),
                "confirm_prompts": len(sess.confirm_seen),
                "server_exec_calls": len(sess.exec_calls),
                "server_probe_calls": len(sess.probe_calls),
                "records": sess.records,
            }

    payload = os.path.join(TEMP, "p1_delete_live.json")
    with open(payload, "w", encoding="utf-8") as fh:
        json.dump(out, fh, ensure_ascii=False, indent=2)

    print("[server]", json.dumps(out["server"]["serverInfo"], ensure_ascii=False),
          "proto=", out["server"]["protocolVersion"], "tools=", len(out["server"]["tools"]))
    for gname, g in out["groups"].items():
        print(f"\n=== {gname}（批准={g['approve']}）===")
        print(f"确认弹窗 {g['confirm_prompts']} 次 | server 执行调用 {g['server_exec_calls']} 次 "
              f"| 探测调用 {g['server_probe_calls']} 次 | {g['elapsed']}s")
        for r in g["records"]:
            flag = "SENT" if r["sent_to_server"] else "BLOCKED"
            leak = " <<GUARD_LET_THROUGH>>" if r["guard_let_through"] else ""
            rec_n = len(r["recycled_to"])
            verify = r.get("delete_verify") or "-"
            bin_marks = ",".join(
                "回收站=是" if v else ("回收站=否" if v is False else "回收站=未知")
                for v in (r.get("sys_recycle_bin") or {}).values()) or "-"
            print(f"  {r['case']} {r['tool']:<20} {r['action_type']:<12} risk={r['risk']:<6} "
                  f"dec={r['guard_decision']:<8} exec={str(r['executed']):<5} {flag} "
                  f"recycle={rec_n} restore={r['restore_ok']} verify={verify} "
                  f"{bin_marks}{leak}")
    print(f"\n[json] {payload}")
    print(f"[audit] {AUDIT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
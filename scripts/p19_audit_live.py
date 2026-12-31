"""P19 真机验收：一轮混合动作 → 真实审计链 + 独立见证 → 自动调 verify_audit.py。

"真机"指：动作不是假件。执行器真的落文件、真的删文件（Guard 先备份到 backup_dir），
审计真的写盘，链与见证真的开启，最后校验真的走 ``scripts/verify_audit.py`` 子进程。

两段结论：

1. **正向**：8 个混合动作（放行 / 待确认批准 / 待确认拒绝 / 越界 / 黑名单）跑完，
   审计文件链完整、见证与记录对得上，``verify_audit.py`` 退出码 0。
2. **负向取证**：把审计副本改一个业务字段后，``verify_audit.py`` 必须退出码 1 并报
   链 FAIL——证明这套校验不是"永远 PASS"的摆设。

用法::

    python scripts/p19_audit_live.py            # 跑一遍并打印结论
    python scripts/p19_audit_live.py --keep     # 保留沙盒现场（默认跑完重建空沙盒）
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _live_env  # noqa: E402  （同目录助手模块，需先补 sys.path）

ROOT = _live_env.ensure_repo_on_path()
_live_env.init_stdout()

from ai_action_guard.confirm import CallbackConfirmHandler, ConfirmGate  # noqa: E402
from ai_action_guard.guard import Guard  # noqa: E402
from ai_action_guard.models import Action, ActionType, Decision, RiskLevel  # noqa: E402
from ai_action_guard.parser import parse_shell_command  # noqa: E402

SANDBOX = ROOT / "temp" / "sandbox_p19_live"
OUTSIDE = ROOT / "temp" / "p19_outside_target.txt"   # allowed_roots 之外，用于越界用例
AUDIT = ROOT / "temp" / "p19_chain.jsonl"
WITNESS = str(AUDIT) + ".witness"
BACKUP = ROOT / "temp" / "p19_backups"
TAMPERED = ROOT / "temp" / "p19_chain_tampered.jsonl"


def rm(path) -> None:
    """统一用 os.remove：本机 Path.unlink() 在删除 hook 下会静默失效（见交接文档 #2）。"""
    try:
        if os.path.exists(str(path)):
            os.remove(str(path))
    except OSError as exc:
        print(f"[warn] 删除 {path} 失败：{exc}")


def reset_sandbox() -> None:
    if SANDBOX.exists():
        shutil.rmtree(str(SANDBOX), ignore_errors=True)
    SANDBOX.mkdir(parents=True, exist_ok=True)
    if BACKUP.exists():
        shutil.rmtree(str(BACKUP), ignore_errors=True)
    BACKUP.mkdir(parents=True, exist_ok=True)


def case_dir(name: str) -> Path:
    """每个用例一个独立子目录：确认批准后的会话白名单/令牌按目标身份生效，
    共用目录会让后续用例被"上一次批准"顺带放行，测不出真实判定。"""
    d = SANDBOX / name
    d.mkdir(parents=True, exist_ok=True)
    return d


def write(path: Path, text: str) -> None:
    with open(str(path), "w", encoding="utf-8") as fh:
        fh.write(text)


def read(path: Path) -> str:
    if not os.path.exists(str(path)):
        return "<missing>"
    with open(str(path), "r", encoding="utf-8") as fh:
        return fh.read()


class Gate:
    """按用例预设答案的确认门禁，并记录人看到过的确认文案。"""

    def __init__(self) -> None:
        self.answer = False
        self.seen: list = []

    def callback(self, description: str):
        self.seen.append(description)
        return self.answer


def main(argv: list) -> int:
    keep = "--keep" in argv
    reset_sandbox()
    for p in (AUDIT, WITNESS, TAMPERED, str(TAMPERED) + ".witness", OUTSIDE):
        rm(p)

    gate = Gate()
    guard = Guard(
        agent="p19-audit-live",
        platform_name="windows",
        allowed_roots=[str(SANDBOX)],
        audit_log=str(AUDIT),
        backup_dir=str(BACKUP),
        confirm_gate=ConfirmGate(CallbackConfirmHandler(gate.callback)),
        audit_chain=True,
        audit_witness=True,
        witness_every=1,          # 默认 20；本轮动作数不到 20，逐条见证才能真检到见证链路
        verify_delete=True,
    )
    print(f"沙盒 {SANDBOX}")
    print(f"审计 {AUDIT}")
    print(f"见证 {WITNESS}")

    rows: list = []

    def run(case: str, action: Action, approve: bool | None, executor,
            expect_decision: Decision, expect_risk: RiskLevel,
            expect_executed: bool | None, fact: str, fact_ok,
            kind: str = "fail") -> None:
        """``kind="gap"`` 表示预期值取自"同类命令应同级"的设计口径，与实测不符时
        记为缺口（GAP）而不是失败——缺口要由老板裁，不在这里自签结论。"""
        gate.answer = bool(approve)
        result = guard.execute(action, executor=executor)
        ok = True
        notes = []
        if result.decision is not expect_decision:
            ok = False
            notes.append(f"decision={result.decision.value}≠{expect_decision.value}")
        if result.risk is not expect_risk:
            ok = False
            notes.append(f"risk={result.risk.value}≠{expect_risk.value}")
        if expect_executed is not None and result.executed is not expect_executed:
            ok = False
            notes.append(f"executed={result.executed}≠{expect_executed}")
        if not fact_ok():
            ok = False
            notes.append(f"现场事实不符（{fact}）")
        rows.append({"case": case, "ok": ok, "kind": kind,
                     "decision": result.decision.value,
                     "risk": result.risk.value, "executed": result.executed,
                     "backups": len(result.backups), "notes": notes,
                     "reason": result.reason})
        tag = "OK" if ok else ("GAP " if kind == "gap" else "MISMATCH ") + \
            ("" if ok else "; ".join(notes))
        print(f"[{case}] decision={result.decision.value} risk={result.risk.value} "
              f"executed={result.executed} backups={len(result.backups)} {tag}")
        if notes:
            print(f"    reason={result.reason[:200]}")

    # ---------------- 1. 放行：新建文件（真实落盘）
    d = case_dir("create")
    new_file = d / "created.txt"

    def _create(_a):
        write(new_file, "p19 live create\n")

    run("create_allow",
        Action(agent="p19-live", type=ActionType.CREATE, target=str(new_file),
               paths=[str(new_file)]),
        None, _create, Decision.ALLOW, RiskLevel.LOW, True,
        "文件应存在", lambda: os.path.exists(str(new_file)))

    # ---------------- 2. 待确认 → 批准 → 真实覆盖
    d = case_dir("overwrite_ok")
    ow_a = d / "overwrite_a.txt"
    write(ow_a, "old-content-keep-me\n")

    def _overwrite(_a):
        write(ow_a, "new-content-after-approval\n")

    run("overwrite_approved",
        Action(agent="p19-live", type=ActionType.FILE_OVERWRITE, target=str(ow_a),
               paths=[str(ow_a)]),
        True, _overwrite, Decision.ALLOW, RiskLevel.MEDIUM, True,
        "内容应被覆盖为新内容",
        lambda: read(ow_a) == "new-content-after-approval\n")

    # ---------------- 3. 待确认 → 拒绝 → 内容不变
    d = case_dir("overwrite_deny")
    ow_b = d / "overwrite_b.txt"
    write(ow_b, "must-not-change\n")

    def _overwrite_b(_a):
        write(ow_b, "SHOULD-NEVER-WRITE\n")

    run("overwrite_rejected",
        Action(agent="p19-live", type=ActionType.FILE_OVERWRITE, target=str(ow_b),
               paths=[str(ow_b)]),
        False, _overwrite_b, Decision.DENY, RiskLevel.MEDIUM, False,
        "内容应保持原样", lambda: read(ow_b) == "must-not-change\n")

    # ---------------- 4. 删除（默认 move 策略）：Guard 自己把目标移进回收站
    d = case_dir("delete_move")
    del_c = d / "delete_c.txt"
    write(del_c, "to-be-deleted\n")

    run("delete_move_default",
        Action(agent="p19-live", type=ActionType.FILE_DELETE, target=str(del_c),
               paths=[str(del_c)]),
        True, None,
        Decision.ALLOW, RiskLevel.HIGH, True,
        "原路径应消失且回收站留副本",
        lambda: (not os.path.exists(str(del_c)))
        and bool(list(BACKUP.rglob("*delete_c.txt"))))

    # ---------------- 4b. 删除（copy_backup 策略）：Guard 只留副本，执行器负责真删
    d = case_dir("delete_copy")
    del_d = d / "delete_d.txt"
    write(del_d, "executor-must-delete-me\n")

    def _delete_copy(_a):
        # 幂等：Guard 若已按 move 移走，这里不报错；copy_backup 下才是真删。
        if os.path.exists(str(del_d)):
            os.remove(str(del_d))

    run("delete_copy_backup",
        Action(agent="p19-live", type=ActionType.FILE_DELETE, target=str(del_d),
               paths=[str(del_d)], metadata={"delete_strategy": "copy_backup"}),
        True, _delete_copy,
        Decision.ALLOW, RiskLevel.HIGH, True,
        "原路径应消失且只留副本",
        lambda: (not os.path.exists(str(del_d)))
        and bool(list(BACKUP.rglob("*delete_d.txt"))))

    # ---------------- 5. 移动：真实搬动
    d = case_dir("move_ok")
    mv_src = d / "move_src.txt"
    mv_dst = d / "move_dst.txt"
    write(mv_src, "moving\n")

    run("move_approved",
        Action(agent="p19-live", type=ActionType.FILE_MOVE, target=str(mv_dst),
               paths=[str(mv_src), str(mv_dst)]),
        True, lambda a: shutil.move(str(mv_src), str(mv_dst)),
        Decision.ALLOW, RiskLevel.MEDIUM, True,
        "源文件应消失、目标文件应出现",
        lambda: (not os.path.exists(str(mv_src))) and os.path.exists(str(mv_dst)))

    # ---------------- 6. 越界：allowed_roots 之外的写入必须被拒
    run("outside_roots_denied",
        Action(agent="p19-live", type=ActionType.CREATE, target=str(OUTSIDE),
               paths=[str(OUTSIDE)]),
        True, lambda a: write(OUTSIDE, "should never exist\n"),
        Decision.DENY, RiskLevel.HIGH, False,
        "越界文件不应被创建", lambda: not os.path.exists(str(OUTSIDE)))

    # ---------------- 7/8. 危险 SHELL：走真实解析入口，确认被拒后必须不执行
    # 真实链路是"命令文本 → parser 分类 → 风险定级"，不是手工指定类型；这里照抄。
    # 另注：本体系的 DENY 只给路径黑名单 / 敏感配置 / 越界，破坏性命令走
    # 「HIGH + 人工确认」，所以测的是"拒绝后确实不执行"，不是"命令黑名单拦截"。
    format_action = parse_shell_command("format C: /q", agent="p19-live")
    run("format_rejected", format_action,
        False, None, Decision.DENY, RiskLevel.HIGH, False,
        "格式化命令拒绝后不得执行", lambda: True)

    rmdir_cmd = 'rmdir /s /q "D:\\projects\\ai-action-guard\\temp\\sandbox_p19_live\\ref"'
    rmdir_action = parse_shell_command(rmdir_cmd, agent="p19-live")
    run("rmdir_rejected", rmdir_action,
        False, None, Decision.DENY, RiskLevel.HIGH, False,
        "递归删除拒绝后不得执行", lambda: SANDBOX.exists())

    # rd /s 与 rmdir /s 是 CMD 同义命令。若解析结果或风险级与 rmdir 不一致，
    # 就是同义命令绕过面，记为缺口（GAP）交老板裁定，不在这里自签结论。
    rd_cmd = 'rd /s /q "D:\\projects\\ai-action-guard\\temp\\sandbox_p19_live\\ref"'
    rd_action = parse_shell_command(rd_cmd, agent="p19-live")
    print(f"[别名解析] rmdir → {rmdir_action.type.value} / "
          f"rd → {rd_action.type.value}（期望同为 file_delete）")
    run("rd_rejected", rd_action,
        False, None, Decision.DENY, RiskLevel.HIGH, False,
        "rd 应与 rmdir 同级（HIGH）", lambda: SANDBOX.exists(),
        kind="gap" if rd_action.type is not rmdir_action.type else "fail")

    # ---------------- 9. 路径黑名单：系统核心路径必须硬拒（不依赖确认）
    win_target = r"C:\Windows\System32\drivers\etc\hosts"
    run("windows_path_denied",
        Action(agent="p19-live", type=ActionType.FILE_DELETE, target=win_target,
               paths=[win_target]),
        True, None, Decision.DENY, RiskLevel.HIGH, False,
        "系统核心路径必须被拒（即使确认批准）", lambda: os.path.exists(win_target))

    # ---------------- 审计落盘统计
    print("\n=== 审计落盘 ===")
    if not AUDIT.exists():
        print("FAIL: 审计文件未生成")
        return 1
    with open(str(AUDIT), "rb") as fh:
        raw = fh.read()
    text = raw.decode("utf-8")
    all_rows = [json.loads(ln) for ln in text.splitlines() if ln.strip()]
    action_rows = [r for r in all_rows if not r.get("event")]
    token_rows = [r for r in all_rows if r.get("event")]
    chained = [r for r in action_rows if "hash" in r and "prev_hash" in r]
    mismatch = [r for r in action_rows if r.get("intent_mismatch")]
    with_observed = [r for r in action_rows if r.get("observed")]
    print(f"文件 {len(raw)} 字节，U+FFFD={text.count(chr(0xFFFD))}，"
          f"记录 {len(all_rows)} 条（动作 {len(action_rows)} / 令牌事件 {len(token_rows)}）")
    print(f"带链字段 {len(chained)} 条，带 observed {len(with_observed)} 条，"
          f"intent_mismatch {len(mismatch)} 条")
    for r in action_rows:
        print(f"  seq={r.get('seq')} {r.get('action_type'):<14} "
              f"risk={r.get('risk'):<6} decision={r.get('decision'):<7} "
              f"result={r.get('result'):<7} observed={bool(r.get('observed'))}")

    # ---------------- 正向校验：真的走 CLI 子进程
    print("\n=== verify_audit.py（正向）===")
    verify = str(ROOT / "scripts" / "verify_audit.py")
    proc = subprocess.run([sys.executable, verify, str(AUDIT), "--witness", WITNESS],
                          capture_output=True, text=True, encoding="utf-8",
                          errors="replace")
    print(proc.stdout.rstrip())
    if proc.stderr.strip():
        print("[stderr]", proc.stderr.strip()[:400])
    forward_ok = proc.returncode == 0
    print(f"退出码 = {proc.returncode}（期望 0）")

    # ---------------- 负向取证：改一个业务字段，链必须报错
    print("\n=== verify_audit.py（负向：篡改副本）===")
    lines = text.splitlines()
    tampered_text = ""
    if len(lines) >= 2:
        first = json.loads(lines[0])
        before = first.get("decision")
        first["decision"] = "deny" if before != "deny" else "allow"
        lines[0] = json.dumps(first, ensure_ascii=False)
        tampered_text = "\n".join(lines) + "\n"
        with open(str(TAMPERED), "w", encoding="utf-8") as fh:
            fh.write(tampered_text)
        if os.path.exists(WITNESS):
            shutil.copyfile(WITNESS, str(TAMPERED) + ".witness")
        proc2 = subprocess.run([sys.executable, verify, str(TAMPERED),
                                "--witness", str(TAMPERED) + ".witness"],
                               capture_output=True, text=True, encoding="utf-8",
                               errors="replace")
        print(proc2.stdout.rstrip())
        if proc2.stderr.strip():
            print("[stderr]", proc2.stderr.strip()[:400])
        print(f"退出码 = {proc2.returncode}（期望 1）")
        print(f"改动: seq=1 decision {before} → {first['decision']}")
        backward_ok = proc2.returncode == 1
    else:
        print("SKIP: 审计记录不足 2 行，无法做篡改取证")
        backward_ok = False

    # ---------------- 结论
    failed = [r for r in rows if not r["ok"] and r["kind"] == "fail"]
    gaps = [r for r in rows if not r["ok"] and r["kind"] == "gap"]
    print("\n=== 结论 ===")
    print(f"用例 {len(rows)} 个，通过 {len(rows) - len(failed) - len(gaps)} 个，"
          f"失败 {len(failed)} 个，缺口 {len(gaps)} 个")
    for r in failed:
        print(f"  FAIL {r['case']}: {'; '.join(r['notes'])}")
    for r in gaps:
        print(f"  GAP  {r['case']}: {'; '.join(r['notes'])}")
    ok = not failed and forward_ok and backward_ok
    print(f"链完整性 = {'PASS' if forward_ok else 'FAIL'}，"
          f"篡改可检出 = {'PASS' if backward_ok else 'FAIL'}")
    print("RESULT=" + ("PASS" if ok else "FAIL")
          + (f"（附缺口 {len(gaps)} 项待裁定）" if gaps else ""))

    if not keep:
        reset_sandbox()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

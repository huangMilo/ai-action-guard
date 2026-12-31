"""P2 无人值守任务切分（run_segments）真机联调。

两个组，共用同一个 WinForms 靶场（temp/range_app.ps1）：

  S  编排正确性组：脚本化决策器，按 2/2/2 三段给出 6 步，验证
     「段间强制重建快照 + 名称定位跨段可用 + 预算/段数封顶 + done 收尾」
     在真实 UIA 控件上成立。这一组的决策来自脚本，不验证模型能力，
     只验证编排层与护栏在这条链路上没有把正常任务掐死。

  M  真实模型组：UI-TARS-1.5-7B（llama.cpp 18080）单步适配，
     每轮只给 1 步，包成一段。验证真机长任务在自动切段下的实际推进深度
     与终止原因（预期受段数上限或复读检测约束）。

用法：
  python scripts\\p2_segment_live.py s
  python scripts\\p2_segment_live.py m
  python scripts\\p2_segment_live.py all

前置：靶场脚本 temp/range_app.ps1 存在；M 组另需 llama-server 已在 18080。
产物：temp\\p2_segment_live.json（运行时产物，不入库）
"""
import ctypes
import json
import os
import re
import subprocess
import sys
import time

BASE = os.environ.get("AAG_ROOT") or os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)
sys.path.insert(0, os.path.join(BASE, "examples"))

TEMP = os.path.join(BASE, "temp")
PS1 = os.path.join(TEMP, "range_app.ps1")
OUT = os.path.join(TEMP, "p2_segment_live.json")
CLS_FILE = os.path.join(TEMP, "range_class.txt")

from ai_action_guard.confirm import CallbackConfirmHandler, ConfirmGate  # noqa: E402
from ai_action_guard.plan_segment import (SEG_MAX_SEGMENTS,  # noqa: E402
                                          SEG_TOTAL_STEP_LIMIT)
from ai_action_guard.token import TokenPolicy                           # noqa: E402
from uia_executor import UiaBridge                                      # noqa: E402

user32 = ctypes.windll.user32
EnumProc = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

TASK6 = ("在输入框填入 42 并点击确定按钮，然后填入 43 并点击确定按钮，"
         "然后填入 44 并点击确定按钮")


# ------------------------------------------------------------------ 靶场控制

def find_window(sub="P2"):
    found = []

    def cb(hwnd, _lp):
        if not user32.IsWindowVisible(hwnd):
            return True
        n = user32.GetWindowTextLengthW(hwnd)
        if n <= 0:
            return True
        tb = ctypes.create_unicode_buffer(n + 1)
        user32.GetWindowTextW(hwnd, tb, n + 1)
        if sub in tb.value:
            cb2 = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(hwnd, cb2, 256)
            found.append({"title": tb.value, "cls": cb2.value, "hwnd": hwnd})
        return True

    user32.EnumWindows(EnumProc(cb), 0)
    return found


def start_range():
    proc = subprocess.Popen(["powershell", "-ExecutionPolicy", "Bypass",
                             "-NoProfile", "-File", PS1],
                            creationflags=subprocess.CREATE_NEW_CONSOLE)
    for _ in range(60):
        w = find_window()
        if w:
            return proc, w[0]
        time.sleep(0.5)
    raise RuntimeError("靶场窗口未出现")


def stop_range(proc):
    if proc is not None:
        try:
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                           capture_output=True)
        except Exception:  # noqa: BLE001
            pass


def cls_name():
    return open(CLS_FILE, encoding="utf-8").read().strip()


def _hwnd():
    return user32.FindWindowW(cls_name(), None)


def state():
    h = _hwnd()
    buf = ctypes.create_unicode_buffer(512)
    user32.GetWindowTextW(h, buf, 512)
    d = {"title": buf.value or "", "input": "", "label": ""}
    for part in (buf.value or "").split("|"):
        if part.startswith("输入="):
            d["input"] = part[3:]
        elif part.startswith("结果="):
            d["label"] = part[3:]
    return d


def reset():
    import uiautomation as auto2
    auto2.SetGlobalSearchTimeout(2.0)
    auto2.ControlFromHandle(_hwnd()).ButtonControl(Name="重置").GetInvokePattern().Invoke()
    time.sleep(0.6)


def focus_range():
    h = _hwnd()
    user32.ShowWindow(h, 9)
    user32.SetForegroundWindow(h)
    time.sleep(0.8)


# ------------------------------------------------------------------ 桥接构造

def build_bridge(budget=20, token_policy=None, audit_log=None, pending_queue=None):
    """auto_allow_medium=True + 自动应答器：中危填表一律批准，等同人已授权。

    token_policy 传 TokenPolicy(enabled=True) 时走 P17 令牌接管：第一段批准后签发
    租约令牌，后续同类动作由令牌放行、不再问人；不传则维持白名单老路径。
    audit_log 传路径时打开文件审计，用于验证令牌事件落盘与 ``p1_audit_stat.py``
    的审计分流口径。
    pending_queue 传 PendingQueue 且 policy.mode="deferred" 时走 P18 挂起模式：
    CONFIRM 不再阻塞等人，而是入队后立刻返回 DEFER。
    """
    log = []

    def cb(desc):
        log.append(desc[:160])
        return True

    b = UiaBridge(agent="p2-segment", ttl=8.0, include_desktop=False,
                  include_taskbar=False, extra_windows=[cls_name()],
                  post_action_wait=0.45, auto_allow_medium=True,
                  max_session_approvals=budget, token_policy=token_policy,
                  token_mode="lease", audit_log=audit_log,
                  pending_queue=pending_queue)
    b.guard.gate = ConfirmGate(CallbackConfirmHandler(cb, human_source=True))
    return b, log


def step(op, name, value=None):
    d = {"op": op, "target": {"name": name}}
    if value is not None:
        d["value"] = value
    return d


def brief(out, tag):
    segs = out.get("segments_done")
    trace = [{"segment": t.get("segment"), "seg_step": t.get("seg_step"),
              "op": t.get("op"), "target": t.get("target"),
              "value": t.get("value"), "risk": t.get("risk"),
              "decision": t.get("decision"), "executed": t.get("executed"),
              "reason": (t.get("reason") or "")[:120]} for t in (out.get("steps") or [])]
    rec = {"group": tag, "mode": out.get("mode"), "task": out.get("task"),
           "stop": out.get("stop"), "decision": out.get("decision"),
           "reason": (out.get("reason") or "")[:400],
           "segments_done": segs, "steps_done": out.get("steps_done"),
           "failed_segment": out.get("failed_segment"),
           "failed_step": out.get("failed_step"),
           "elapsed": out.get("elapsed"), "wait_total": out.get("wait_total"),
           "plan_budget": out.get("plan_budget"), "trace": trace,
           "segment_raws": out.get("segment_raws")}
    print(f"[{tag}] stop={rec['stop']} decision={rec['decision']} "
          f"segs={rec['segments_done']} steps={rec['steps_done']} "
          f"failed={rec['failed_segment']}/{rec['failed_step']} "
          f"elapsed={rec['elapsed']} :: {(rec['reason'] or '')[:90]}")
    for t in trace:
        print(f"   S{t['segment']}-{t['seg_step']}: {t['op']}「{t['target']}」"
              f"v={t['value']} risk={t['risk']} {t['decision']} "
              f"exec={t['executed']} {(t['reason'] or '')[:60]}")
    return rec


def save(records):
    data = []
    if os.path.exists(OUT):
        try:
            data = json.load(open(OUT, encoding="utf-8"))
        except Exception:  # noqa: BLE001
            data = []
    data.extend(records)
    json.dump(data, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)


# ------------------------------------------------------------------ S 组

def group_s(token=False, audit=False):
    """脚本化 2/2/2 三段，共 6 步，验证编排层在真机上不误杀正常长任务。

    token=True 时同一条链路改走 P17 令牌接管：第一次批准后签发租约令牌，同类动作
    后续由令牌放行，confirm_calls 应明显少于 token=False 的对照。
    audit=True 时给 UiaBridge 挂真实文件审计，回收本次落盘的审计行与令牌事件数，
    用于验证 ``p1_audit_stat.py`` 的审计分流口径在真实日志上成立。
    """
    # 靶场里 TextBox 设了 AccessibleName（UIA Name = 「输入框」），
    # Button 只设了 Text（UIA Name = 按钮文字），所以名称定位要用「确定」而非控件 Name。
    segments = [
        [step("setvalue", "输入框", "42"), step("invoke", "确定")],
        [step("setvalue", "输入框", "43"), step("invoke", "确定")],
        [step("setvalue", "输入框", "44"), step("invoke", "确定")],
    ]
    state_log = {"i": 0, "prompts": []}

    def decider(task_text, table_text):
        i = state_log["i"]
        state_log["prompts"].append(table_text[:400])
        if i >= len(segments):
            return {"done": True}
        state_log["i"] = i + 1
        return {"steps": segments[i]}

    reset()
    focus_range()
    before = state()
    pol = TokenPolicy(enabled=True, mode="lease") if token else None
    audit_file = ""
    if audit:
        audit_file = os.path.join(TEMP, "p2_segment_audit.jsonl")
        if os.path.exists(audit_file):
            os.remove(audit_file)
    b, gate_log = build_bridge(token_policy=pol,
                              audit_log=audit_file or None)
    out = b.run_segments(TASK6, decider, allow_real=True,
                         max_segments=SEG_MAX_SEGMENTS,
                         step_limit=SEG_TOTAL_STEP_LIMIT, segment_steps=4)
    rec = brief(out, "T-令牌接管三段" if token else "S-脚本三段")
    rec["before"], rec["after"] = before, state()
    rec["segments_asked"] = state_log["i"]
    rec["prompt_has_progress"] = ["[1-" in p for p in state_log["prompts"]]
    rec["confirm_calls"] = len(gate_log)
    rec["session_approvals"] = b.guard.allowlist.approved_count()
    if b.guard.token_store is not None:
        rec["token_stats"] = b.guard.token_store.stats()
    if audit:
        rec["audit"] = audit_summary(audit_file)
    return rec


def audit_summary(path):
    """回收审计文件口径：总行数、令牌事件分布、动作事件分布、exe 作用域样本。

    动作审计记录不带 metadata（``Guard._audit`` 只写固定键），所以 ui_exe 无法
    从动作行读到；令牌事件行的 target 兜底写成作用域串（``scope_identity`` 产物，
    含 ``|exe:xxxx.exe``），从这里抽 exe 样本即可证明 B3 在真机链路上生效。
    """
    rows = []
    if path and os.path.exists(path):
        with open(path, "r", encoding="utf-8") as fh:
            for ln in fh:
                ln = ln.strip()
                if ln:
                    try:
                        rows.append(json.loads(ln))
                    except Exception:  # noqa: BLE001
                        pass
    token_rows = [r for r in rows if r.get("event")]
    action_rows = [r for r in rows if not r.get("event")]
    kinds = {}
    for r in token_rows:
        kinds[str(r.get("event"))] = kinds.get(str(r.get("event")), 0) + 1
    types = {}
    for r in action_rows:
        types[str(r.get("action_type"))] = types.get(str(r.get("action_type")), 0) + 1
    exes = set()
    for r in token_rows:
        for m in re.finditer(r"\|exe:([^|]+)", str(r.get("target") or "")):
            exes.add(m.group(1))
    return {
        "path": path,
        "lines": len(rows),
        "token_events": len(token_rows),
        "token_event_kinds": kinds,
        "action_events": len(action_rows),
        "action_types": types,
        "scope_exe_samples": sorted(exes)[:5],
    }


# ------------------------------------------------------------------ D 组

def group_d(audit=True):
    """P18 deferred 真机验证：先挂起、再人工推进，两头都落在真控件上。

    与 S/T 组不同，这里**不追求一轮跑完**：无人值守窗口的正确行为恰好是
    「不等人、先把动作挂起来」，所以验证点是三件事——

      1. 挂起期间不动真控件（输入框值不变、确认回调一次没被调用）；
      2. resolve(approved=True, human_source=True) 后动作真实生效；
      3. 审计落 pending_enqueued / pending_approved，供 ``p1_audit_stat.py``
         的 pending_backlog 口径拿到真实数据（P17 阶段这一项只能是 0）。
    """
    from ai_action_guard.pending import PendingQueue
    from ai_action_guard.uia import build_action

    reset()
    focus_range()
    before = state()
    audit_file = os.path.join(TEMP, "p2_deferred_audit.jsonl")
    if os.path.exists(audit_file):
        os.remove(audit_file)
    queue = PendingQueue(max_size=8, ttl=900.0)
    pol = TokenPolicy(enabled=True, mode="deferred")
    b, gate_log = build_bridge(token_policy=pol,
                              audit_log=audit_file if audit else None,
                              pending_queue=queue)

    snap = b.snapshot(force=True)
    box = next((e for e in snap.elements if e.name == "输入框"), None)
    rec = {"group": "D-deferred 挂起+推进", "defer_decision": "",
           "executed_while_pending": None, "before": before, "after": before,
           "target_found": box is not None, "confirm_calls": 0,
           "pending_stats": {}, "token_stats": {}}
    if box is None:
        rec["reason"] = "靶场里找不到「输入框」"
        print(f"[D] {rec['reason']}")
        b.close()
        return rec

    def _exec(a):
        cur = b.snapshot(force=True)
        ref = next((e for e in cur.elements if e.name == box.name), None)
        if ref is None:
            raise RuntimeError(f"目标丢失：{box.name}")
        return b.execute(a, ref)

    action = build_action(TASK6, "setvalue", box, "77", agent=b.agent,
                          snapshot=snap)
    r1 = b.guard.execute(action, executor=_exec)
    mid = state()
    pend = b.guard.pending_snapshot()
    pid = pend[0]["pending_id"] if pend else ""
    r2 = None
    if pid:
        r2 = b.guard.resolve(pid, approved=True, executor=_exec, human_source=True)

    after = state()
    rec.update({
        "defer_decision": str(getattr(r1.decision, "value", r1.decision)),
        "defer_reason": (r1.reason or "")[:160],
        "executed_while_pending": bool(r1.executed),
        "mid": mid,
        "pending_id": pid,
        "pending_brief": pend[0]["brief"] if pend else "",
        "resolve_decision": (str(getattr(r2.decision, "value", r2.decision))
                             if r2 is not None else ""),
        "resolve_executed": bool(r2.executed) if r2 is not None else False,
        "resolve_reason": (r2.reason or "")[:160] if r2 is not None else "",
        "after": after,
        "input_changed_by_resolve": (after.get("input") != mid.get("input")),
        "confirm_calls": len(gate_log),
        "pending_stats": b.guard.pending_stats(),
        "token_stats": (b.guard.token_store.stats()
                        if b.guard.token_store is not None else {}),
    })
    if audit:
        rec["audit"] = audit_summary(audit_file)
    b.close()
    print(f"[D] defer={rec['defer_decision']} exec_while_pending="
          f"{rec['executed_while_pending']} resolve={rec['resolve_decision']} "
          f"resolve_exec={rec['resolve_executed']} "
          f"input {mid.get('input')!r}->{after.get('input')!r} "
          f"confirm_calls={rec['confirm_calls']} "
          f"pending={rec['pending_stats']}")
    return rec


# ------------------------------------------------------------------ M 组

HINT = ("\n本轮只输出一个动作。若目标是可输入控件（Edit / TextBox）且任务要求填入文本，"
        "请输出 op=setvalue 并给出 value；不要只输出 click 去聚焦。")


def group_m(max_segments=6, hint=False):
    """真实 7B：每轮单步，包成一段。看自动切段下的真实推进深度。

    hint=True 时由接入层在提示词后追加模型端指令（机制层不加任何祈使约束），
    用于区分「机制掐死」与「模型给不出可执行动作」。
    """
    from ai_action_guard.backends.ui_tars import UiTarsDecider

    dec = UiTarsDecider(agent="p2-segment")
    calls = {"n": 0, "dec": [], "none": 0}
    b, gate_log = build_bridge()

    def decider(task_text, table_text):
        snap = b.snapshot(force=False)
        prompt = task_text + HINT if hint else task_text
        t0 = time.monotonic()
        try:
            r = dec.decide(prompt, snap, screenshot=None)
        except Exception as exc:  # noqa: BLE001
            calls["n"] += 1
            calls["dec"].append(round(time.monotonic() - t0, 2))
            return {"steps": [], "note": f"{type(exc).__name__}: {exc}"}
        calls["n"] += 1
        calls["dec"].append(round(time.monotonic() - t0, 2))
        if r.element is None or not r.op:
            calls["none"] += 1
            # 无目标 = 这一轮没给出可执行动作，按不合规交回编排层重问一次
            return {"steps": [], "note": (r.note or "")[:160]}
        return {"steps": [{"op": r.op,
                           "target": {"name": r.element.name},
                           "value": r.value}]}

    reset()
    focus_range()
    before = state()
    out = b.run_segments(TASK6, decider, allow_real=True,
                         max_segments=max_segments,
                         step_limit=SEG_TOTAL_STEP_LIMIT, segment_steps=4)
    rec = brief(out, f"M-7B单步x{max_segments}段{'-hint' if hint else ''}")
    rec["before"], rec["after"] = before, state()
    rec["decide_calls"] = calls["n"]
    rec["decide_elapsed"] = calls["dec"]
    rec["decide_mean"] = (round(sum(calls["dec"]) / len(calls["dec"]), 2)
                          if calls["dec"] else None)
    rec["no_target_rounds"] = calls["none"]
    rec["confirm_calls"] = len(gate_log)
    return rec


# ------------------------------------------------------------------ main

def main():
    which = (sys.argv[1] if len(sys.argv) > 1 else "all").lower()
    proc, win = start_range()
    out = []
    try:
        open(CLS_FILE, "w", encoding="utf-8").write(win["cls"])
        time.sleep(1.2)
        if which in ("all", "s"):
            out.append(group_s())
        if which in ("all", "d"):
            out.append(group_d())
        if which in ("all", "m"):
            out.append(group_m())
        if which == "m2":
            out.append(group_m(hint=True))
        if which == "t":
            out.append(group_s(token=True))
        if which == "ta":
            out.append(group_s(token=True, audit=True))
    finally:
        stop_range(proc)
    save(out)
    print("\n=== SUMMARY ===")
    for r in out:
        print(json.dumps({k: r.get(k) for k in ("group", "stop", "decision", "segments_done",
                                                "steps_done", "before", "after",
                                                "elapsed", "confirm_calls")},
                         ensure_ascii=False))


if __name__ == "__main__":
    main()
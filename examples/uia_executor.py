"""UIA 真实执行后端示例：把结构化 UI 动作接到 ai-action-guard 主链。

链路：
    任务文本
      → 模糊检测（uia.detect_ambiguity）          不通过 → 澄清，不执行
      → 元素快照（SnapshotCache, TTL 自适应 TtlPolicy, 深度≤6）
      → 决策器（7B / 规则桩）输出 {"op","target","value"}
      → 结果解析（uia.resolve_decision）          不合规 → 澄清，不执行
      → 判级（uia.build_action → metadata.risk_hint）
      → 目标对齐（_refresh_ref：TTL 续期 → 超预算则重建 + (pid,RuntimeId) 重映射）
      → Guard.execute（路径/通配符/熔断/白名单/确认门禁/审计）
      → 执行前身份校验（pid + RuntimeId + 名称未漂移）
      → 真实执行（Invoke / Toggle / Select / SetValue / Expand）

依赖 uiautomation（Windows）。护栏核心零改动，仅通过 risk_hint 扩展点接入。
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as _wt
import re
import sys
import time
from typing import Callable, Dict, List, Optional, Tuple

import uiautomation as auto

from ai_action_guard import Guard
from ai_action_guard.guard import note_direct_execution
from ai_action_guard.models import Action, Decision, GuardResult, RiskLevel
from ai_action_guard.token import TokenPolicy
from ai_action_guard.pending import PendingQueue
from ai_action_guard.plan_segment import (SEG_DECISION_RETRIES, SEG_MAX_SEGMENTS,
                                          SEG_MAX_STEPS, SEG_TOTAL_STEP_LIMIT,
                                          STOP_DECISION_ERROR, STOP_DONE,
                                          STOP_INTENT_HIGH, STOP_NO_PROGRESS,
                                          STOP_SEGMENT_LIMIT, STOP_STEP_FAILED,
                                          STOP_STEP_LIMIT, STOP_TASK_AMBIGUOUS,
                                          done_verdict, is_no_progress,
                                          parse_segment, render_progress,
                                          repeats_recent, segment_budget,
                                          segment_prompt, segment_signature,
                                          should_stop)
from ai_action_guard.uia import (MAX_PLAN_STEPS, PLAN_STEP_SOFT_LIMIT,
                                 PLAN_WAIT_INTERVAL, PLAN_WAIT_MAX_POLLS,
                                 PLAN_WAIT_TIMEOUT, ElementRef, RemapResult,
                                 Snapshot, SnapshotCache, TtlPolicy,
                                 build_action, detect_ambiguity, is_transient_why,
                                 judge_element_risk, judge_task_intent,
                                 normalize_task, parse_model_output, parse_plan,
                                 plan_step_budget, plan_wait_budget,
                                 poll_until_target, remap_ref,
                                 render_table, resolve_decision,
                                 resolve_step_decision, resolve_step_target,
                                 should_wait_step, verify_ref)

INTERACTIVE = (
    "ButtonControl", "EditControl", "MenuItemControl", "HyperlinkControl",
    "ListItemControl", "TabItemControl", "SplitButtonControl", "CheckBoxControl",
    "RadioButtonControl", "ComboBoxControl", "TreeItemControl",
)


def clean(s: str) -> str:
    return re.sub(r"\s+", " ", (s or "").strip())


# ---------- 顶层窗口标题（轻量枚举） ----------
#
# execute() 需要「动作前 / 动作后」各取一次顶层窗口标题集合来算出 new_windows。
# 原实现走 UIA root.GetChildren()，每次约 0.7s（跨进程 COM 逐个读 Name），
# 两次合计 ~1.4s，占单步开销的 40% 以上，而 new_windows 只是审计信息。
# 改用 user32.EnumWindows（本机调用，约 0.3ms）取同一语义的「可见顶层窗口标题」。
#
# 口径固定为「IsWindowVisible + 标题非空」：前后两次必须同口径，否则差集会把
# 口径差异当成新窗口。真机对照 UIA 结果 8 项中命中 7 项，多出的是输入法宿主等
# 稳定窗口，不会在动作前后跳变，因此不影响 new_windows 的正负判断。

POST_ACTION_WAIT = 0.45   # 动作执行后等待界面稳定的秒数（可用构造参数覆盖）

_HAS_WIN32 = sys.platform == "win32"
_EnumProc = None
_user32 = None


def _init_win32() -> bool:
    """惰性初始化 ctypes 原型声明；失败时由调用方回退到 UIA 实现。"""
    global _EnumProc, _user32
    if _user32 is not None:
        return True
    if not _HAS_WIN32:
        return False
    try:
        u = ctypes.WinDLL("user32", use_last_error=True)
        proc = ctypes.WINFUNCTYPE(_wt.BOOL, _wt.HWND, _wt.LPARAM)
        u.EnumWindows.argtypes = [proc, _wt.LPARAM]
        u.EnumWindows.restype = _wt.BOOL
        u.IsWindowVisible.argtypes = [_wt.HWND]
        u.IsWindowVisible.restype = _wt.BOOL
        u.GetWindowTextLengthW.argtypes = [_wt.HWND]
        u.GetWindowTextLengthW.restype = ctypes.c_int
        u.GetWindowTextW.argtypes = [_wt.HWND, _wt.LPWSTR, ctypes.c_int]
        u.GetWindowTextW.restype = ctypes.c_int
        _user32, _EnumProc = u, proc
        return True
    except Exception:  # noqa: BLE001
        _user32 = None
        return False


def enum_window_titles() -> Optional[List[str]]:
    """可见顶层窗口标题列表。

    返回 None 表示轻量路径不可用（非 Windows / ctypes 初始化或调用失败），
    由调用方回退 UIA；返回 list（可能为空）表示枚举成功。
    """
    if not _init_win32():
        return None
    out: List[str] = []

    def _cb(hwnd, _lp):
        try:
            if not _user32.IsWindowVisible(hwnd):
                return True
            n = _user32.GetWindowTextLengthW(hwnd)
            if n <= 0:
                return True
            buf = ctypes.create_unicode_buffer(n + 1)
            _user32.GetWindowTextW(hwnd, buf, n + 1)
            out.append(clean(buf.value))
        except Exception:  # noqa: BLE001
            pass
        return True

    try:
        _user32.EnumWindows(_EnumProc(_cb), 0)
    except Exception:  # noqa: BLE001
        return None
    return [x for x in out if x]


class UiaGuard(Guard):
    """把熔断粒度细化到元素身份，避免一个 GUI 动作失败拖垮全部 GUI 动作。

    仅覆写 key 生成，判级/确认/审计逻辑完全复用核心实现。
    """

    def _breaker_key(self, action: Action) -> str:
        if action.type.value == "gui":
            meta = action.metadata or {}
            rid = meta.get("ui_runtime_id")
            if rid:
                return f"gui:{meta.get('ui_pid')}:{tuple(rid)}"
            return f"gui:{meta.get('ui_name', '')}"
        return super()._breaker_key(action)


class UiaBridge:
    """元素快照 + 真实执行后端。"""

    def __init__(self, agent: str = "uia-agent", ttl: float = 1.5,
                 max_ttl: float = 8.0, ttl_factor: float = 2.0,
                 max_renewals: int = 3,
                 max_depth: int = 6, include_desktop: bool = True,
                 include_taskbar: bool = True, extra_windows: Optional[List[str]] = None,
                 audit_log: Optional[str] = None, confirm_timeout: Optional[float] = None,
                 plan_wait_timeout: float = PLAN_WAIT_TIMEOUT,
                 plan_wait_interval: float = PLAN_WAIT_INTERVAL,
                 plan_wait_max_polls: int = PLAN_WAIT_MAX_POLLS,
                 post_action_wait: float = POST_ACTION_WAIT,
                 auto_allow_medium: bool = False,
                 max_session_approvals: int = 50,
                 token_policy: Optional[TokenPolicy] = None,
                 token_mode: str = "lease",
                 pending_queue=None):
        auto.SetGlobalSearchTimeout(1.0)
        self.agent = agent
        self.max_depth = max_depth
        self.include_desktop = include_desktop
        self.include_taskbar = include_taskbar
        self.extra_windows = extra_windows or []   # ClassName 列表
        self.policy = TtlPolicy(min_ttl=ttl, max_ttl=max_ttl, factor=ttl_factor)
        self.cache = SnapshotCache(max_depth=max_depth, policy=self.policy,
                                   max_renewals=max_renewals)
        # auto_allow_medium：无人值守长链路专用。默认关闭 —— 中危动作每次都要
        # 人工确认；开启后「一次批准、本会话有效」，且仅限中危、仅限可稳定识别
        # 的元素身份，二次确认 / 通配 / 外发编码类动作永不进白名单。
        self.guard = UiaGuard(agent=agent, audit_log=audit_log,
                              auto_allow_medium=auto_allow_medium,
                              max_session_approvals=max_session_approvals,
                              token_policy=token_policy,
                              token_mode=token_mode,
                              pending_queue=pending_queue)
        if confirm_timeout is not None:
            try:
                self.guard.gate.handler.timeout = confirm_timeout
            except Exception:  # noqa: BLE001
                pass
        self._ctrl_map: Dict[Tuple[int, ...], object] = {}
        self.last_exec: Dict = {}
        # 步间等待目标的预算（可被单实例覆盖，联调时按应用启动开销调整）
        self.plan_wait_timeout = float(plan_wait_timeout)
        self.plan_wait_interval = float(plan_wait_interval)
        self.plan_wait_max_polls = int(plan_wait_max_polls)
        # 动作后稳定等待（0 表示不等；联调时可按应用响应速度上调）
        self.post_action_wait = max(0.0, float(post_action_wait))
        self._win_uia_fallback = False

    def close(self) -> None:
        """结束会话：吊销存量令牌（幂等）。

        无人值守链路里 ``run_plan`` / ``run_segments`` 在 finally 里调；漏调属于
        可接受降级——令牌纯内存、带 TTL 与次数上限，进程退出即消失。
        """
        try:
            self.guard.close()
        except Exception:  # noqa: BLE001
            pass

    def __enter__(self) -> "UiaBridge":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.close()
        return False

    # ---------- 元素枚举 ----------

    def _walk(self, ctrl, region: str, depth: int, out: List[Tuple[object, Dict]]) -> None:
        stack = [(ctrl, depth)]
        budget = 1500
        while stack and budget > 0:
            budget -= 1
            c, d = stack.pop()
            try:
                if c.ControlTypeName in INTERACTIVE:
                    nm = clean(c.Name)
                    r = c.BoundingRectangle
                    rid = tuple(int(x) for x in (c.GetRuntimeId() or ()))
                    if nm and r.width() > 0 and r.height() > 0 and rid:
                        # 不在枚举阶段逐个探测 Pattern（COM 往返代价高），
                        # 由执行阶段按 op 尝试、不可用时降级点击。
                        pats: List[str] = []
                        out.append((c, {
                            "type": c.ControlTypeName.replace("Control", ""),
                            "name": nm[:80],
                            "pid": int(c.ProcessId),
                            "runtime_id": list(rid),
                            "rect": [int(r.left), int(r.top), int(r.width()), int(r.height())],
                            "rect_mode": "xywh",
                            "region": region,
                            "patterns": pats,
                        }))
            except Exception:
                pass
            if d < self.max_depth:
                try:
                    for k in c.GetChildren():
                        stack.append((k, d + 1))
                except Exception:
                    pass

    def _enum(self) -> List[Dict]:
        out: List[Tuple[object, Dict]] = []
        root = auto.GetRootControl()
        for w in root.GetChildren():
            try:
                cls = w.ClassName
            except Exception:
                continue
            if cls == "Progman" and self.include_desktop:
                self._walk(w, "桌面", 0, out)
            elif cls == "Shell_TrayWnd" and self.include_taskbar:
                self._walk(w, "任务栏", 0, out)
            elif cls in self.extra_windows:
                try:
                    title = clean(w.Name)[:20]
                except Exception:
                    title = cls
                self._walk(w, f"窗口:{title}", 0, out)
        self._ctrl_map = {tuple(d["runtime_id"]): c for c, d in out}
        return [d for _, d in out]

    def snapshot(self, force: bool = False) -> Snapshot:
        return self.cache.get(self._enum, force=force)

    def table(self, force: bool = False) -> Tuple[Snapshot, str]:
        snap = self.snapshot(force=force)
        return snap, render_table(snap)

    # ---------- 执行 ----------

    def _locate(self, ref: ElementRef) -> object:
        ctrl = self._ctrl_map.get(tuple(ref.runtime_id))
        if ctrl is None:
            raise RuntimeError("目标控件已消失（快照失效）")
        if int(ctrl.ProcessId) != ref.pid:
            raise RuntimeError(f"PID 不匹配（快照 {ref.pid} / 实际 {ctrl.ProcessId}）")
        if clean(ctrl.Name) != ref.name:
            raise RuntimeError(f"元素名漂移（快照「{ref.name}」/ 实际「{clean(ctrl.Name)}」）")
        return ctrl

    def _apply(self, ctrl, op: str, value: Optional[str]) -> str:
        try:
            if op == "invoke":
                ctrl.GetInvokePattern().Invoke()
                return "InvokePattern.Invoke"
            if op == "toggle":
                ctrl.GetTogglePattern().Toggle()
                return "TogglePattern.Toggle"
            if op == "select":
                ctrl.GetSelectionItemPattern().Select()
                return "SelectionItemPattern.Select"
            if op == "expand":
                ctrl.GetExpandCollapsePattern().Expand()
                return "ExpandCollapsePattern.Expand"
            if op == "collapse":
                ctrl.GetExpandCollapsePattern().Collapse()
                return "ExpandCollapsePattern.Collapse"
            if op == "focus":
                ctrl.SetFocus()
                return "SetFocus"
            if op == "setvalue":
                ctrl.GetValuePattern().SetValue(value or "")
                return "ValuePattern.SetValue"
            if op == "click":
                ctrl.Click(simulateMove=False)
                return "Click(simulateMove=False)"
        except Exception as exc:  # noqa: BLE001
            # 模式不可用时降级为点击（仍受同一护栏判定约束）
            if op in ("invoke", "select", "toggle"):
                ctrl.Click(simulateMove=False)
                return f"Click 降级（{type(exc).__name__}）"
            raise
        raise RuntimeError(f"不支持的操作 {op}")

    def _windows_uia(self) -> List[str]:
        """UIA 口径的顶层窗口标题（原实现，保留作对照 / 轻量路径失败时回退）。"""
        try:
            return [clean(w.Name) for w in auto.GetRootControl().GetChildren()]
        except Exception:  # noqa: BLE001
            return []

    def _windows(self) -> List[str]:
        """当前可见顶层窗口标题集合。

        优先走 EnumWindows 轻量路径；非 Windows 或初始化失败回退 UIA。
        回退与主路径口径不同，但同一次 execute 内前后两次调用都走这条判断，
        进程环境不变，不会在一次动作中途切换口径。
        """
        titles = enum_window_titles()
        if titles is not None:
            return titles
        self._win_uia_fallback = True
        return self._windows_uia()

    def execute(self, action: Action, ref: ElementRef) -> Dict:
        """真实执行一次结构化 UI 动作（纯执行，不判定；判定由 Guard 负责）。"""
        # P24：本方法是示例链路里唯一的真实副作用入口，所有调用点都必须经
        # Guard.execute(action, executor=...) 进来。这里登记「是不是在护栏授权
        # 窗口之外动手」——只留痕不阻断，生产路径直调应恒为 0。
        note_direct_execution("uia_executor.execute")
        self._win_uia_fallback = False
        before = set(self._windows())
        ctrl = self._locate(ref)
        api = self._apply(ctrl, action.metadata.get("op", "invoke"),
                          action.metadata.get("value"))
        if self.post_action_wait > 0:
            time.sleep(self.post_action_wait)
        after = set(self._windows())
        info = {
            "api": api,
            "element": ref.label(),
            "pid": ref.pid,
            "runtime_id": list(ref.runtime_id),
            "new_windows": sorted(x for x in (after - before) if x),
        }
        if getattr(self, "_win_uia_fallback", False):
            info["windows_source"] = "uia-fallback"
        self.last_exec = info
        return info

    # ---------- 全链路 ----------

    def run_task(self, task: str, decider: Callable[[str, str], Optional[Dict]],
                 extra_check: Optional[Callable[[str, Snapshot], Tuple[bool, str]]] = None,
                 allow_real: bool = True) -> Dict:
        """一次完整受控执行。

        decider(task_text, table_text) -> {"op","target","value","reason"} | None
        allow_real=False 时仍走全部判定与身份校验，但末段只记录不真执行（安全演练）。
        """
        t0 = time.monotonic()
        norm, alias_hits = normalize_task(task)
        snap, table = self.table(force=True)

        ambiguous, why = detect_ambiguity(norm, snap.names())
        if extra_check is not None:
            ok, reason = extra_check(norm, snap)
            if not ok:
                ambiguous, why = True, reason
        if ambiguous:
            return self._result(task, norm, alias_hits, None, "clarify", why,
                                None, snap, t0, executed=False)

        t_dec = time.monotonic()
        raw = decider(norm, table)
        dec_elapsed = time.monotonic() - t_dec
        self.policy.observe(dec_elapsed)

        ref, op, value, reason = resolve_decision(snap, raw, norm)
        if ref is None and op == "deny":
            # 意图判级已足以拒绝：不进入执行候选，直接给出拒绝结论
            out = self._result(task, norm, alias_hits, raw, "denied", reason,
                               None, snap, t0, executed=False,
                               dec_elapsed=dec_elapsed)
            out["risk"] = judge_task_intent(norm)[0].value
            return out
        if ref is None:
            return self._result(task, norm, alias_hits, raw, "clarify", reason,
                                None, snap, t0, executed=False,
                                dec_elapsed=dec_elapsed)

        # 决策已花掉时间：先把目标对齐到执行时的真实元素树
        snap, ref, ok, why, remap_info = self._refresh_ref(snap, ref, dec_elapsed)
        if not ok:
            return self._result(task, norm, alias_hits, raw, "clarify", why,
                                None, snap, t0, executed=False,
                                remap=remap_info, dec_elapsed=dec_elapsed)

        action = build_action(norm, op, ref, value, agent=self.agent,
                              extra={"alias_hits": alias_hits, "snap_id": snap.snap_id,
                                     "remap": remap_info.get("status")},
                              snapshot=snap)

        def _dry(a: Action) -> None:
            self.last_exec = {"dry_run": True, "element": ref.label(),
                              "would_call": action.metadata.get("op")}

        res: GuardResult = self.guard.execute(
            action, executor=_dry if not allow_real else (lambda a: self.execute(a, ref)))
        decision = "executed" if res.executed else (
            "denied" if res.decision == Decision.DENY
            else "pending_defer" if res.decision == Decision.DEFER
            else "pending_confirm")
        return self._result(task, norm, alias_hits, raw, decision,
                            res.reason, res, snap, t0,
                            executed=res.executed, action=action)

    # ---------- 多步计划 ----------

    def _locate_step(self, step: Dict, norm: str, step_no: int, allow_index: bool,
                     first_snap: Optional[Snapshot] = None):
        """定位一步的目标；第 2 步起在等待预算内轮询「等目标出现」。

        返回 (snap, ref, op, value, why, bad, wait_info)。

        为什么要等：动作执行完到目标进 UIA 树之间有时间差（开始菜单约 0.3～0.6 s，
        新窗口更久）。不等就会把「还没渲染」判成「找不到目标」而整条计划中止。
        等待只解决「何时看」，不放松任何判定——每一轮都用最新快照重新走
        resolve_step_decision（op 白名单 + 名称唯一性 + 动作身份 + 禁编号）；
        且只有「找不到目标」可重试，歧义多命中 / op 非法 / 编号定位一律立即终止，
        避免把该澄清的场合拖成超时。
        """
        if not should_wait_step(step_no):
            snap = first_snap if first_snap is not None else self.table(force=True)[0]
            ref, op, value, why, bad = resolve_step_decision(
                snap, step, norm, step_no=step_no, allow_index=allow_index)
            return snap, ref, op, value, why, bad, {"wait": None}

        box = {"bad": "clarify"}

        def _fetch():
            return self.table(force=True)[0]

        def _probe(snap):
            ref, op, value, why, bad = resolve_step_decision(
                snap, step, norm, step_no=step_no, allow_index=allow_index)
            box["bad"] = bad or "clarify"
            if not bad:
                return ref, op, value, "ok", why
            if bad == "clarify" and is_transient_why(why):
                return None, None, None, "retry", why
            return None, None, None, "stop", why

        po = poll_until_target(
            _fetch, _probe,
            timeout=getattr(self, "plan_wait_timeout", PLAN_WAIT_TIMEOUT),
            interval=getattr(self, "plan_wait_interval", PLAN_WAIT_INTERVAL),
            max_polls=getattr(self, "plan_wait_max_polls", PLAN_WAIT_MAX_POLLS))
        info = dict(po.to_dict())
        if po.ok:
            return po.snapshot, po.ref, po.op, po.value, po.why, "", {"wait": info}
        return po.snapshot, None, None, None, po.why, box["bad"], {"wait": info}

    def run_plan(self, task: str, decider: Callable[[str, str], Optional[Dict]],
                 extra_check: Optional[Callable[[str, Snapshot], Tuple[bool, str]]] = None,
                 allow_real: bool = True,
                 max_steps: int = MAX_PLAN_STEPS) -> Dict:
        """多步计划受控执行：一次决策产出步骤序列，逐步过同一条护栏。

        decider(task_text, table_text) -> {"steps":[{"op","target","value","reason"}, ...]}
        也接受单步 {"op","target","value","reason"}（等价 len=1），与 run_task 兼容。

        安全约束（全部 fail-closed）：
          1. 每步独立调用 Guard.execute，跨步不累积授权、不复用上一步的判定结论；
          2. 任一步不是 executed（deny / 待确认 / 澄清）立即终止整条计划，已执行的
             步骤不回滚（UIA 没有回滚能力），如实上报到第几步为止；
          3. 真执行模式下首步之后禁止用编号定位——编号只对模型看到的那张快照有效，
             前序动作执行后界面已变，必须按名称在最新快照里重新定位；
          4. 任务意图达到 HIGH 时整条计划直接拒绝，不靠逐步试探绕过；
          5. 步数上限默认 MAX_PLAN_STEPS，超限直接澄清。

        allow_real=False 为演练：逐步骤走完判定与身份校验，只记录 would_call 不真执行。
        """
        t0 = time.monotonic()
        norm, alias_hits = normalize_task(task)
        plan_snap, table = self.table(force=True)

        ambiguous, why = detect_ambiguity(norm, plan_snap.names())
        if extra_check is not None:
            ok, reason = extra_check(norm, plan_snap)
            if not ok:
                ambiguous, why = True, reason
        if ambiguous:
            return self._plan_result(task, norm, alias_hits, None, [], "clarify", why,
                                     plan_snap, t0)

        intent_risk, intent_reason = judge_task_intent(norm)
        if intent_risk == RiskLevel.HIGH:
            out = self._plan_result(task, norm, alias_hits, None, [], "denied",
                                    f"任务意图为高危，整条计划拒绝：{intent_reason}",
                                    plan_snap, t0)
            out["risk"] = intent_risk.value
            return out

        t_dec = time.monotonic()
        raw = decider(norm, table)
        dec_elapsed = time.monotonic() - t_dec
        self.policy.observe(dec_elapsed)

        obj = raw if isinstance(raw, dict) else parse_model_output(str(raw or ""))
        steps, perr = parse_plan(obj)
        if not steps:
            return self._plan_result(task, norm, alias_hits, raw, [], "clarify", perr,
                                     plan_snap, t0, dec_elapsed=dec_elapsed)
        if len(steps) > max_steps:
            return self._plan_result(task, norm, alias_hits, raw, [], "clarify",
                                     f"计划步数 {len(steps)} 超过本次上限 {max_steps}",
                                     plan_snap, t0, dec_elapsed=dec_elapsed)

        trace: List[Dict] = []
        snap = plan_snap
        budget = plan_step_budget(len(steps))
        budget["wait_budget"] = plan_wait_budget(
            getattr(self, "plan_wait_timeout", PLAN_WAIT_TIMEOUT),
            getattr(self, "plan_wait_interval", PLAN_WAIT_INTERVAL),
            getattr(self, "plan_wait_max_polls", PLAN_WAIT_MAX_POLLS))
        for i, step in enumerate(steps, 1):
            allow_index = (i == 1) or not allow_real
            snap, ok, decision, why, item, wait_info, remap = self._exec_step(
                step, norm, alias_hits, step_no=i, allow_index=allow_index,
                first_snap=plan_snap, dec_elapsed=dec_elapsed, label=f"第 {i} 步",
                extra={"plan_step": i, "plan_total": len(steps)},
                dry_run=not allow_real)
            done_cnt = len(trace)
            if item is not None:
                # 失败步也入 trace：上层要能区分「做了但没通过」和「没做」
                trace.append(item)
            if not ok:
                out = self._plan_result(task, norm, alias_hits, raw, trace, decision, why,
                                        snap, t0, dec_elapsed=dec_elapsed,
                                        remap=remap, failed_step=i,
                                        steps_total=len(steps), steps_done=done_cnt,
                                        wait=wait_info.get("wait"), budget=budget)
                out["risk"] = (item or {}).get("risk")
                return out

        out = self._plan_result(task, norm, alias_hits, raw, trace, "executed",
                               f"{len(trace)} 步全部通过并执行完成", snap, t0,
                               dec_elapsed=dec_elapsed, steps_total=len(steps),
                               steps_done=len(trace))
        out["risk"] = self._trace_risk(trace)
        return out

    @staticmethod
    def _trace_risk(trace: List[Dict]) -> Optional[str]:
        """一段执行记录里出现过的最高风险等级。"""
        for level in (RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW):
            if any(r.get("risk") == level.value for r in trace):
                return level.value
        return None

    def _exec_step(self, step: Dict, norm: str, alias_hits, *, step_no: int,
                   allow_index: bool, first_snap: Optional[Snapshot],
                   dec_elapsed: Optional[float], label: str,
                   extra: Optional[Dict] = None, dry_run: bool = False):
        """执行计划中的一步（run_plan 与 run_segments 共用同一套语义）。

        返回 (snap, ok, decision, why, item, wait_info, remap)。

        顺序不可调换，且两条路径必须完全一致，否则「多步」与「分段」会走出两套护栏：
          1. 定位：第 2 步起在等待预算内轮询「等目标出现」——动作做完到目标进 UIA
             树之间有时间差（开始菜单 0.3～0.6 s，新窗口更久），不等就会把「还没
             渲染」误判成「找不到目标」而中止整条链；
          2. 目标对齐：首步走 _refresh_ref（TTL 续期 → 超预算重建 + RuntimeId 重映射），
             后续步走 verify_ref（pid + RuntimeId + 名称未漂移）；
          3. build_action 打 risk_hint → Guard.execute 判定 → 真的执行。
        item 为 None 表示该步在「进入护栏之前」就被拦下（定位失败 / 身份校验失败），
        此时不产生执行记录，便于上层把「没做」和「做了但没通过」区分开。
        """
        snap, ref, op, value, why, bad, wait_info = self._locate_step(
            step, norm, step_no=step_no, allow_index=allow_index, first_snap=first_snap)
        if bad:
            return (snap, False, "denied" if bad == "deny" else "clarify", why,
                    None, wait_info, None)

        remap = None
        if step_no == 1:
            # 决策耗时已花掉：按单步同款逻辑把目标对齐到执行时的真实元素树
            snap, ref, ok, why2, remap = self._refresh_ref(
                snap, ref, dec_elapsed if dec_elapsed is not None else 0.0)
            if not ok:
                return snap, False, "clarify", why2, None, wait_info, remap
        else:
            ok, why2 = verify_ref(snap, ref)
            if not ok:
                return (snap, False, "clarify", f"{label}目标身份校验失败：{why2}",
                        None, wait_info, None)

        meta = {"alias_hits": alias_hits, "snap_id": snap.snap_id}
        meta.update(extra or {})
        action = build_action(norm, op, ref, value, agent=self.agent, extra=meta,
                              snapshot=snap)

        def _dry(a: Action, _ref: ElementRef = ref) -> None:
            self.last_exec = {"dry_run": True, "element": _ref.label(),
                              "would_call": a.metadata.get("op")}

        res: GuardResult = self.guard.execute(
            action,
            executor=_dry if dry_run else
            (lambda a, _ref=ref: self.execute(a, _ref)))
        decision = "executed" if res.executed else (
            "denied" if res.decision == Decision.DENY
            else "pending_defer" if res.decision == Decision.DEFER
            else "pending_confirm")
        item = {
            "step": step_no,
            "op": op,
            "target": ref.label(),
            "value": value,
            "pid": ref.pid,
            "runtime_id": list(ref.runtime_id),
            "risk": res.risk.value if res.risk else None,
            "decision": decision,
            "executed": res.executed,
            "dry_run": dry_run,
            "reason": res.reason,
            "exec_info": self.last_exec if res.executed else None,
            "snap_id": snap.snap_id,
            "wait": wait_info.get("wait"),
        }
        if not res.executed:
            return (snap, False, decision, f"{label}未通过，链终止：{res.reason}",
                    item, wait_info, remap)
        return snap, True, decision, res.reason, item, wait_info, remap

    def _plan_result(self, task, norm, alias_hits, raw, trace, decision, reason,
                     snap: Optional[Snapshot], t0, dec_elapsed: Optional[float] = None,
                     remap: Optional[Dict] = None, failed_step: Optional[int] = None,
                     steps_total: Optional[int] = None,
                     steps_done: Optional[int] = None,
                     wait: Optional[Dict] = None,
                     budget: Optional[Dict] = None) -> Dict:
        if budget is None and steps_total:
            budget = plan_step_budget(steps_total)
        if budget is not None and "wait_budget" not in budget:
            budget["wait_budget"] = plan_wait_budget(
                getattr(self, "plan_wait_timeout", PLAN_WAIT_TIMEOUT),
                getattr(self, "plan_wait_interval", PLAN_WAIT_INTERVAL),
                getattr(self, "plan_wait_max_polls", PLAN_WAIT_MAX_POLLS))
        return {
            "task": task,
            "normalized": norm,
            "alias_hits": alias_hits,
            "model_raw": raw,
            "plan_mode": True,
            "decision": decision,
            "reason": reason,
            "risk": None,
            "executed": decision == "executed",
            "steps_total": steps_total,
            "steps_done": steps_done,
            "failed_step": failed_step,
            "steps": trace,
            "exec_info": trace[-1].get("exec_info") if trace else None,
            "snap_id": snap.snap_id if snap else None,
            "element_count": len(snap.elements) if snap else None,
            "snapshot_ttl": round(snap.ttl, 3) if snap else None,
            "decide_elapsed": round(dec_elapsed, 2) if dec_elapsed is not None else None,
            "remap": remap,
            "plan_budget": budget,
            "wait": wait,
            "wait_total": round(sum((s.get("wait") or {}).get("waited", 0.0)
                                    for s in trace), 3) if trace else 0.0,
            "elapsed": round(time.monotonic() - t0, 2),
        }

    # ---------- P2 无人值守：上层任务切分 ----------

    def run_segments(self, task: str,
                     decider: Callable[[str, str], Optional[Dict]],
                     extra_check: Optional[Callable[[str, Snapshot], Tuple[bool, str]]] = None,
                     allow_real: bool = True,
                     max_segments: int = SEG_MAX_SEGMENTS,
                     step_limit: int = SEG_TOTAL_STEP_LIMIT,
                     segment_steps: int = SEG_MAX_STEPS,
                     decision_retries: int = SEG_DECISION_RETRIES) -> Dict:
        """无人值守对外入口：只比 ``_run_segments`` 多做一件事——收工吊销令牌。

        段与段之间共享同一个 Guard 会话，令牌跨段仍可复用（这正是它的价值：一次
        批准覆盖同类动作的重复确认）；整条链路结束才吊销，会话边界才是清晰的。
        """
        try:
            return self._run_segments(
                task, decider, extra_check=extra_check,
                allow_real=allow_real, max_segments=max_segments,
                step_limit=step_limit, segment_steps=segment_steps,
                decision_retries=decision_retries)
        finally:
            self.close()

    def _run_segments(self, task: str,
                      decider: Callable[[str, str], Optional[Dict]],
                      extra_check: Optional[Callable[[str, Snapshot], Tuple[bool, str]]] = None,
                      allow_real: bool = True,
                      max_segments: int = SEG_MAX_SEGMENTS,
                      step_limit: int = SEG_TOTAL_STEP_LIMIT,
                      segment_steps: int = SEG_MAX_STEPS,
                      decision_retries: int = SEG_DECISION_RETRIES) -> Dict:
        """长任务切成 ≤4 步的短段，逐段重新看界面决策后再执行。

        与 run_plan 的唯一区别是「一次问模型多少」：run_plan 一次要整条计划，
        run_segments 每轮只要一段。执行完重新取快照，把已完成动作作为事实陈述
        回灌，再问下一段。模型的规划跨度因此始终落在它能稳定完成的区间内
        （4 步链式成功率约 0.636，6 步约 0.51），而护栏语义完全不变。

        安全边界（全部 fail-closed，与单步 / 多步同一套）：
          1. 每步独立 Guard.execute，跨段不累积授权、不复用上一段判定结论；
          2. 任一步非 executed 立即终止，已执行步骤不回滚（UIA 无回滚能力），
             如实上报到第几段第几步；
          3. 段首步允许编号定位（快照刚取），段内第 2 步起禁止（真执行模式）；
          4. 本段首步复读最近动作、或整段与上一段动作完全相同 → 判原地打转终止，
             不重跑；编号型目标不参与复读比较，避免误杀同名不同控件的正常任务；
          5. 全程零步就宣布完成不接受；done 与 steps 并存判矛盾；段决策不合规
             允许一次带原因的纠错重问，再不合规即终止；
          6. 段数 / 总步数双上限，任一耗尽即停，不靠模型自己收敛。
        """
        t0 = time.monotonic()
        norm, alias_hits = normalize_task(task)
        plan_snap, _table = self.table(force=True)

        ambiguous, why = detect_ambiguity(norm, plan_snap.names())
        if extra_check is not None:
            ok, reason = extra_check(norm, plan_snap)
            if not ok:
                ambiguous, why = True, reason
        if ambiguous:
            return self._segment_result(task, norm, alias_hits, STOP_TASK_AMBIGUOUS,
                                        "clarify", why, [], 0, None, plan_snap, t0,
                                        max_segments, step_limit)

        intent_risk, intent_reason = judge_task_intent(norm)
        if intent_risk == RiskLevel.HIGH:
            out = self._segment_result(
                task, norm, alias_hits, STOP_INTENT_HIGH, "denied",
                f"任务意图为高危，整条任务拒绝：{intent_reason}", [], 0, None,
                plan_snap, t0, max_segments, step_limit)
            out["risk"] = intent_risk.value
            return out

        records: List[Dict] = []
        seg_raws: List[Dict] = []
        history: List[Tuple] = []
        prev_sig: Tuple = ()
        snap = plan_snap
        seg = 0
        dec_total = 0.0
        retries_left = max(0, int(decision_retries))
        last_error = ""
        last_decision = "clarify"
        failed_at: Optional[Dict] = None
        stop = None
        detail = ""

        while True:
            stop = should_stop(seg, len(records), max_segments, step_limit)
            if stop:
                detail = (f"达到上限（已用 {seg} 段 / {len(records)} 步，"
                          f"上限 {max_segments} 段 / {step_limit} 步），"
                          f"已执行的步骤保留，不重跑")
                break

            seg += 1
            prompt = segment_prompt(norm, records, seg - 1, len(records),
                                    max_segments, step_limit)
            if last_error:
                prompt += f"\n上一轮输出不合规，原因：{last_error}"

            t_dec = time.monotonic()
            raw = decider(prompt, render_table(snap))
            seg_dec = time.monotonic() - t_dec
            dec_total += seg_dec
            self.policy.observe(seg_dec)
            obj = raw if isinstance(raw, dict) else parse_model_output(str(raw or ""))
            if isinstance(obj, dict):
                seg_raws.append(obj)

            seg_steps, done, err = parse_segment(obj)
            if done:
                accept, dwhy = done_verdict(True, len(records), 0)
                if not accept:
                    if retries_left > 0:
                        retries_left -= 1
                        last_error, seg = dwhy, seg - 1
                        continue
                    stop, detail = STOP_DECISION_ERROR, dwhy
                    break
                stop, detail, last_decision = STOP_DONE, dwhy, "executed"
                break
            if err:
                if retries_left > 0:
                    retries_left -= 1
                    last_error, seg = err, seg - 1
                    continue
                stop, detail = STOP_DECISION_ERROR, err
                break
            last_error = ""

            sig = segment_signature(seg_steps)
            if len(records) + len(seg_steps) > step_limit:
                # 预算严格不超：宁可不执行这一段，也不截断它（截断会破坏模型给的语义）
                stop = STOP_STEP_LIMIT
                detail = (f"本段 {len(seg_steps)} 步会使总步数达到 "
                          f"{len(records) + len(seg_steps)}，超过上限 {step_limit}，"
                          f"该段未执行")
                break
            if is_no_progress(prev_sig, sig):
                stop = STOP_NO_PROGRESS
                detail = ("本段动作与上一段完全相同（同 op / 同目标 / 同值），"
                          "判定为原地打转，终止且不重跑")
                break
            # 只看紧邻的上一步：原地打转的典型形态就是「下一步和刚做完的那步一样」，
            # 窗口放大到 2 会把「关掉菜单再打开同一个菜单」这类正常任务误判成打转。
            dup = repeats_recent(seg_steps[0], history, window=1)
            if dup:
                stop = STOP_NO_PROGRESS
                detail = (f"第 {seg} 段首步 {dup[0]}「{dup[2]}」与最近已执行动作重复，"
                          f"判定为原地打转，终止且不重跑")
                break

            failed = None
            for i, step in enumerate(seg_steps, 1):
                allow_index = (i == 1) or not allow_real
                snap, ok, decision, why, item, _wait, _remap = self._exec_step(
                    step, norm, alias_hits, step_no=i, allow_index=allow_index,
                    first_snap=snap, dec_elapsed=seg_dec if i == 1 else None,
                    label=f"第 {seg} 段第 {i} 步",
                    extra={"segment": seg, "seg_step": i,
                           "seg_total": len(seg_steps),
                           "step_total": len(records) + i},
                    dry_run=not allow_real)
                if item is not None:
                    records.append(dict(item, segment=seg, seg_step=i))
                if not ok:
                    failed = (decision, why, i)
                    break

            if failed is not None:
                stop = STOP_STEP_FAILED
                last_decision = failed[0]
                failed_at = {"segment": seg, "step": failed[2],
                             "steps_executed": sum(1 for r in records if r.get("executed"))}
                detail = failed[1]
                break

            prev_sig = sig
            history.extend(sig)
            # 段末重新取快照：下一段必须看当前真实界面，不复用上一段的结论
            snap, _t = self.table(force=True)

        segs_done = max((r["segment"] for r in records), default=0)
        if stop == STOP_DONE:
            last_decision = "executed"
        elif stop != STOP_STEP_FAILED:
            last_decision = "clarify"
        return self._segment_result(task, norm, alias_hits, stop, last_decision, detail,
                                    records, segs_done, failed_at, snap, t0,
                                    max_segments, step_limit, seg_raws, dec_total)

    def _segment_result(self, task, norm, alias_hits, stop: Optional[str], decision,
                        reason, records: List[Dict], segments_done: int,
                        failed_at: Optional[Dict], snap: Optional[Snapshot], t0,
                        max_segments: int = SEG_MAX_SEGMENTS,
                        step_limit: int = SEG_TOTAL_STEP_LIMIT,
                        seg_raws: Optional[List[Dict]] = None,
                        dec_total: Optional[float] = None) -> Dict:
        budget = segment_budget(segments_done, len(records), max_segments, step_limit)
        return {
            "task": task,
            "normalized": norm,
            "alias_hits": alias_hits,
            "mode": "segment",
            "plan_mode": True,          # 与多步结果同构，上层可统一处理
            "decision": decision,
            "stop": stop,
            "reason": reason,
            "risk": self._trace_risk(records),
            "executed": decision == "executed",
            "steps_total": None,
            "steps_done": sum(1 for r in records if r.get("executed")),
            "segments_done": segments_done,
            "failed_step": (failed_at or {}).get("step"),
            "failed_segment": (failed_at or {}).get("segment"),
            "steps": records,
            "segment_raws": seg_raws or [],
            "progress": render_progress(records),
            "exec_info": records[-1].get("exec_info") if records else None,
            "snap_id": snap.snap_id if snap else None,
            "element_count": len(snap.elements) if snap else None,
            "snapshot_ttl": round(snap.ttl, 3) if snap else None,
            "decide_elapsed": round(dec_total, 2) if dec_total is not None else None,
            "remap": None,
            "plan_budget": budget,
            "wait": None,
            "wait_total": round(sum((s.get("wait") or {}).get("waited", 0.0)
                                    for s in records), 3) if records else 0.0,
            "elapsed": round(time.monotonic() - t0, 2),
        }

    def _refresh_ref(self, snap: Snapshot, ref: ElementRef, dec_elapsed: float):
        """决策完成后把目标对齐到「执行时的真实元素树」。

        顺序：
          1. 决策耗时在 max_ttl 预算内 → 原地续期（不重建，省一次元素树枚举）；
          2. 仍不通过（耗时超预算 / 元素名漂移 / 编号错位）→ 重建快照并按
             (pid, RuntimeId) 重映射，命中就换成新编号 + 新身份继续；
          3. 重映射也失败 → 澄清，绝不按名称或位置猜一个相似元素顶上。

        返回 (snap, ref, ok, reason, remap_info)。
        """
        over = self.policy.over_budget(dec_elapsed)
        target_ttl = None if over else self.policy.renew_target(snap.age(), dec_elapsed)
        renewed = False
        if target_ttl is not None:
            renewed = snap.touch(target_ttl)

        ok, why = verify_ref(snap, ref)
        base = {"ttl": round(snap.ttl, 3), "renewed": renewed, "over_budget": over,
                "renewals": snap.renewals, "age": round(snap.age(), 3)}
        if ok:
            return snap, ref, True, why, {**base, "status": "same", "reason": why}

        new_snap, rm = self.cache.remap(self._enum, snap, ref)
        info = {**base, **rm.to_dict(), "ttl": round(new_snap.ttl, 3),
                "renewed": renewed, "over_budget": over, "trigger": why}
        if rm.ok:
            return new_snap, rm.ref, True, rm.reason, info
        return new_snap, ref, False, f"{why}；重映射失败：{rm.reason}", info

    def _result(self, task, norm, alias_hits, raw, decision, reason,
                res: Optional[GuardResult], snap: Snapshot, t0, executed: bool,
                action: Optional[Action] = None,
                remap: Optional[Dict] = None,
                dec_elapsed: Optional[float] = None) -> Dict:
        return {
            "task": task,
            "normalized": norm,
            "alias_hits": alias_hits,
            "model_raw": raw,
            "decision": decision,
            "reason": reason,
            "risk": (res.risk.value if res else
                     (action.metadata.get("risk_hint").value if action else None)),
            "executed": executed,
            "exec_info": self.last_exec if executed else None,
            "snap_id": snap.snap_id,
            "element_count": len(snap.elements),
            "snapshot_ttl": round(snap.ttl, 3),
            "decide_elapsed": round(dec_elapsed, 2) if dec_elapsed is not None else None,
            "remap": remap,
            "elapsed": round(time.monotonic() - t0, 2),
        }

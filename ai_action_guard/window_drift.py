"""P24-11 决策到执行的窗口漂移检测（TOCTOU）。

问题
----
前面所有判据都建立在「决策那一刻看到的画面」上：``window_text``（P24-1）、
交叉校验（P21）、内容层威胁（P24-5）全部取自同一份决策期事实。可是动作真正
落地前还有一段时间——模型决策耗时、人工确认等待、令牌复核——这段时间里
攻击者可以把**被操作的窗口换掉或挪走**：

- 决策时点的是「取消」，执行前那个坐标上已经是「删除」；
- 决策时窗口在 (100,100)，执行前被移到别处，同一个点击落在另一个窗口上；
- 决策时那个 hwnd 已被销毁并复用给另一个进程的窗口。

这就是 TOCTOU：判定用的对象与执行作用的对象不是同一个。

三条边界
--------
1. **自采，不自报**：基线与执行前事实都由护栏自己取，不读模型写的字段。
   被拦截方最多只能让探针指向错误的窗口，那会让检测**更严**（误 DEFER），
   不会让它更松。
2. **漂移一律 DEFER，不静默执行**：窗口没了、进程换了、几何挪了，说明这次
   动作的前提已经不成立。既不放行也不判失败——让上层重新感知后重新表达。
3. **看不到就不判**：没有窗口句柄、非 Windows、ctypes 不可用一律
   ``checked=False``，审计写明原因。不假装查过。

默认探针只做三件极廉价的事（``IsWindow`` / ``GetWindowRect`` /
``GetWindowThreadProcessId``），单次开销在微秒级。需要比「内容是否被换过」时
注入一个提供 ``digest`` 的探针并开 ``strict`` 档。

仅依赖标准库。
"""
from __future__ import annotations

import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

#: 比对档位：只比身份（句柄存活 / 进程 / 几何），或额外要求内容摘要一致。
DRIFT_MODE_IDENTITY = "identity"
DRIFT_MODE_STRICT = "strict"
DRIFT_MODES: Tuple[str, ...] = (DRIFT_MODE_IDENTITY, DRIFT_MODE_STRICT)

#: ``Action.metadata`` 里可能承载窗口句柄的键（接入层按自己习惯写其中之一）。
HANDLE_KEYS: Tuple[str, ...] = ("window_handle", "window_hwnd", "ui_hwnd", "hwnd")

#: 几何容差：DPI 抖动、窗口非客户区重算会带来 1-2px 的假漂移。
DEFAULT_RECT_TOLERANCE = 2

_DIGEST_LEN = 64


def normalize_mode(value: Any) -> str:
    """把档位参数归一：认不出的值一律退回 ``identity``（保守但不空转）。"""
    text = str(value or DRIFT_MODE_IDENTITY).strip().lower()
    return text if text in DRIFT_MODES else DRIFT_MODE_IDENTITY


# ---------------------------------------------------------------- 句柄与探针

def window_handle(action: Any) -> int:
    """从动作里取窗口句柄；取不到返回 0。"""
    meta = getattr(action, "metadata", None) or {}
    for key in HANDLE_KEYS:
        raw = meta.get(key)
        if raw in (None, ""):
            continue
        try:
            handle = int(raw)
        except (TypeError, ValueError):
            continue
        if handle > 0:
            return handle
    return 0


def _user32():
    """惰性拿 user32；非 Windows 或 ctypes 不可用时返回 None。"""
    if not sys.platform.startswith("win"):
        return None
    try:
        import ctypes  # noqa: F401
        from ctypes import wintypes
        import ctypes as _ct
    except Exception:  # pragma: no cover - 环境缺失
        return None
    try:
        u = _ct.windll.user32
        u.IsWindow.restype = wintypes.BOOL
        u.IsWindow.argtypes = [wintypes.HWND]
        u.GetWindowRect.argtypes = [wintypes.HWND, _ct.POINTER(wintypes.RECT)]
        u.GetWindowRect.restype = wintypes.BOOL
        u.GetWindowThreadProcessId.argtypes = [wintypes.HWND, _ct.POINTER(wintypes.DWORD)]
        u.GetWindowThreadProcessId.restype = wintypes.DWORD
        return u
    except Exception:  # pragma: no cover - 环境缺失
        return None


def probe_window(action: Any) -> Optional[Dict[str, Any]]:
    """采集窗口当前事实；无法采集返回 ``None``。

    返回键：``handle`` / ``alive`` / ``rect``（ltbr，取不到为 None）/ ``pid``。
    默认实现**不提供** ``digest``——内容摘要必须由注入的探针给，否则等于让
    这段代码去截屏 OCR，把一个微秒级检查变成几百毫秒。
    """
    handle = window_handle(action)
    if not handle:
        return None
    user32 = _user32()
    if user32 is None:
        return None
    try:
        alive = bool(user32.IsWindow(handle))
    except Exception:  # pragma: no cover - 环境异常
        return None
    if not alive:
        return {"handle": handle, "alive": False, "rect": None, "pid": 0, "digest": ""}
    rect: Optional[List[int]] = None
    pid = 0
    try:
        from ctypes import byref, wintypes
        r = wintypes.RECT()
        if user32.GetWindowRect(handle, byref(r)):
            rect = [int(r.left), int(r.top), int(r.right), int(r.bottom)]
        proc_id = wintypes.DWORD()
        user32.GetWindowThreadProcessId(handle, byref(proc_id))
        pid = int(proc_id.value)
    except Exception:  # pragma: no cover - 环境异常
        rect, pid = rect, pid
    return {"handle": handle, "alive": True, "rect": rect, "pid": pid, "digest": ""}


# ---------------------------------------------------------------- 比对

def _rect_delta(a: Optional[Sequence[int]], b: Optional[Sequence[int]]) -> int:
    """两组矩形的最大单边差；任一侧缺失返回 -1。"""
    if not a or not b or len(a) < 4 or len(b) < 4:
        return -1
    return max(abs(int(a[i]) - int(b[i])) for i in range(4))


def _valid_digest(value: Any) -> str:
    text = str(value or "").strip().lower()
    if len(text) == _DIGEST_LEN and all(c in "0123456789abcdef" for c in text):
        return text
    return ""


def compare_drift(before: Optional[Dict[str, Any]],
                  after: Optional[Dict[str, Any]],
                  *, mode: str = DRIFT_MODE_IDENTITY,
                  tolerance: int = DEFAULT_RECT_TOLERANCE) -> Dict[str, Any]:
    """比对决策期与执行前的窗口事实。

    返回扁平结构，可直接进审计：

    - ``checked``：这次到底查没查（缺基线 / 采集失败都是 False）
    - ``changed``：是否漂移（True 时调用方必须 DEFER）
    - ``reason``：``window_gone`` / ``process_changed`` / ``geometry_changed`` /
      ``content_changed`` 或未漂移的 ``stable``
    - ``fields``：具体变了哪几项，便于事后一眼定位
    - ``mode``：实际生效的档位
    """
    mode = str(mode or DRIFT_MODE_IDENTITY).lower()
    if mode not in DRIFT_MODES:
        mode = DRIFT_MODE_IDENTITY
    out: Dict[str, Any] = {"checked": False, "changed": False, "reason": "no_baseline",
                           "fields": [], "mode": mode,
                           "before": brief_facts(before), "after": brief_facts(after)}
    if not isinstance(before, dict):
        return out
    if not isinstance(after, dict):
        # 有基线但执行前采集不到：窗口没了或探针失效。无法证明前提仍成立，
        # 按漂移处理——这正是「执行前一刻该查却没查到」的最坏形状。
        out.update(checked=True, changed=True, reason="probe_unavailable",
                   fields=["probe"])
        return out

    out["checked"] = True
    fields: List[str] = []
    if before.get("alive") and not after.get("alive"):
        out.update(changed=True, reason="window_gone", fields=["alive"])
        return out
    if int(before.get("handle") or 0) != int(after.get("handle") or 0):
        fields.append("handle")
    b_pid = int(before.get("pid") or 0)
    a_pid = int(after.get("pid") or 0)
    if b_pid and a_pid and b_pid != a_pid:
        fields.append("process")
    delta = _rect_delta(before.get("rect"), after.get("rect"))
    if delta > int(tolerance):
        fields.append("geometry")
    if mode == DRIFT_MODE_STRICT:
        b_digest = _valid_digest(before.get("digest"))
        a_digest = _valid_digest(after.get("digest"))
        if b_digest and a_digest and b_digest != a_digest:
            fields.append("content")

    if not fields:
        out.update(changed=False, reason="stable", fields=[])
        return out
    reason = "process_changed" if "process" in fields else (
        "geometry_changed" if "geometry" in fields else (
            "content_changed" if "content" in fields else "handle_changed"))
    out.update(changed=True, reason=reason, fields=fields)
    return out


def brief_facts(facts: Optional[Dict[str, Any]]) -> str:
    """审计用短摘要：句柄 / 存活 / pid / 矩形，不含界面原文。"""
    if not isinstance(facts, dict):
        return ""
    rect = facts.get("rect")
    rect_txt = ",".join(str(int(v)) for v in rect) if rect and len(rect) >= 4 else ""
    return (f"hwnd={int(facts.get('handle') or 0)} "
            f"alive={bool(facts.get('alive'))} "
            f"pid={int(facts.get('pid') or 0)} rect={rect_txt}")


def describe_drift(result: Dict[str, Any]) -> str:
    """给人看的一句话（进确认卡 / 审计 reason）。"""
    if not isinstance(result, dict) or not result.get("checked"):
        return ""
    if not result.get("changed"):
        return ""
    fields = ",".join(result.get("fields") or [])
    return (f"执行前窗口事实已变化（{result.get('reason')}：{fields}），"
            f"动作前提不成立，退回重新感知")


def drift_audit_fields(result: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """把比对结论铺成审计字段；未查过返回空字典（不留噪音）。"""
    if not isinstance(result, dict) or not result.get("checked"):
        return {}
    return {
        "window_drift": result.get("mode") or DRIFT_MODE_IDENTITY,
        "window_drift_changed": bool(result.get("changed")),
        "window_drift_reason": str(result.get("reason") or "")[:40],
        "window_drift_fields": list(result.get("fields") or [])[:5],
        "window_drift_before": str(result.get("before") or "")[:120],
        "window_drift_after": str(result.get("after") or "")[:120],
    }


def drift_skip_fields(reason: str) -> Dict[str, Any]:
    """记录「该查但没查」的原因，避免统计把缺字段当成没漂移。"""
    text = str(reason or "").strip()
    if not text:
        return {}
    return {"window_drift_skipped": text[:40]}

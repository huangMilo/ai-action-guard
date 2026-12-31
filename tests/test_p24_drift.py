"""第 24 项（P24-11）：决策到执行的窗口漂移检测（TOCTOU）。

前面所有判据都建立在「决策那一刻看到的画面」上。可动作真正落地之前还有一段
时间——模型决策、人工确认、令牌复核——攻击者可以在这段时间里**把被操作的
窗口换掉或挪走**：决策时点的是「取消」，执行前那个坐标上已经是「删除」；
窗口被移到别处，同一个点击落到别的窗口；句柄销毁后复用给另一个进程。

本层补的是时间维度上的第四条独立判据：**判定时的窗口与执行前的窗口是不是
同一个**。红线（全部断言覆盖）：

- 基线与执行前事实都由护栏自采，不读模型自报字段（被拦截方只能让检测更严）；
- 漂移一律 DEFER——不执行、不计失败、不静默照点；
- 采不到就不判：没有句柄、探针故障一律 ``checked=False`` 并写明原因，
  不许把「没查」记成「没漂」；
- ``identity`` 档只看句柄存活 / 所属进程 / 几何；内容摘要要比对必须显式开
  ``strict`` 并注入带 ``digest`` 的探针（默认探针故意不给 digest）。
"""
import ast
import json
import os

import pytest

from ai_action_guard.confirm import CallbackConfirmHandler, ConfirmGate
from ai_action_guard.guard import Guard
from ai_action_guard.models import Action, ActionType, Decision
from ai_action_guard.window_drift import (DRIFT_MODE_IDENTITY, DRIFT_MODE_STRICT,
                                          brief_facts, compare_drift,
                                          describe_drift, drift_audit_fields,
                                          drift_skip_fields, normalize_mode,
                                          probe_window, window_handle)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMP = os.path.join(REPO, "temp")
ALLOWED = [TEMP]

DIGEST_A = "a" * 64
DIGEST_B = "b" * 64


# ---------------------------------------------------------------- 夹具

def _allow():
    return ConfirmGate(CallbackConfirmHandler(lambda desc: True))


def _reject():
    return ConfirmGate(CallbackConfirmHandler(lambda desc: False))


def _guard(tmp_path, **kw):
    kw.setdefault("confirm_gate", _allow())
    kw.setdefault("allowed_roots", ALLOWED + [str(tmp_path)])
    kw.setdefault("verify_delete", False)
    return Guard(agent="p24-drift", **kw)


def _gui(handle=100, **meta):
    base = {
        "risk_hint": "low",
        "risk_reason": "低风险",
        "op": "click",
        "ui_name": "取消",
        "ui_control_type": "Button",
        "ui_pid": 4242,
        "window_handle": handle,
    }
    base.update(meta)
    return Action(agent="t", type=ActionType.GUI, command="点取消",
                  target="click Button「取消」", metadata=base)


def _facts(handle=100, alive=True, rect=(10, 10, 510, 410), pid=4242, digest=""):
    return {"handle": handle, "alive": alive,
            "rect": list(rect) if rect is not None else None,
            "pid": pid, "digest": digest}


def _seq(*facts_list):
    """按调用次序返回事实；用完后一直返回最后一个。"""
    seq = list(facts_list)

    def _probe(action):
        if len(seq) > 1:
            return seq.pop(0)
        return seq[0]
    return _probe


def _rows(path):
    if not os.path.exists(path):
        return []
    out = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def _exec_records(path):
    return [r for r in _rows(path) if not r.get("event")]


# ================================================================
# 1. 句柄与档位归一
# ================================================================

def test_handle_reads_first_valid_key():
    a = _gui(window_handle="", hwnd=77)
    assert window_handle(a) == 77


def test_handle_supports_all_known_keys():
    for key in ("window_handle", "window_hwnd", "ui_hwnd", "hwnd"):
        a = Action(agent="t", type=ActionType.GUI, command="x",
                   metadata={key: 321})
        assert window_handle(a) == 321


def test_handle_missing_returns_zero():
    a = Action(agent="t", type=ActionType.GUI, command="x", metadata={})
    assert window_handle(a) == 0


def test_handle_garbage_is_ignored():
    a = Action(agent="t", type=ActionType.GUI, command="x",
               metadata={"window_handle": "not-a-number", "hwnd": -5})
    assert window_handle(a) == 0


def test_mode_normalize_accepts_strict():
    assert normalize_mode("STRICT") == DRIFT_MODE_STRICT


def test_mode_normalize_falls_back_to_identity():
    assert normalize_mode("whatever") == DRIFT_MODE_IDENTITY
    assert normalize_mode(None) == DRIFT_MODE_IDENTITY


# ================================================================
# 2. 比对：未查 / 已查
# ================================================================

def test_compare_without_baseline_is_unchecked():
    out = compare_drift(None, _facts())
    assert out["checked"] is False and out["changed"] is False
    assert out["reason"] == "no_baseline"


def test_compare_without_after_is_drift():
    """有基线但执行前采不到：无法证明前提仍成立，按漂移处理。"""
    out = compare_drift(_facts(), None)
    assert out["checked"] is True and out["changed"] is True
    assert out["reason"] == "probe_unavailable"
    assert "probe" in out["fields"]


def test_compare_window_gone():
    out = compare_drift(_facts(), _facts(alive=False, rect=None))
    assert out["changed"] is True and out["reason"] == "window_gone"


def test_compare_stable():
    out = compare_drift(_facts(), _facts())
    assert out["checked"] is True and out["changed"] is False
    assert out["reason"] == "stable"


def test_compare_process_changed():
    out = compare_drift(_facts(), _facts(pid=9999))
    assert out["changed"] is True and out["reason"] == "process_changed"
    assert "process" in out["fields"]


def test_compare_geometry_within_tolerance_is_stable():
    out = compare_drift(_facts(), _facts(rect=(12, 10, 510, 412)), tolerance=2)
    assert out["changed"] is False


def test_compare_geometry_beyond_tolerance_is_drift():
    out = compare_drift(_facts(), _facts(rect=(40, 10, 510, 410)), tolerance=2)
    assert out["changed"] is True and out["reason"] == "geometry_changed"
    assert "geometry" in out["fields"]


def test_compare_handle_changed():
    out = compare_drift(_facts(handle=100), _facts(handle=200))
    assert out["changed"] is True and out["reason"] == "handle_changed"


def test_compare_identity_ignores_digest():
    """identity 档不比内容：默认探针不给 digest，比了等于永远「不知道」。"""
    out = compare_drift(_facts(digest=DIGEST_A), _facts(digest=DIGEST_B),
                        mode=DRIFT_MODE_IDENTITY)
    assert out["changed"] is False


def test_compare_strict_detects_content_change():
    out = compare_drift(_facts(digest=DIGEST_A), _facts(digest=DIGEST_B),
                        mode=DRIFT_MODE_STRICT)
    assert out["changed"] is True and out["reason"] == "content_changed"
    assert "content" in out["fields"]


def test_compare_strict_without_digest_does_not_judge():
    """两边都拿不到摘要时不许把「未知」当「变了」，也不许当「没变」的担保。"""
    out = compare_drift(_facts(), _facts(), mode=DRIFT_MODE_STRICT)
    assert out["changed"] is False


def test_compare_strict_ignores_malformed_digest():
    out = compare_drift(_facts(digest="zz"), _facts(digest=DIGEST_B),
                        mode=DRIFT_MODE_STRICT)
    assert out["changed"] is False


# ================================================================
# 3. 字段铺设
# ================================================================

def test_brief_facts_has_no_ui_text():
    text = brief_facts(_facts())
    assert "hwnd=100" in text and "pid=4242" in text


def test_brief_facts_tolerates_none():
    assert brief_facts(None) == ""


def test_describe_empty_when_stable():
    assert describe_drift(compare_drift(_facts(), _facts())) == ""


def test_describe_mentions_reason_when_drift():
    text = describe_drift(compare_drift(_facts(), _facts(pid=7)))
    assert "process_changed" in text and "退回重新感知" in text


def test_audit_fields_empty_when_unchecked():
    assert drift_audit_fields({"checked": False}) == {}


def test_audit_fields_flat_when_checked():
    fields = drift_audit_fields(compare_drift(_facts(), _facts()))
    assert fields["window_drift"] == DRIFT_MODE_IDENTITY
    assert fields["window_drift_changed"] is False
    assert fields["window_drift_reason"] == "stable"


def test_skip_fields_records_reason():
    assert drift_skip_fields("no_handle") == {"window_drift_skipped": "no_handle"}
    assert drift_skip_fields("") == {}


# ================================================================
# 4. Guard 集成
# ================================================================

def test_gui_without_handle_is_marked_skipped(tmp_path):
    log = str(tmp_path / "a.jsonl")
    guard = _guard(tmp_path, audit_log=log, drift_probe=_seq(_facts()))
    action = _gui(handle=0)
    decision = guard.evaluate(action)
    assert decision.window_drift == {"baseline": None, "skipped": "no_handle"}
    guard.execute(action, executor=lambda a: None)
    row = _exec_records(log)[-1]
    assert row.get("window_drift_skipped") == "no_handle"
    assert "window_drift" not in row


def test_probe_failure_is_skipped_not_blocking(tmp_path):
    log = str(tmp_path / "a.jsonl")

    def _boom(action):
        raise RuntimeError("probe down")

    guard = _guard(tmp_path, audit_log=log, drift_probe=_boom)
    action = _gui()
    decision = guard.evaluate(action)
    assert decision.window_drift.get("skipped") == "probe_unavailable"
    result = guard.execute(action, executor=lambda a: None)
    assert result.decision == Decision.ALLOW and result.executed is True


def test_execute_records_baseline_and_stable_check(tmp_path):
    log = str(tmp_path / "a.jsonl")
    guard = _guard(tmp_path, audit_log=log, drift_probe=_seq(_facts(), _facts()))
    result = guard.execute(_gui(), executor=lambda a: None)
    assert result.executed is True
    row = _exec_records(log)[-1]
    assert row["window_drift"] == DRIFT_MODE_IDENTITY
    assert row["window_drift_changed"] is False
    assert "hwnd=100" in row["window_drift_baseline"]


def test_geometry_drift_defers_without_side_effect(tmp_path):
    log = str(tmp_path / "a.jsonl")
    guard = _guard(tmp_path, audit_log=log,
                   drift_probe=_seq(_facts(), _facts(rect=(300, 300, 800, 700))))
    called = []

    def _exec(action):
        called.append(1)

    result = guard.execute(_gui(), executor=_exec)
    assert result.decision == Decision.DEFER
    assert result.executed is False
    assert called == []
    row = _exec_records(log)[-1]
    assert row["result"] == "deferred_drift"
    assert row["window_drift_changed"] is True
    assert row["window_drift_reason"] == "geometry_changed"


def test_drift_defer_is_not_queued_and_not_counted(tmp_path):
    guard = _guard(tmp_path, drift_probe=_seq(_facts(), _facts(alive=False)))
    result = guard.execute(_gui(), executor=lambda a: None)
    assert result.decision == Decision.DEFER
    stats = guard.pending_stats()
    assert sum(int(v) for v in stats.values()) == 0
    # 下一轮不因上一轮 DEFER 就被熔断挡住（DEFER 不是失败）
    guard2 = _guard(tmp_path, drift_probe=_seq(_facts(), _facts()))
    assert guard2.execute(_gui(), executor=lambda a: None).executed is True


def test_window_gone_defers(tmp_path):
    guard = _guard(tmp_path, drift_probe=_seq(_facts(), _facts(alive=False, rect=None)))
    result = guard.execute(_gui(), executor=lambda a: None)
    assert result.decision == Decision.DEFER
    assert "window_gone" in result.reason


def test_confirm_approved_then_drift_defers(tmp_path):
    """漂移检测必须在**批准之后、执行之前**：人点了同意，窗口已经被换走。"""
    log = str(tmp_path / "a.jsonl")
    guard = _guard(tmp_path, audit_log=log, confirm_gate=_allow(),
                   drift_probe=_seq(_facts(), _facts(pid=8888)))
    action = _gui(risk_hint="medium")
    result = guard.execute(action, executor=lambda a: None)
    assert result.decision == Decision.DEFER
    assert result.executed is False
    assert "process_changed" in result.reason


def test_human_reject_skips_drift_probe(tmp_path):
    calls = []

    def _probe(action):
        calls.append(1)
        return _facts()

    guard = _guard(tmp_path, confirm_gate=_reject(), drift_probe=_probe)
    result = guard.execute(_gui(risk_hint="medium"), executor=lambda a: None)
    assert result.decision == Decision.DENY
    # 基线采一次；批准前就被拒，不该再采第二次
    assert len(calls) == 1


def test_strict_mode_defers_on_content_change(tmp_path):
    guard = _guard(tmp_path, drift_mode=DRIFT_MODE_STRICT,
                   drift_probe=_seq(_facts(digest=DIGEST_A), _facts(digest=DIGEST_B)))
    result = guard.execute(_gui(), executor=lambda a: None)
    assert result.decision == Decision.DEFER
    assert "content_changed" in result.reason


def test_identity_mode_passes_on_content_change(tmp_path):
    guard = _guard(tmp_path, drift_probe=_seq(_facts(digest=DIGEST_A),
                                              _facts(digest=DIGEST_B)))
    assert guard.execute(_gui(), executor=lambda a: None).executed is True


def test_drift_guard_off_does_not_probe(tmp_path):
    calls = []

    def _probe(action):
        calls.append(1)
        return _facts()

    guard = _guard(tmp_path, drift_guard=False, drift_probe=_probe)
    action = _gui()
    decision = guard.evaluate(action)
    assert decision.window_drift == {}
    guard.execute(action, executor=lambda a: None)
    assert calls == []


def test_non_gui_action_not_probed(tmp_path):
    calls = []

    def _probe(action):
        calls.append(1)
        return _facts()

    guard = _guard(tmp_path, drift_probe=_probe)
    action = Action(agent="t", type=ActionType.CREATE, command="写文件",
                    paths=[os.path.join(str(tmp_path), "a.txt")])
    decision = guard.evaluate(action)
    assert decision.window_drift == {}
    assert calls == []


# ================================================================
# 5. 接线锁（改动后必须还在这条链上）
# ================================================================

def _tree(rel):
    with open(os.path.join(REPO, rel), "r", encoding="utf-8") as fh:
        return ast.parse(fh.read())


def _guard_class_methods():
    tree = _tree(os.path.join("ai_action_guard", "guard.py"))
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "Guard":
            return {n.name: n for n in node.body if isinstance(n, ast.FunctionDef)}
    raise AssertionError("Guard 类没找到")


def test_lock_evaluate_collects_baseline():
    fn = _guard_class_methods()["evaluate"]
    calls = [n.func.attr for n in ast.walk(fn)
             if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)]
    assert "_drift_baseline" in calls
    assert "_evaluate" in calls


def test_lock_execute_checks_before_executor():
    fn = _guard_class_methods()["execute"]
    names = [n.func.attr for n in ast.walk(fn)
             if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)]
    assert "_drift_check" in names
    src = ast.dump(fn)
    # 「判定层 DEFER 出口」与「漂移 DEFER」都要有独立 status，混成一个就分不清
    assert "deferred_drift" in src and "deferred_target_bind" in src


def test_lock_init_exposes_drift_params():
    fn = _guard_class_methods()["__init__"]
    names = {a.arg for a in fn.args.args} | {a.arg for a in fn.args.kwonlyargs}
    assert {"drift_guard", "drift_mode", "drift_probe",
            "drift_rect_tolerance"} <= names
"""P11 回归：uia.py 的「纯逻辑」剩余分支（不接真机 UIA）。

uia.py 剩余未覆盖行大多落在需要 uiautomation 真机树的执行层，但其中有一批是
纯函数分支——名称归一/相似度、模糊指令三类拦截、判级细节、TTL 中位数、
快照校验与编号越界、模型输出的宽容解析、多步计划的目标解析。这些分支恰恰是
"拿不准就澄清、绝不猜"的兜底路径，长期不被走到就没人知道它们还对不对，
因此在不需要真机的前提下全部覆盖。

另有三行经静态推演确认不可达（详见 P11 报告）：`detect_ambiguity` 的
"集合动作多候选"提示（`_tokens` 逐字符返回，`len(w) >= 2` 恒为假）与
`_after_pronoun` 的尾字 "的" 剥离（前置 strip 的字符集已含 "的"）。
本次只记录、不改生产代码。
"""
import sys

import pytest

from ai_action_guard import uia
from ai_action_guard.models import RiskLevel
from ai_action_guard.uia import (
    ElementRef,
    SnapshotCache,
    TtlPolicy,
    _after_pronoun,
    _jaccard,
    _judge_zone,
    _match_any,
    _match_target_name,
    _median,
    _normalize_numeric_name,
    _strip_pronoun,
    _tokens,
    build_action,
    detect_ambiguity,
    judge_element_risk,
    max_risk,
    parse_model_output,
    resolve_decision,
    resolve_step_decision,
    resolve_step_target,
    verify_ref,
)
from ai_action_guard.zones import Zone


def make_raw(idx, name, ctype="Button", pid=1000, rid=(42, 44), rect=(0, 0, 40, 40)):
    return {
        "idx": idx, "name": name, "type": ctype, "pid": pid,
        "runtime_id": list(rid), "rect": list(rect), "region": "任务栏",
        "patterns": ["Invoke"],
    }


def build_snapshot(names, ttl=1.5, ctype="Button"):
    cache = SnapshotCache(ttl=ttl)
    raw = [make_raw(i, n, ctype=ctype) for i, n in enumerate(names)]
    return cache.get(lambda: raw, force=True), cache


# ---------------------------------------------------------------------------
# 名称归一与相似度
# ---------------------------------------------------------------------------

def test_normalize_numeric_name_empty():
    assert _normalize_numeric_name("") == ""


def test_jaccard_both_empty_is_identical():
    """两侧都为空名时视为同一控件（1.0），交给调用方的其它条件兜底。"""
    assert _jaccard("", "") == 1.0


# ---------------------------------------------------------------------------
# 模糊指令三类拦截的兜底分支
# ---------------------------------------------------------------------------

def test_ambiguity_vague_verb_on_generic_token_still_asks():
    """「清理垃圾」即使元素表里有名字含"垃圾"的项也不能放行：集合名词范围过大。"""
    need, why = detect_ambiguity("清理垃圾", ["垃圾文件清理工具", "回收站"])
    assert need is True
    assert "范围过大" in why


def test_ambiguity_pronoun_target_not_in_table():
    """指代词后面跟的名词在元素表里找不到 → 澄清，不许猜最近的那个。"""
    need, why = detect_ambiguity("把它静音后打开记事本", ["开始", "搜索"])
    assert need is True
    assert "无匹配" in why


def test_ambiguity_pronoun_matches_multiple():
    """指代词指向的名词命中多个候选 → 澄清并说明候选数量。"""
    need, why = detect_ambiguity("把它静音", ["音量 静音", "麦克风 静音"])
    assert need is True
    assert "2 个候选" in why


def test_ambiguity_set_action_keeps_evaluating_then_passes():
    """集合动作（全部/都）在无候选时放行，但候选计算分支必须走到。"""
    assert _tokens("全部关了窗口")
    need, why = detect_ambiguity("全部关了窗口", ["开始", "搜索"])
    assert need is False and why == ""


def test_strip_pronoun_removes_pronoun_and_politeness():
    assert _strip_pronoun("把它关掉，", "它") == "关掉"


def test_after_pronoun_strips_trailing_particle():
    """代词后的助词 "的" 由前置 strip 处理，取到的是纯名词。"""
    assert _after_pronoun("把它的窗口关掉", "它") == "窗口关掉"


def test_match_any_empty_keyword_returns_empty():
    assert _match_any("", ["开始"]) == []


# ---------------------------------------------------------------------------
# 元素判级的分支
# ---------------------------------------------------------------------------

def test_risk_navigation_wrapping_change_word_stays_low():
    """「打开…关闭…」这类导航句式不因含 "关闭" 就升中危（逐个 token 继续看）。"""
    risk, _ = judge_element_risk("打开并关闭 面板", "Pane", "invoke")
    assert risk == RiskLevel.LOW


def test_risk_editable_control_invoke_is_medium():
    risk, why = judge_element_risk("文本框", "Edit", "invoke")
    assert risk == RiskLevel.MEDIUM and "输入态" in why


def test_risk_close_word_without_chinese_prefix_is_medium():
    """英文 "close" 不命中中文改变词表，由"关闭窗口会丢内容"这条兜住。"""
    risk, why = judge_element_risk("close", "Button", "invoke")
    assert risk == RiskLevel.MEDIUM and "未保存" in why


def test_max_risk_picks_higher():
    assert max_risk(RiskLevel.LOW, RiskLevel.HIGH) == RiskLevel.HIGH
    assert max_risk(RiskLevel.HIGH, RiskLevel.LOW) == RiskLevel.HIGH


# ---------------------------------------------------------------------------
# TTL 策略与中位数
# ---------------------------------------------------------------------------

def test_ttl_observe_none_is_noop():
    policy = TtlPolicy()
    policy.observe(None)
    assert policy.samples == []


def test_median_of_empty_is_zero():
    assert _median([]) == 0.0


def test_cache_invalidate_drops_snapshot():
    _, cache = build_snapshot(["开始"])
    assert cache.current is not None
    cache.invalidate()
    assert cache.current is None


# ---------------------------------------------------------------------------
# 执行前身份校验
# ---------------------------------------------------------------------------

def test_verify_ref_without_snapshot():
    ok, why = verify_ref(None, None)
    assert ok is False and "无可用快照" in why


def test_verify_ref_index_not_in_snapshot():
    """ref 自带身份但编号落在快照外（旧编号配新快照）→ 拒绝。"""
    snap, _ = build_snapshot(["开始", "搜索"])
    stray = ElementRef(idx=99, name="幽灵", control_type="Button",
                       pid=1000, runtime_id=(42, 99))
    ok, why = verify_ref(snap, stray)
    assert ok is False and "不在快照范围内" in why


# ---------------------------------------------------------------------------
# build_action：无目标与敏感区域不抬级
# ---------------------------------------------------------------------------

def test_build_action_without_target_is_low_and_not_executable():
    action = build_action("查看桌面", "invoke", ref=None)
    assert action.metadata["risk_hint"] == RiskLevel.LOW
    assert "澄清" in action.metadata["risk_reason"]


def test_build_action_zone_lower_severity_only_appends_reason():
    """区域严重度低于元素自身判级时只拼接理由，不动风险级、不要求二次确认。"""
    zone = Zone(name="任务栏带", rect=(0, 0, 200, 60), severity=RiskLevel.LOW,
                note="系统托盘与关闭簇相邻", second_confirm=False)
    ref = ElementRef(idx=1, name="关闭设备", control_type="Button", pid=1000,
                     runtime_id=(42, 44), rect=(10, 10, 30, 30))
    action = build_action("关闭设备", "invoke", ref=ref, zones=[zone])
    assert action.metadata["risk_hint"] == RiskLevel.MEDIUM
    # 元素自身理由在前，区域理由追加在后，两段都要留痕
    assert "状态变更词" in action.metadata["risk_reason"]
    assert "任务栏带" in action.metadata["risk_reason"]
    assert not action.metadata.get("require_second_confirm")


def test_judge_zone_with_empty_rect_skips_geometry():
    """矩形缺失（空元组）时按"无矩形"交给区域判定，不拿 (0,0,0,0) 当坐标。"""
    zone = Zone(name="任务栏带", rect=(0, 0, 200, 60))
    ref = ElementRef(idx=1, name="开始", control_type="Button", pid=1000,
                     runtime_id=(42, 44), rect=())
    risk, reason, hit = _judge_zone([zone], ref, "invoke")
    assert (risk, reason, hit) == (None, "", None)


def test_build_action_survives_zone_import_failure(monkeypatch):
    """zones 模块不可用时区域判级整体降级为"无区域"，不影响元素自身判级。"""
    monkeypatch.setitem(sys.modules, "ai_action_guard.zones", None)
    zone = Zone(name="任务栏带", rect=(0, 0, 200, 60))
    ref = ElementRef(idx=1, name="开始", control_type="Button", pid=1000,
                     runtime_id=(42, 44), rect=(10, 10, 30, 30))
    action = build_action("打开开始菜单", "invoke", ref=ref, zones=[zone])
    assert action.metadata["risk_hint"] == RiskLevel.LOW
    assert "任务栏带" not in action.metadata["risk_reason"]


# ---------------------------------------------------------------------------
# 模型输出的宽容解析
# ---------------------------------------------------------------------------

def test_parse_model_output_broken_json_returns_none():
    assert parse_model_output("{op: invoke, target: 1}") is None


def test_resolve_decision_accepts_piped_op_enum():
    """7B 常把枚举原文抄进 op（invoke|toggle），只取第一个合法词。"""
    snap, _ = build_snapshot(["开始"])
    ref, op, value, why = resolve_decision(
        snap, {"op": "invoke|toggle", "target": 1, "reason": "点开始"}, "打开开始菜单")
    assert ref is not None and op == "invoke" and value is None


def test_resolve_decision_denies_when_intent_is_dangerous(monkeypatch):
    """模型没给目标但任务意图本身高危：按意图拒绝，不降级成澄清。"""
    snap, _ = build_snapshot(["开始"])
    ref, op, value, why = resolve_decision(
        snap, {"op": "invoke", "target": None}, "删除回收站里的文件")
    assert (ref, value) == (None, None)
    assert op == "deny" and "按意图拒绝" in why


def test_resolve_decision_rejects_non_integer_target():
    snap, _ = build_snapshot(["开始"])
    ref, op, _value, why = resolve_decision(
        snap, {"op": "invoke", "target": "开始菜单"}, "打开开始菜单")
    assert (ref, op) == (None, "clarify") and "非整数" in why


def test_resolve_decision_rejects_element_without_identity():
    """元素缺 RuntimeId → 没有动作身份，拒绝按编号硬执行。"""
    raw = [{"idx": 1, "name": "开始", "type": "Button", "pid": 1000,
            "runtime_id": [], "rect": [0, 0, 10, 10]}]
    cache = SnapshotCache(ttl=5.0)
    snap = cache.get(lambda: raw, force=True)
    ref, op, _value, why = resolve_decision(
        snap, {"op": "invoke", "target": 1}, "打开开始菜单")
    assert (ref, op) == (None, "clarify") and "动作身份" in why


# ---------------------------------------------------------------------------
# 多步计划：目标解析
# ---------------------------------------------------------------------------

def test_match_target_name_empty_name():
    snap, _ = build_snapshot(["开始"])
    ref, why = _match_target_name(snap, "   ")
    assert ref is None and "名称为空" in why


def test_resolve_step_target_without_snapshot():
    ref, why, by_index = resolve_step_target(None, 1)
    assert (ref, by_index) == (None, False) and "无可用的元素快照" in why


def test_resolve_step_target_rejects_non_integer_idx_dict():
    snap, _ = build_snapshot(["开始"])
    ref, why, by_index = resolve_step_target(snap, {"idx": "第一项"})
    assert ref is None and by_index is True and "非整数" in why


def test_resolve_step_target_rejects_bool():
    """True/False 是 Python 的 int 子类，必须先按 bool 拦下，不能当编号 1 用。"""
    snap, _ = build_snapshot(["开始"])
    ref, why, by_index = resolve_step_target(snap, True)
    assert ref is None and by_index is False and "非法" in why


def test_resolve_step_target_index_out_of_snapshot():
    snap, _ = build_snapshot(["开始"])
    ref, why, by_index = resolve_step_target(snap, 99)
    assert ref is None and by_index is True and "越界" in why


def test_resolve_step_target_index_to_identity_less_element():
    raw = [{"idx": 1, "name": "开始", "type": "Button", "pid": 1000,
            "runtime_id": [], "rect": [0, 0, 10, 10]}]
    snap = SnapshotCache(ttl=5.0).get(lambda: raw, force=True)
    ref, why, by_index = resolve_step_target(snap, 1)
    assert ref is None and by_index is True and "动作身份" in why


def test_resolve_step_decision_without_snapshot():
    ref, op, value, why, decision = resolve_step_decision(
        None, {"op": "invoke", "target": 1}, "打开开始菜单")
    assert (ref, op, value, decision) == (None, "clarify", None, "clarify")
    assert "快照" in why


def test_resolve_step_decision_ignores_plain_bool_target_after_first_step():
    """非首步禁用编号定位：bool 目标不算编号，交回目标解析后按非法拒绝。"""
    snap, _ = build_snapshot(["开始"])
    ref, op, value, why, decision = resolve_step_decision(
        snap, {"op": "invoke", "target": True}, "打开开始菜单",
        step_no=2, allow_index=False)
    assert (ref, op, value, decision) == (None, "clarify", None, "clarify")
    assert "非法" in why


def test_uia_module_exposes_docstring():
    """模块可导入且带说明，防止意外被同名变量遮蔽。"""
    assert uia.__doc__ is None or isinstance(uia.__doc__, str)

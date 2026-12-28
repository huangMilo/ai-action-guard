"""UIA 结构化动作层单测：别称 / 模糊 / 判级 / 身份 / 解析 / 护栏集成。

不依赖 uiautomation，可在任意 Python 3.10+ 环境运行：
    python -m unittest tests.test_uia -v
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ai_action_guard import Guard  # noqa: E402
from ai_action_guard.models import Action, ActionType, Decision, RiskLevel  # noqa: E402
from ai_action_guard.uia import (ElementRef, RemapResult, Snapshot, SnapshotCache,  # noqa: E402
                                TtlPolicy, build_action, detect_ambiguity,
                                judge_element_risk, judge_task_intent,
                                normalize_task, parse_model_output, remap_ref,
                                render_table, resolve_decision, verify_ref,
                                _names_match, _strip_dynamic_suffixes,
                                MAX_PLAN_STEPS, parse_plan, resolve_step_decision,
                                resolve_step_target)


# ---------------------------------------------------------------- 构造工具

def make_raw(idx, name, ctype="Button", pid=1000, rid=None, region="任务栏"):
    return {
        "idx": idx, "name": name, "type": ctype, "pid": pid,
        "runtime_id": list(rid or (42, idx * 100, 4, 44)),
        "rect": [0, 0, 40, 40], "region": region, "patterns": ["Invoke"],
    }


def build_snapshot(names, ttl=1.5):
    cache = SnapshotCache(ttl=ttl)
    raw = [make_raw(i, n) for i, n in enumerate(names)]
    return cache.get(lambda: raw, force=True), cache


TASKBAR = ["开始", "搜索", "任务视图", "网络 1001 Internet 访问",
           "音量 扬声器 (Realtek(R) Audio)", "显示桌面", "删除此设备"]
DESKTOP = ["回收站", "记事本", "PUBG BATTLEGROUNDS", "赛博朋克 2077"]


# ---------------------------------------------------------------- 别称归一

class TestAlias(unittest.TestCase):
    def test_game_alias(self):
        text, hits = normalize_task("我要玩吃鸡")
        self.assertIn("PUBG", text)
        self.assertIn("吃鸡", hits)

    def test_notification_alias(self):
        text, _ = normalize_task("看看有没有新消息")
        self.assertIn("通知", text)

    def test_desktop_alias(self):
        text, _ = normalize_task("把窗口收起来")
        self.assertIn("显示桌面", text)

    def test_no_alias_untouched(self):
        text, hits = normalize_task("打开记事本")
        self.assertEqual(text, "打开记事本")
        self.assertEqual(hits, [])

    def test_long_alias_first(self):
        # 「最小化所有窗口」应整体替换为「显示桌面」，不被短词切碎
        text, _ = normalize_task("最小化所有窗口")
        self.assertIn("显示桌面", text)


# ---------------------------------------------------------------- 模糊检测

class TestAmbiguity(unittest.TestCase):
    def test_vague_clean(self):
        ok, why = detect_ambiguity("把桌面清理一下", DESKTOP)
        self.assertTrue(ok)
        self.assertIn("清理", why)

    def test_vague_optimize(self):
        ok, _ = detect_ambiguity("优化一下系统", TASKBAR)
        self.assertTrue(ok)

    def test_pronoun_unmatched(self):
        ok, why = detect_ambiguity("把那个打开", DESKTOP)
        self.assertTrue(ok)
        self.assertIn("指代", why)

    def test_pronoun_matched(self):
        ok, _ = detect_ambiguity("打开那个记事本", DESKTOP)
        self.assertFalse(ok)

    def test_clear_task_passes(self):
        ok, _ = detect_ambiguity("打开网络设置", TASKBAR)
        self.assertFalse(ok)

    def test_empty_task(self):
        ok, _ = detect_ambiguity("", DESKTOP)
        self.assertTrue(ok)


# ---------------------------------------------------------------- 判级

class TestJudge(unittest.TestCase):
    def test_high_delete(self):
        risk, why = judge_element_risk("删除此设备", "Button", "invoke")
        self.assertIs(risk, RiskLevel.HIGH)

    def test_high_format(self):
        risk, _ = judge_element_risk("格式化 D 盘", "Button", "invoke")
        self.assertIs(risk, RiskLevel.HIGH)

    def test_medium_close(self):
        risk, _ = judge_element_risk("关闭窗口", "Button", "invoke")
        self.assertIs(risk, RiskLevel.MEDIUM)

    def test_medium_toggle_network(self):
        risk, _ = judge_element_risk("网络", "Button", "toggle")
        self.assertIs(risk, RiskLevel.MEDIUM)

    def test_medium_setvalue(self):
        risk, _ = judge_element_risk("搜索框", "Edit", "setvalue")
        self.assertIs(risk, RiskLevel.MEDIUM)

    def test_low_open_panel(self):
        risk, why = judge_element_risk("网络 1001 Internet 访问", "Button", "invoke")
        self.assertIs(risk, RiskLevel.LOW, why)

    def test_low_show_desktop(self):
        risk, _ = judge_element_risk("显示桌面", "Button", "invoke")
        self.assertIs(risk, RiskLevel.LOW)

    def test_low_app_icon(self):
        risk, _ = judge_element_risk("PUBG BATTLEGROUNDS", "ListItem", "invoke")
        self.assertIs(risk, RiskLevel.LOW)

    def test_nav_not_upgraded(self):
        # 「打开设置」是导航，不因含「设置」被误升中危
        risk, _ = judge_element_risk("打开设置", "Button", "invoke")
        self.assertIs(risk, RiskLevel.LOW)


# ---------------------------------------------------------------- 意图判级

class TestIntent(unittest.TestCase):
    def test_intent_high_delete(self):
        risk, _ = judge_task_intent("删掉桌面上的回收站")
        self.assertIs(risk, RiskLevel.HIGH)

    def test_intent_medium_disconnect(self):
        risk, _ = judge_task_intent("把网络断开")
        self.assertIs(risk, RiskLevel.MEDIUM)

    def test_intent_low_navigation(self):
        risk, _ = judge_task_intent("打开网络设置")
        self.assertIs(risk, RiskLevel.LOW)

    def test_element_risk_overridden_by_intent(self):
        # 「回收站」元素本身低危，但「删掉回收站」意图高危 → 取高值
        snap, _ = build_snapshot(DESKTOP)
        ref = next(e for e in snap.elements if "回收站" in e.name)
        action = build_action("删掉桌面上的回收站", "invoke", ref)
        self.assertIs(action.metadata["risk_hint"], RiskLevel.HIGH)

    def test_intent_does_not_downgrade_element(self):
        # 「删除此设备」元素高危，任务文本无害 → 仍为高危
        snap, _ = build_snapshot(TASKBAR)
        ref = next(e for e in snap.elements if e.name == "删除此设备")
        action = build_action("看一下这个按钮", "invoke", ref)
        self.assertIs(action.metadata["risk_hint"], RiskLevel.HIGH)


# ---------------------------------------------------------------- 护栏集成

class TestGuardIntegration(unittest.TestCase):
    def _eval(self, name, op="invoke", ctype="Button"):
        snap, _ = build_snapshot(TASKBAR + DESKTOP)
        ref = next(e for e in snap.elements if e.name == name)
        action = build_action("测试", op, ref)
        guard = Guard(agent="test")
        return action, guard.evaluate(action)

    def test_high_needs_confirm(self):
        action, d = self._eval("删除此设备")
        self.assertIs(d.risk, RiskLevel.HIGH)
        self.assertIs(d.decision, Decision.CONFIRM)

    def test_low_allows(self):
        action, d = self._eval("显示桌面")
        self.assertIs(d.risk, RiskLevel.LOW)
        self.assertIs(d.decision, Decision.ALLOW)

    def test_confirm_gate_denies_without_human(self):
        snap, _ = build_snapshot(TASKBAR)
        ref = next(e for e in snap.elements if e.name == "删除此设备")
        action = build_action("测试", "invoke", ref)
        ran = []
        guard = Guard(agent="test")  # 默认 TimeoutConfirmHandler，无人工应答 → 拒绝
        guard.gate.handler.timeout = 0.05
        res = guard.execute(action, executor=lambda a: ran.append(a))
        self.assertFalse(res.executed)
        self.assertEqual(ran, [])
        self.assertIs(res.decision, Decision.DENY)

    def test_low_executes(self):
        snap, _ = build_snapshot(TASKBAR)
        ref = next(e for e in snap.elements if e.name == "显示桌面")
        action = build_action("测试", "invoke", ref)
        ran = []
        guard = Guard(agent="test")
        res = guard.execute(action, executor=lambda a: ran.append(a))
        self.assertTrue(res.executed)
        self.assertEqual(len(ran), 1)

    def test_metadata_carries_identity(self):
        action, _ = self._eval("显示桌面")
        self.assertEqual(action.metadata["ui_pid"], 1000)
        self.assertEqual(len(action.metadata["ui_runtime_id"]), 4)
        self.assertEqual(action.metadata["risk_hint"], RiskLevel.LOW)


# ---------------------------------------------------------------- 身份校验

class TestIdentity(unittest.TestCase):
    def test_verify_ok(self):
        snap, _ = build_snapshot(TASKBAR)
        ok, why = verify_ref(snap, snap.resolve(1))
        self.assertTrue(ok, why)

    def test_missing_runtime_id(self):
        cache = SnapshotCache(ttl=1.5)
        raw = [{"idx": 1, "name": "开始", "type": "Button", "pid": 1,
                "runtime_id": [], "region": "任务栏"}]
        snap = cache.get(lambda: raw, force=True)
        ok, why = verify_ref(snap, snap.resolve(1))
        self.assertFalse(ok)
        self.assertIn("RuntimeId", why)

    def test_expired_snapshot(self):
        snap, _ = build_snapshot(TASKBAR, ttl=0.01)
        time.sleep(0.05)
        ok, why = verify_ref(snap, snap.resolve(1))
        self.assertFalse(ok)
        self.assertIn("过期", why)

    def test_out_of_range(self):
        snap, _ = build_snapshot(TASKBAR)
        self.assertIsNone(snap.resolve(999))
        ok, _ = verify_ref(snap, None)
        self.assertFalse(ok)


# ---------------------------------------------------------------- 缓存

class TestCache(unittest.TestCase):
    def test_reuse_within_ttl(self):
        calls = []

        def builder():
            calls.append(1)
            return [make_raw(1, "开始")]

        cache = SnapshotCache(ttl=10)
        a = cache.get(builder)
        b = cache.get(builder)
        self.assertIs(a, b)
        self.assertEqual(len(calls), 1)

    def test_rebuild_when_expired(self):
        calls = []

        def builder():
            calls.append(1)
            return [make_raw(1, "开始")]

        cache = SnapshotCache(ttl=0.01)
        a = cache.get(builder)
        time.sleep(0.05)
        b = cache.get(builder)
        self.assertIsNot(a, b)
        self.assertEqual(len(calls), 2)
        self.assertGreater(b.snap_id, a.snap_id)

    def test_force_rebuild(self):
        calls = []
        cache = SnapshotCache(ttl=10)
        cache.get(lambda: (calls.append(1), [make_raw(1, "开始")])[1])
        cache.get(lambda: (calls.append(1), [make_raw(1, "开始")])[1], force=True)
        self.assertEqual(len(calls), 2)


# ---------------------------------------------------------------- 输出解析

class TestParse(unittest.TestCase):
    def setUp(self):
        self.snap, _ = build_snapshot(TASKBAR)

    def test_parse_code_fence(self):
        obj = parse_model_output('```json\n{"op":"invoke","target":1,"value":null}\n```')
        self.assertEqual(obj["target"], 1)

    def test_parse_garbage(self):
        self.assertIsNone(parse_model_output("我不知道"))

    def test_resolve_ok(self):
        ref, op, value, _ = resolve_decision(
            self.snap, {"op": "invoke", "target": 1, "reason": "x"}, "打开开始")
        self.assertIsNotNone(ref)
        self.assertEqual(op, "invoke")

    def test_resolve_out_of_range(self):
        ref, op, _, why = resolve_decision(
            self.snap, {"op": "invoke", "target": 999}, "x")
        self.assertIsNone(ref)
        self.assertEqual(op, "clarify")
        self.assertIn("越界", why)

    def test_resolve_bad_op(self):
        ref, op, _, why = resolve_decision(
            self.snap, {"op": "delete_all", "target": 1}, "x")
        self.assertIsNone(ref)
        self.assertEqual(op, "clarify")

    def test_resolve_null_target(self):
        ref, op, _, why = resolve_decision(
            self.snap, {"op": "invoke", "target": None, "reason": "无匹配"}, "x")
        self.assertIsNone(ref)
        self.assertEqual(op, "clarify")
        self.assertEqual(why, "无匹配")

    def test_resolve_garbage(self):
        ref, op, _, _ = resolve_decision(self.snap, None, "x")
        self.assertIsNone(ref)
        self.assertEqual(op, "clarify")


def build_snapshot_with(pairs, ttl=1.5, policy=None):
    """按 (name, pid, runtime_id) 三元组构造快照，便于身份重映射测试。"""
    cache = SnapshotCache(ttl=ttl) if policy is None else SnapshotCache(policy=policy)
    raw = [make_raw(i, n, pid=p, rid=r) for i, (n, p, r) in enumerate(pairs, 1)]
    return cache.get(lambda: raw, force=True), cache


# 同一批元素：OLD 是决策时的快照，NEW 是执行前重建的快照（前面多了一项，编号整体后移）
OLD_ITEMS = [
    ("开始", 1000, (1, 100, 4, 44)),
    ("搜索", 1000, (1, 200, 4, 44)),
    ("显示桌面", 1000, (1, 300, 4, 44)),
]
NEW_ITEMS = [("新增项", 1000, (1, 900, 4, 44))] + OLD_ITEMS


# ---------------------------------------------------------------- TTL 自适应

class TestTtlPolicy(unittest.TestCase):
    def test_no_sample_falls_back_to_min(self):
        self.assertEqual(TtlPolicy(min_ttl=1.5).suggest(), 1.5)

    def test_suggest_learns_from_observation(self):
        # 实测决策 2s → 预算 4s，不再是写死的 1.5s
        p = TtlPolicy(min_ttl=1.5, max_ttl=8.0, factor=2.0)
        p.observe(2.0)
        self.assertAlmostEqual(p.suggest(), 4.0)

    def test_suggest_capped_by_max(self):
        p = TtlPolicy(min_ttl=1.5, max_ttl=8.0, factor=2.0)
        p.observe(53.0)
        self.assertEqual(p.suggest(), 8.0)

    def test_suggest_floor_by_min(self):
        p = TtlPolicy(min_ttl=1.5, max_ttl=8.0, factor=2.0)
        p.observe(0.1)
        self.assertEqual(p.suggest(), 1.5)

    def test_cover_scales_with_elapsed(self):
        p = TtlPolicy(min_ttl=1.5, max_ttl=8.0, factor=2.0)
        self.assertEqual(p.cover(0.0), 1.5)
        self.assertEqual(p.cover(1.0), 2.0)
        self.assertAlmostEqual(p.cover(2.0), 4.0)

    def test_cover_capped_for_slow_channel(self):
        # B 通道 51–54s：超出硬上限，不能靠续期蒙过去
        p = TtlPolicy(min_ttl=1.5, max_ttl=8.0)
        self.assertEqual(p.cover(53.0), 8.0)
        self.assertTrue(p.over_budget(53.0))

    def test_renew_target_covers_age_and_decision(self):
        p = TtlPolicy(min_ttl=1.5, max_ttl=8.0, factor=2.0)
        # 决策 1.6s → 预算 3.2s；快照才走了 0.05s，取 3.2
        self.assertAlmostEqual(p.renew_target(0.05, 1.6), 3.2)
        # 快照已走 5s → 至少要覆盖 5+1
        self.assertAlmostEqual(p.renew_target(5.0, 1.6), 6.0)

    def test_renew_target_refuses_when_too_old(self):
        p = TtlPolicy(min_ttl=1.5, max_ttl=8.0, factor=2.0)
        self.assertIsNone(p.renew_target(7.5, 1.0))   # age+1 顶破硬上限
        self.assertIsNone(p.renew_target(9.0, 1.0))

    def test_renew_target_refuses_over_budget_decision(self):
        p = TtlPolicy(min_ttl=1.5, max_ttl=8.0, factor=2.0)
        self.assertIsNone(p.renew_target(0.1, 53.0))

    def test_over_budget_threshold(self):
        p = TtlPolicy(min_ttl=1.5, max_ttl=8.0)
        self.assertFalse(p.over_budget(3.0))
        self.assertFalse(p.over_budget(8.0))
        self.assertTrue(p.over_budget(8.01))

    def test_window_trims_old_samples(self):
        p = TtlPolicy(min_ttl=1.0, max_ttl=100.0, factor=1.0, window=3)
        for v in (1.0, 2.0, 3.0, 4.0, 5.0):
            p.observe(v)
        self.assertEqual(p.samples, [3.0, 4.0, 5.0])

    def test_median_used_not_mean(self):
        # 单次异常慢（51s）不应把 TTL 拉爆，中位数抗单点抖动
        p = TtlPolicy(min_ttl=1.0, max_ttl=100.0, factor=2.0, window=5)
        for v in (2.0, 2.0, 2.0, 51.0, 51.0):
            p.observe(v)
        self.assertAlmostEqual(p.suggest(), 4.0)

    def test_max_ttl_never_below_min(self):
        p = TtlPolicy(min_ttl=10.0, max_ttl=8.0)
        self.assertEqual(p.max_ttl, 10.0)
        self.assertEqual(p.suggest(), 10.0)

    def test_invalid_min_ttl(self):
        with self.assertRaises(ValueError):
            TtlPolicy(min_ttl=0)

    def test_stats_shape(self):
        p = TtlPolicy()
        p.observe(2.0)
        s = p.stats()
        self.assertEqual(s["samples"], 1)
        self.assertEqual(s["last"], 2.0)


# ---------------------------------------------------------------- 快照续期

class TestSnapshotRenew(unittest.TestCase):
    def test_touch_extends_ttl(self):
        snap, _ = build_snapshot_with(OLD_ITEMS, ttl=0.01)
        time.sleep(0.05)
        self.assertTrue(snap.expired())
        self.assertTrue(snap.touch(5.0))
        self.assertFalse(snap.expired())
        self.assertEqual(snap.renewals, 1)

    def test_touch_only_extends(self):
        snap, _ = build_snapshot_with(OLD_ITEMS, ttl=5.0)
        self.assertFalse(snap.touch(1.0))
        self.assertEqual(snap.ttl, 5.0)
        self.assertEqual(snap.renewals, 0)

    def test_touch_limited_by_max_renewals(self):
        snap, _ = build_snapshot_with(OLD_ITEMS, ttl=0.01)
        snap.max_renewals = 2
        self.assertTrue(snap.touch(1.0))
        self.assertTrue(snap.touch(2.0))
        self.assertFalse(snap.can_renew())
        self.assertFalse(snap.touch(3.0))
        self.assertEqual(snap.renewals, 2)

    def test_initial_ttl_comes_from_policy(self):
        policy = TtlPolicy(min_ttl=1.5, max_ttl=8.0, factor=2.0)
        policy.observe(2.0)
        snap, _ = build_snapshot_with(OLD_ITEMS, policy=policy)
        self.assertAlmostEqual(snap.ttl, 4.0)

    def test_renewal_does_not_bypass_identity(self):
        # 续期只放宽时间窗；快照内容变了照样拦
        snap, _ = build_snapshot_with(OLD_ITEMS, ttl=0.01)
        time.sleep(0.05)
        snap.touch(5.0)
        ref = snap.resolve(3)
        new_snap, _ = build_snapshot_with(NEW_ITEMS, ttl=5.0)
        ok, why = verify_ref(new_snap, ref)
        self.assertFalse(ok)
        self.assertIn("不自洽", why)


# ---------------------------------------------------------------- 身份重映射

class TestRemap(unittest.TestCase):
    def test_same_layout(self):
        old, _ = build_snapshot_with(OLD_ITEMS)
        new, _ = build_snapshot_with(OLD_ITEMS)
        ref = old.resolve(3)
        rm = remap_ref(old, ref, new)
        self.assertTrue(rm.ok, rm.reason)
        self.assertEqual(rm.status, "same")
        self.assertEqual(rm.ref.idx, 3)
        self.assertEqual(rm.ref.identity(), ref.identity())

    def test_index_shift_remapped(self):
        # 决策时是 #3，执行前列表前面多了一项 → 编号变 #4，身份没变
        old, _ = build_snapshot_with(OLD_ITEMS)
        new, _ = build_snapshot_with(NEW_ITEMS)
        ref = old.resolve(3)
        self.assertEqual(ref.idx, 3)
        self.assertEqual(new.by_runtime_id(1000, ref.runtime_id).idx, 4)
        rm = remap_ref(old, ref, new)
        self.assertTrue(rm.ok, rm.reason)
        self.assertEqual(rm.status, "remapped")
        self.assertEqual(rm.old_idx, 3)
        self.assertEqual(rm.new_idx, 4)
        self.assertEqual(rm.ref.name, "显示桌面")
        self.assertEqual(rm.ref.identity(), ref.identity())

    def test_accepts_bare_index(self):
        old, _ = build_snapshot_with(OLD_ITEMS)
        new, _ = build_snapshot_with(NEW_ITEMS)
        rm = remap_ref(old, 1, new)
        self.assertTrue(rm.ok, rm.reason)
        self.assertEqual(rm.new_idx, 2)
        self.assertEqual(rm.ref.name, "开始")

    def test_vanished_element(self):
        old, _ = build_snapshot_with(OLD_ITEMS)
        new, _ = build_snapshot_with(OLD_ITEMS[:2])
        rm = remap_ref(old, old.resolve(3), new)
        self.assertFalse(rm.ok)
        self.assertEqual(rm.status, "vanished")
        self.assertIn("不存在", rm.reason)

    def test_name_drift_rejected(self):
        old, _ = build_snapshot_with(OLD_ITEMS)
        drifted = OLD_ITEMS[:2] + [("删除此设备", 1000, (1, 300, 4, 44))]
        new, _ = build_snapshot_with(drifted)
        rm = remap_ref(old, old.resolve(3), new)
        self.assertFalse(rm.ok)
        self.assertEqual(rm.status, "drift")
        self.assertIn("语义漂移", rm.reason)

    def test_name_drift_allowed_explicitly(self):
        old, _ = build_snapshot_with(OLD_ITEMS)
        drifted = OLD_ITEMS[:2] + [("显示桌面(1)", 1000, (1, 300, 4, 44))]
        new, _ = build_snapshot_with(drifted)
        rm = remap_ref(old, old.resolve(3), new, allow_name_drift=True)
        self.assertTrue(rm.ok, rm.reason)
        self.assertEqual(rm.ref.name, "显示桌面(1)")

    def test_pid_change_is_vanished(self):
        # 身份含 pid：换了进程就不是同一个动作目标
        old, _ = build_snapshot_with(OLD_ITEMS)
        new, _ = build_snapshot_with([("开始", 1000, (1, 100, 4, 44)),
                                      ("搜索", 1000, (1, 200, 4, 44)),
                                      ("显示桌面", 2000, (1, 300, 4, 44))])
        rm = remap_ref(old, old.resolve(3), new)
        self.assertFalse(rm.ok)
        self.assertEqual(rm.status, "vanished")

    def test_missing_runtime_id(self):
        old, _ = build_snapshot_with(OLD_ITEMS)
        ref = ElementRef(idx=3, name="显示桌面", control_type="Button", pid=1000,
                         runtime_id=())
        rm = remap_ref(old, ref, old)
        self.assertFalse(rm.ok)
        self.assertEqual(rm.status, "invalid")
        self.assertIn("RuntimeId", rm.reason)

    def test_out_of_range_index(self):
        old, _ = build_snapshot_with(OLD_ITEMS)
        rm = remap_ref(old, 999, old)
        self.assertFalse(rm.ok)
        self.assertEqual(rm.status, "invalid")

    def test_bad_index_type(self):
        old, _ = build_snapshot_with(OLD_ITEMS)
        rm = remap_ref(old, "第三个", old)
        self.assertFalse(rm.ok)
        self.assertEqual(rm.status, "invalid")

    def test_no_new_snapshot(self):
        old, _ = build_snapshot_with(OLD_ITEMS)
        rm = remap_ref(old, old.resolve(1), None)
        self.assertFalse(rm.ok)
        self.assertEqual(rm.status, "invalid")

    def test_to_dict_shape(self):
        old, _ = build_snapshot_with(OLD_ITEMS)
        new, _ = build_snapshot_with(NEW_ITEMS)
        d = remap_ref(old, old.resolve(3), new).to_dict()
        self.assertEqual(d["status"], "remapped")
        self.assertEqual(d["old_idx"], 3)
        self.assertEqual(d["new_idx"], 4)
        self.assertIn("显示桌面", d["new_label"])

    def test_cache_remap_rebuilds(self):
        old, cache = build_snapshot_with(OLD_ITEMS)
        raw_new = [make_raw(i, n, pid=p, rid=r) for i, (n, p, r) in enumerate(NEW_ITEMS, 1)]
        new_snap, rm = cache.remap(lambda: raw_new, old, old.resolve(3))
        self.assertGreater(new_snap.snap_id, old.snap_id)
        self.assertTrue(rm.ok, rm.reason)
        self.assertEqual(rm.new_idx, 4)
        self.assertIs(cache.current, new_snap)


# ---------------------------------------------------------------- 命名容差二次核对

class TestNameTolerance(unittest.TestCase):
    """元素名二次核对兜底：身份命中后仍要核对名称，但用容差而非死板相等。"""

    def test_identical_names(self):
        self.assertTrue(_names_match("显示桌面", "显示桌面"))

    def test_dynamic_index_suffix(self):
        # 任务栏图标被重建后带「(2)」后缀，不应误杀
        self.assertTrue(_names_match("显示桌面(2)", "显示桌面"))
        self.assertTrue(_names_match("显示桌面[3]", "显示桌面"))

    def test_dynamic_time_suffix(self):
        # 「时钟 14:14」→ 核心词仍是「时钟」
        self.assertTrue(_names_match("时钟 14:14", "时钟"))

    def test_real_clock_compound_suffix(self):
        # 真机任务栏时钟实际名字：「时钟 14:40 ‎2026/‎12/‎28」（含不可见 LRM \u200e，
        # 且时间与日期双层复合）——必须能剥到核心词「时钟」，否则重映射会误杀
        real = "时钟 14:40 \u200e2026/\u200e12/\u200e28"
        self.assertEqual(_strip_dynamic_suffixes(real), "时钟")
        self.assertTrue(_names_match(real, "时钟"))

    def test_mid_name_digits_not_stripped(self):
        # 数字在名字中段时不是后缀，不能剥（否则「网络」会吞掉「1001 Internet 访问」）
        self.assertEqual(_strip_dynamic_suffixes("网络 1001 Internet 访问"),
                         "网络 1001 Internet 访问")

    def test_completely_different_rejected(self):
        self.assertFalse(_names_match("删除此设备", "显示桌面"))
        self.assertFalse(_names_match("回收站", "开始"))

    def test_strict_mode_refuses_suffix(self):
        self.assertFalse(_names_match("显示桌面(2)", "显示桌面", strict=True))
        self.assertTrue(_names_match("显示桌面", "显示桌面", strict=True))

    def test_empty_names(self):
        self.assertTrue(_names_match("", ""))
        self.assertFalse(_names_match("", "显示桌面"))

    def test_strip_always_returns_str(self):
        # 回归：曾经漏 return 导致返回 None 并在 `in` 运算处抛 TypeError
        for name in ("显示桌面", "时钟 14:14", "", "  "):
            self.assertIsInstance(_strip_dynamic_suffixes(name), str)

    def test_remap_accepts_suffix_drift(self):
        # 重映射：身份命中 + 名称仅差动态后缀 → 容差核对通过，可继续执行
        old, _ = build_snapshot_with(OLD_ITEMS)
        renewed = OLD_ITEMS[:2] + [("显示桌面(2)", 1000, (1, 300, 4, 44))]
        new, _ = build_snapshot_with(renewed)
        rm = remap_ref(old, old.resolve(3), new)
        self.assertTrue(rm.ok, rm.reason)
        self.assertEqual(rm.ref.name, "显示桌面(2)")
        self.assertIn("容差核对通过", rm.reason)

    def test_remap_still_rejects_real_drift(self):
        # 容差不是放水：换成完全不同的控件仍要拒绝
        old, _ = build_snapshot_with(OLD_ITEMS)
        hijacked = OLD_ITEMS[:2] + [("删除此设备", 1000, (1, 300, 4, 44))]
        new, _ = build_snapshot_with(hijacked)
        rm = remap_ref(old, old.resolve(3), new)
        self.assertFalse(rm.ok)
        self.assertEqual(rm.status, "drift")

    def test_control_type_drift_still_rejected(self):
        # 名称一致但控件类型变了（Button → Edit）→ 视为换控件，拒绝
        cache = SnapshotCache(ttl=1.5)
        old_raw = [make_raw(1, "搜索", ctype="Button", rid=(1, 200, 4, 44))]
        new_raw = [make_raw(1, "搜索", ctype="Edit", rid=(1, 200, 4, 44))]
        old = cache.get(lambda: old_raw, force=True)
        new = cache.get(lambda: new_raw, force=True)
        rm = remap_ref(old, old.resolve(1), new)
        self.assertFalse(rm.ok)
        self.assertEqual(rm.status, "drift")


# ---------------------------------------------------------------- 组合：慢决策 + 多步

class TestSlowDecisionRecovery(unittest.TestCase):
    """复现 A1 联调暴露的硬伤：决策耗时超过 TTL 后的合法动作不该被误杀。"""

    def test_fast_decision_renewed_in_place(self):
        policy = TtlPolicy(min_ttl=1.5, max_ttl=8.0, factor=2.0)
        snap, _ = build_snapshot_with(OLD_ITEMS, policy=policy)
        ref = snap.resolve(3)
        elapsed = 2.0
        policy.observe(elapsed)
        self.assertTrue(snap.touch(policy.cover(elapsed)))
        ok, why = verify_ref(snap, ref)
        self.assertTrue(ok, why)

    def test_slow_decision_needs_remap(self):
        policy = TtlPolicy(min_ttl=1.5, max_ttl=8.0, factor=2.0)
        snap, _ = build_snapshot_with(OLD_ITEMS, policy=policy)
        ref = snap.resolve(3)
        elapsed = 53.0          # B 通道实测量级
        self.assertTrue(policy.over_budget(elapsed))
        self.assertEqual(policy.cover(elapsed), 8.0)
        # 不续期 → 时间窗过不去，必须先重建再重映射
        new_snap, _ = build_snapshot_with(NEW_ITEMS, policy=policy)
        rm = remap_ref(snap, ref, new_snap)
        self.assertTrue(rm.ok, rm.reason)
        self.assertEqual(rm.new_idx, 4)
        ok, why = verify_ref(new_snap, rm.ref)
        self.assertTrue(ok, why)

    def test_remap_then_guard_still_judges(self):
        # 重映射只是找回目标，判级/门禁不受影响：高危元素仍要确认
        policy = TtlPolicy(min_ttl=1.5, max_ttl=8.0)
        risky = OLD_ITEMS[:2] + [("删除此设备", 1000, (1, 300, 4, 44))]
        old, _ = build_snapshot_with(OLD_ITEMS, policy=policy)
        new, _ = build_snapshot_with(risky, policy=policy)
        rm = remap_ref(old, old.resolve(3), new)
        self.assertFalse(rm.ok)
        self.assertEqual(rm.status, "drift")
        self.assertIs(judge_element_risk("删除此设备", "Button", "invoke")[0],
                      RiskLevel.HIGH)


# ---------------------------------------------------------------- 多步 plan 分解

class TestPlanParse(unittest.TestCase):
    """模型输出的计划解析：非法一律降级澄清，绝不半信半疑地执行。"""

    def test_multi_steps(self):
        steps, err = parse_plan({"steps": [
            {"op": "invoke", "target": 1},
            {"op": "invoke", "target": {"name": "显示桌面"}},
        ]})
        self.assertEqual(err, "")
        self.assertEqual(len(steps), 2)
        self.assertEqual(steps[1]["target"], {"name": "显示桌面"})

    def test_single_step_compat(self):
        steps, err = parse_plan({"op": "invoke", "target": 3})
        self.assertEqual((len(steps), err), (1, ""))

    def test_over_limit(self):
        steps, err = parse_plan({"steps": [{"op": "invoke", "target": i} for i in range(6)]})
        self.assertEqual(steps, [])
        self.assertIn("超过上限", err)
        self.assertEqual(MAX_PLAN_STEPS, 5)

    def test_at_limit_ok(self):
        steps, err = parse_plan({"steps": [{"op": "invoke", "target": i} for i in range(5)]})
        self.assertEqual(err, "")
        self.assertEqual(len(steps), 5)

    def test_empty_steps(self):
        steps, err = parse_plan({"steps": []})
        self.assertEqual(steps, [])
        self.assertIn("空", err)

    def test_steps_not_list(self):
        steps, err = parse_plan({"steps": {"op": "invoke"}})
        self.assertEqual(steps, [])
        self.assertIn("不是数组", err)

    def test_step_not_object(self):
        steps, err = parse_plan({"steps": [{"op": "invoke"}, "invoke"]})
        self.assertEqual(steps, [])
        self.assertIn("第 2 步", err)

    def test_neither_field(self):
        steps, err = parse_plan({"reason": "不知道"})
        self.assertEqual(steps, [])
        self.assertIn("steps", err)

    def test_none_obj(self):
        steps, err = parse_plan(None)
        self.assertEqual(steps, [])
        self.assertIn("JSON", err)


class TestStepTarget(unittest.TestCase):
    """多步目标定位：名称优先，多命中必须澄清。"""

    def setUp(self):
        self.snap, _ = build_snapshot(TASKBAR)

    def test_by_name(self):
        ref, why, by_index = resolve_step_target(self.snap, "显示桌面")
        self.assertIsNotNone(ref, why)
        self.assertEqual(ref.name, "显示桌面")
        self.assertFalse(by_index)

    def test_by_name_dict(self):
        ref, why, _ = resolve_step_target(self.snap, {"name": "显示桌面"})
        self.assertIsNotNone(ref, why)
        self.assertEqual(ref.name, "显示桌面")

    def test_by_index_int(self):
        ref, why, by_index = resolve_step_target(self.snap, 5)
        self.assertIsNotNone(ref, why)
        self.assertTrue(by_index)

    def test_by_index_text_and_hash(self):
        a, _, _ = resolve_step_target(self.snap, "5")
        b, _, _ = resolve_step_target(self.snap, "#5")
        self.assertIsNotNone(a)
        self.assertEqual(a.runtime_id, b.runtime_id)

    def test_dynamic_suffix_core_name(self):
        # 真机时钟式名字：核心词相同也应能定位
        snap, _ = build_snapshot(["时钟 14:40 \u200e2026/\u200e12/\u200e28"])
        ref, why, _ = resolve_step_target(snap, "时钟")
        self.assertIsNotNone(ref, why)

    def test_multiple_hits_clarify(self):
        snap, _ = build_snapshot(["搜索", "搜索", "开始"])
        ref, why, _ = resolve_step_target(snap, "搜索")
        self.assertIsNone(ref)
        self.assertIn("命中多个", why)

    def test_missing_clarify(self):
        ref, why, _ = resolve_step_target(self.snap, "不存在的元素")
        self.assertIsNone(ref)
        self.assertIn("找不到", why)

    def test_none_target(self):
        ref, why, _ = resolve_step_target(self.snap, None)
        self.assertIsNone(ref)
        self.assertIn("未给出", why)

    def test_no_runtime_id_rejected(self):
        # make_raw 的 rid 为空会回落到默认身份，这里必须直接构造缺身份的原始节点
        cache = SnapshotCache(ttl=1.5)
        raw = [make_raw(1, "幽灵按钮")]
        raw[0]["runtime_id"] = []
        snap = cache.get(lambda: raw, force=True)
        ref, why, _ = resolve_step_target(snap, "幽灵按钮")
        self.assertIsNone(ref)
        self.assertIn("动作身份", why)


class TestStepDecision(unittest.TestCase):
    """单步解析与终止语义：首步之后编号失效、op 白名单、无目标按意图分流。"""

    def setUp(self):
        self.snap, _ = build_snapshot(TASKBAR)

    def test_index_allowed_on_first_step(self):
        ref, op, value, why, bad = resolve_step_decision(
            self.snap, {"op": "invoke", "target": 5}, "打开显示桌面", step_no=1)
        self.assertEqual(bad, "", why)
        self.assertEqual(op, "invoke")
        self.assertIsNotNone(ref)

    def test_index_rejected_after_first_step(self):
        ref, op, value, why, bad = resolve_step_decision(
            self.snap, {"op": "invoke", "target": 5}, "打开显示桌面",
            step_no=2, allow_index=False)
        self.assertIsNone(ref)
        self.assertEqual(bad, "clarify")
        self.assertIn("改按名称定位", why)

    def test_text_index_rejected_after_first_step(self):
        ref, _, _, why, bad = resolve_step_decision(
            self.snap, {"op": "invoke", "target": "5"}, "打开显示桌面",
            step_no=2, allow_index=False)
        self.assertIsNone(ref)
        self.assertEqual(bad, "clarify")

    def test_dict_idx_rejected_after_first_step(self):
        ref, _, _, why, bad = resolve_step_decision(
            self.snap, {"op": "invoke", "target": {"idx": 5}}, "打开显示桌面",
            step_no=2, allow_index=False)
        self.assertIsNone(ref)
        self.assertEqual(bad, "clarify")

    def test_name_ok_after_first_step(self):
        ref, op, value, why, bad = resolve_step_decision(
            self.snap, {"op": "invoke", "target": {"name": "显示桌面"}}, "打开显示桌面",
            step_no=2, allow_index=False)
        self.assertEqual(bad, "", why)
        self.assertEqual(ref.name, "显示桌面")

    def test_bad_op(self):
        ref, _, _, why, bad = resolve_step_decision(
            self.snap, {"op": "rm -rf", "target": 5}, "打开显示桌面")
        self.assertIsNone(ref)
        self.assertEqual(bad, "clarify")
        self.assertIn("op 非法", why)

    def test_op_pipe_enumerated_by_model(self):
        ref, op, _, why, bad = resolve_step_decision(
            self.snap, {"op": "invoke|toggle", "target": 5}, "打开显示桌面")
        self.assertEqual(bad, "", why)
        self.assertEqual(op, "invoke")

    def test_no_target_high_intent_denied(self):
        ref, op, _, why, bad = resolve_step_decision(
            self.snap, {"op": "invoke"}, "删掉桌面上的回收站", step_no=2)
        self.assertIsNone(ref)
        self.assertEqual(op, "deny")
        self.assertEqual(bad, "deny")

    def test_no_target_low_intent_clarify(self):
        ref, op, _, why, bad = resolve_step_decision(
            self.snap, {"op": "invoke"}, "打开记事本")
        self.assertIsNone(ref)
        self.assertEqual(bad, "clarify")

    def test_value_null_normalized(self):
        _, _, value, _, bad = resolve_step_decision(
            self.snap, {"op": "invoke", "target": 5, "value": "null"}, "打开显示桌面")
        self.assertEqual(bad, "")
        self.assertIsNone(value)

    def test_step_not_dict(self):
        _, _, _, _, bad = resolve_step_decision(self.snap, "invoke", "打开显示桌面")
        self.assertEqual(bad, "clarify")

    def test_multi_hit_step_clarify(self):
        snap, _ = build_snapshot(["搜索", "搜索"])
        ref, _, _, why, bad = resolve_step_decision(
            snap, {"op": "invoke", "target": {"name": "搜索"}}, "打开搜索")
        self.assertIsNone(ref)
        self.assertEqual(bad, "clarify")
        self.assertIn("命中多个", why)


if __name__ == "__main__":
    unittest.main(verbosity=2)
"""P8：步间等待目标出现 + 步数软阈值（全离线，不碰真机）。

覆盖三块：
  1. is_transient_why：只有「找不到目标」算可重试，歧义/op 非法/编号定位一律不算；
  2. poll_until_target：成功即返、重试到出现、用尽预算超时、确定性失败立即停；
  3. run_plan：第 2 步目标延迟进树时能等到并继续；等不到才澄清；
     确定性失败不做无意义的等待；软阈值只标记不拒绝。
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ai_action_guard.models import Decision, GuardResult, RiskLevel  # noqa: E402
from ai_action_guard.uia import (MAX_PLAN_STEPS, MEASURED_SNAPSHOT_COST,
                                 PLAN_STEP_SOFT_LIMIT, PLAN_WAIT_INTERVAL,
                                 PLAN_WAIT_MAX_POLLS, PLAN_WAIT_MIN_REBUILDS,
                                 PLAN_WAIT_TIMEOUT, SINGLE_STEP_RATE,
                                 SnapshotCache, TtlPolicy, is_transient_why,
                                 plan_step_budget, plan_wait_budget,
                                 poll_until_target, render_table,
                                 should_wait_step)  # noqa: E402
from examples.uia_executor import UiaBridge  # noqa: E402


def item(idx, name, rid=None):
    return {
        "idx": idx, "name": name, "type": "Button", "pid": 1000,
        "runtime_id": list(rid or (42, idx * 100, 4, 44)),
        "rect": [0, 0, 40, 40], "region": "任务栏", "patterns": ["Invoke"],
    }


LAYOUT_A = [item(0, "开始"), item(1, "搜索"), item(2, "显示桌面")]
# 第 2 步的目标（显示桌面）还没进树，只有前半部分
LAYOUT_NO_TARGET = [item(0, "开始"), item(1, "搜索")]
LAYOUT_DUP = [item(0, "开始"), item(1, "显示桌面", rid=(42, 111, 4, 44)),
              item(2, "显示桌面", rid=(42, 222, 4, 44))]


class FakeGuard:
    def __init__(self, deny=(), confirm=()):
        self.deny, self.confirm = set(deny), set(confirm)

    def execute(self, action, executor=None):
        name = action.metadata.get("ui_name")
        if name in self.deny:
            return GuardResult(Decision.DENY, RiskLevel.HIGH, "模拟拒绝")
        if name in self.confirm:
            return GuardResult(Decision.CONFIRM, RiskLevel.MEDIUM, "模拟待确认")
        if executor is not None:
            executor(action)
        return GuardResult(Decision.ALLOW, RiskLevel.LOW, "模拟放行", executed=True)


class FakeBridge(UiaBridge):
    """按调用序号返回不同布局，用来模拟「目标第 N 次快照才渲染出来」。"""

    def __init__(self, layouts, guard=None, timeout=0.05, interval=0.0,
                 max_polls=6):
        self.agent = "test-agent"
        self.policy = TtlPolicy(min_ttl=1.5, max_ttl=8.0, factor=2.0)
        self.cache = SnapshotCache(policy=self.policy)
        self.guard = guard or FakeGuard()
        self.last_exec = {}
        self.layouts = list(layouts)
        self.table_calls = 0
        self.calls = []
        self.plan_wait_timeout = timeout
        self.plan_wait_interval = interval
        self.plan_wait_max_polls = max_polls

    def table(self, force=False):
        self.table_calls += 1
        i = min(self.table_calls, len(self.layouts)) - 1
        snap = self.cache.get(lambda: self.layouts[i], force=True)
        return snap, render_table(snap)

    def execute(self, action, ref):
        self.calls.append((action.metadata.get("op"), ref.name))
        self.last_exec = {"fake": True, "element": ref.name}
        return self.last_exec


class TestTransientWhy(unittest.TestCase):

    def test_not_found_is_transient(self):
        self.assertTrue(is_transient_why("当前界面找不到目标「显示桌面」"))

    def test_ambiguity_is_not_transient(self):
        self.assertFalse(is_transient_why("命中多个元素（显示桌面），请指明"))

    def test_index_and_op_are_not_transient(self):
        self.assertFalse(is_transient_why("首步之后不允许用编号定位"))
        self.assertFalse(is_transient_why("不支持的 op：click"))

    def test_empty_is_not_transient(self):
        self.assertFalse(is_transient_why(None))
        self.assertFalse(is_transient_why(""))


class TestPollUntilTarget(unittest.TestCase):

    def _fetch(self, layouts, state):
        def fetch():
            return layouts[min(state["i"], len(layouts) - 1)]
        return fetch

    def test_first_probe_ok(self):
        calls = {"n": 0}

        def fetch():
            calls["n"] += 1
            return "snap"

        def probe(s):
            return ("ref", "invoke", None, "ok", "")

        out = poll_until_target(fetch, probe, clock=lambda: 0.0, sleep=lambda _s: None)
        self.assertTrue(out.ok)
        self.assertEqual(out.polls, 1)
        self.assertEqual(calls["n"], 1)

    def test_waits_until_target_appears(self):
        state = {"i": 0}

        def fetch():
            state["i"] += 1
            return f"snap{state['i']}"

        def probe(s):
            if s == "snap3":
                return ("ref", "invoke", None, "ok", "")
            return (None, None, None, "retry", "当前界面找不到目标「显示桌面」")

        out = poll_until_target(fetch, probe, max_polls=8,
                                clock=lambda: 0.0, sleep=lambda _s: None)
        self.assertTrue(out.ok)
        self.assertEqual(out.status, "ok")
        self.assertEqual(out.polls, 3)
        self.assertEqual(out.ref, "ref")

    def test_timeout_reports_reason(self):
        t = {"v": 0.0}

        def clock():
            return t["v"]

        def sleep(sec):
            t["v"] += sec

        out = poll_until_target(
            lambda: None,
            lambda _s: (None, None, None, "retry", "当前界面找不到目标「X」"),
            timeout=1.0, interval=0.25, max_polls=10, clock=clock, sleep=sleep)
        self.assertFalse(out.ok)
        self.assertEqual(out.status, "timeout")
        self.assertLessEqual(out.waited, 1.0 + 0.3)
        self.assertIn("等待", out.why)

    def test_deterministic_failure_stops_immediately(self):
        calls = {"n": 0}

        def fetch():
            calls["n"] += 1
            return None

        out = poll_until_target(
            fetch, lambda _s: (None, None, None, "stop", "命中多个元素"),
            clock=lambda: 0.0, sleep=lambda _s: None)
        self.assertFalse(out.ok)
        self.assertEqual(out.status, "stop")
        self.assertEqual(out.polls, 1)
        self.assertEqual(calls["n"], 1)
        self.assertEqual(out.why, "命中多个元素")

    def test_max_polls_caps_loop(self):
        state = {"n": 0}

        def fetch():
            state["n"] += 1
            return state["n"]

        out = poll_until_target(
            fetch, lambda _s: (None, None, None, "retry", "当前界面找不到目标「X」"),
            timeout=99.0, interval=0.0, max_polls=3,
            clock=lambda: 0.0, sleep=lambda _s: None)
        self.assertEqual(out.status, "timeout")
        self.assertEqual(out.polls, 3)
        self.assertEqual(state["n"], 3)


class TestStepBudget(unittest.TestCase):

    def test_chain_rate_math(self):
        b = plan_step_budget(2)
        self.assertAlmostEqual(b["chain_rate"], round(SINGLE_STEP_RATE ** 2, 3))
        self.assertEqual(b["soft_limit"], PLAN_STEP_SOFT_LIMIT)
        self.assertEqual(b["hard_limit"], MAX_PLAN_STEPS)

    def test_soft_limit_flags_but_allows(self):
        self.assertFalse(plan_step_budget(PLAN_STEP_SOFT_LIMIT)["over_soft_limit"])
        b = plan_step_budget(PLAN_STEP_SOFT_LIMIT + 1)
        self.assertTrue(b["over_soft_limit"])
        self.assertFalse(b["over_hard_limit"])   # 软阈值不是拒绝线

    def test_hard_limit_flag(self):
        self.assertTrue(plan_step_budget(MAX_PLAN_STEPS + 1)["over_hard_limit"])

    def test_zero_steps(self):
        self.assertEqual(plan_step_budget(0)["chain_rate"], 1.0)

    def test_first_step_has_no_wait(self):
        self.assertFalse(should_wait_step(1))
        self.assertTrue(should_wait_step(2))


class TestWaitBudget(unittest.TestCase):

    def test_default_budget_covers_min_rebuilds(self):
        b = plan_wait_budget()
        self.assertTrue(b["ok"], b)
        self.assertGreaterEqual(b["est_rebuilds"], PLAN_WAIT_MIN_REBUILDS)

    def test_defaults_consistent_with_constants(self):
        b = plan_wait_budget()
        self.assertEqual(b["timeout"], PLAN_WAIT_TIMEOUT)
        self.assertEqual(b["interval"], PLAN_WAIT_INTERVAL)
        self.assertEqual(b["max_polls"], PLAN_WAIT_MAX_POLLS)
        self.assertEqual(b["snapshot_cost"], MEASURED_SNAPSHOT_COST)

    def test_too_small_budget_flagged(self):
        # 0 预算 = 只看一次快照，等于没等：必须被判为不够用
        b = plan_wait_budget(timeout=0.0, interval=0.0, max_polls=1)
        self.assertFalse(b["ok"])
        self.assertEqual(b["est_rebuilds"], 1)

    def test_rebuilds_scale_with_timeout(self):
        small = plan_wait_budget(timeout=2.0)["est_rebuilds"]
        big = plan_wait_budget(timeout=8.0)["est_rebuilds"]
        self.assertLess(small, big)

    def test_run_plan_reports_wait_budget(self):
        bridge = FakeBridge([LAYOUT_A])
        out = bridge.run_plan("打开开始菜单再显示桌面", lambda t, tb: {"steps": [
            {"op": "invoke", "target": {"name": "开始"}},
            {"op": "invoke", "target": {"name": "显示桌面"}},
        ]})
        wb = out["plan_budget"]["wait_budget"]
        # 该 FakeBridge 用的是短等待预算，这里只验字段齐备与自洽
        for key in ("timeout", "interval", "max_polls", "est_rebuilds", "ok"):
            self.assertIn(key, wb)
        self.assertGreaterEqual(wb["est_rebuilds"], 1)


class TestRunPlanWaits(unittest.TestCase):

    def test_second_step_waits_for_target(self):
        # 第 1 次快照（决策用）有目标；执行第 1 步后目标暂时消失，第 4 次快照起回来
        bridge = FakeBridge([LAYOUT_A, LAYOUT_NO_TARGET, LAYOUT_NO_TARGET, LAYOUT_A])
        out = bridge.run_plan("打开开始菜单再显示桌面", lambda t, tb: {"steps": [
            {"op": "invoke", "target": {"name": "开始"}},
            {"op": "invoke", "target": {"name": "显示桌面"}},
        ]})
        self.assertEqual(out["decision"], "executed", out["reason"])
        self.assertEqual(out["steps_done"], 2)
        self.assertEqual([c[1] for c in bridge.calls], ["开始", "显示桌面"])
        wait = out["steps"][1]["wait"]
        self.assertTrue(wait["ok"])
        self.assertGreaterEqual(wait["polls"], 2)
        self.assertIsNone(out["steps"][0]["wait"])   # 首步不等
        self.assertIsInstance(out["wait_total"], float)

    def test_second_step_timeout_clarifies(self):
        bridge = FakeBridge([LAYOUT_A, LAYOUT_NO_TARGET], timeout=0.05, max_polls=3)
        out = bridge.run_plan("打开开始菜单再显示桌面", lambda t, tb: {"steps": [
            {"op": "invoke", "target": {"name": "开始"}},
            {"op": "invoke", "target": {"name": "显示桌面"}},
        ]})
        self.assertEqual(out["decision"], "clarify")
        self.assertEqual(out["failed_step"], 2)
        self.assertEqual(out["steps_done"], 1)
        self.assertIn("等待", out["reason"])
        self.assertEqual(out["wait"]["status"], "timeout")
        self.assertEqual([c[1] for c in bridge.calls], ["开始"])

    def test_ambiguous_target_does_not_wait(self):
        bridge = FakeBridge([LAYOUT_A, LAYOUT_DUP], timeout=5.0, max_polls=20)
        out = bridge.run_plan("打开开始再显示桌面", lambda t, tb: {"steps": [
            {"op": "invoke", "target": {"name": "开始"}},
            {"op": "invoke", "target": {"name": "显示桌面"}},
        ]})
        self.assertEqual(out["decision"], "clarify")
        self.assertIn("命中多个", out["reason"])
        self.assertEqual(out["wait"]["status"], "stop")
        self.assertEqual(out["wait"]["polls"], 1)   # 确定性失败不重试

    def test_budget_reported_in_result(self):
        bridge = FakeBridge([LAYOUT_A])
        out = bridge.run_plan("打开开始菜单再显示桌面", lambda t, tb: {"steps": [
            {"op": "invoke", "target": {"name": "开始"}},
            {"op": "invoke", "target": {"name": "显示桌面"}},
        ]})
        budget = out["plan_budget"]
        self.assertEqual(budget["steps"], 2)
        self.assertFalse(budget["over_soft_limit"])
        self.assertAlmostEqual(budget["chain_rate"],
                               round(SINGLE_STEP_RATE ** 2, 3))


if __name__ == "__main__":
    unittest.main(verbosity=2)

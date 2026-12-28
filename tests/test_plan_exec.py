"""多步 plan 执行的终止语义测试（全离线，不碰真机）。

用假 bridge + 假 guard 覆盖 run_plan 的控制流，重点验证：
  - 成功链路的顺序与步数；
  - 任一步非 executed 立即终止，后续步骤一步都不执行；
  - 首步之后编号定位被拒（界面已变）；
  - 演练模式（allow_real=False）只走判定不调用执行器；
  - 超步数与高危意图整链拒绝。
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ai_action_guard import Guard  # noqa: E402
from ai_action_guard.models import Decision, GuardResult, RiskLevel  # noqa: E402
from ai_action_guard.uia import SnapshotCache, TtlPolicy, render_table  # noqa: E402
from examples.uia_executor import UiaBridge  # noqa: E402


def item(idx, name, rid=None):
    return {
        "idx": idx, "name": name, "type": "Button", "pid": 1000,
        "runtime_id": list(rid or (42, idx * 100, 4, 44)),
        "rect": [0, 0, 40, 40], "region": "任务栏", "patterns": ["Invoke"],
    }


LAYOUT_A = [item(0, "开始"), item(1, "搜索"), item(2, "显示桌面")]
# 执行过一步之后界面多了一项，编号整体后移（模拟真实漂移）
LAYOUT_B = [item(0, "新增项", rid=(42, 999, 4, 44))] + [
    item(1, "开始"), item(2, "搜索"), item(3, "显示桌面")]


class FakeGuard:
    """按元素名给出预设判定，用于验证链路终止而不是安全判级本身。"""

    def __init__(self, deny=(), confirm=()):
        self.deny = set(deny)
        self.confirm = set(confirm)
        self.seen = []

    def execute(self, action, executor=None):
        name = action.metadata.get("ui_name")
        self.seen.append(name)
        if name in self.deny:
            return GuardResult(Decision.DENY, RiskLevel.HIGH, "模拟拒绝")
        if name in self.confirm:
            return GuardResult(Decision.CONFIRM, RiskLevel.MEDIUM, "模拟待确认")
        if executor is not None:
            executor(action)
        return GuardResult(Decision.ALLOW, RiskLevel.LOW, "模拟放行", executed=True)


class FakeBridge(UiaBridge):
    """不初始化真机后端，只保留 run_plan 需要的属性。"""

    def __init__(self, layouts, guard=None):
        self.agent = "test-agent"
        self.policy = TtlPolicy(min_ttl=1.5, max_ttl=8.0, factor=2.0)
        self.cache = SnapshotCache(policy=self.policy)
        self.guard = guard or FakeGuard()
        self.last_exec = {}
        self.layouts = list(layouts)
        self.table_calls = 0
        self.calls = []

    def table(self, force=False):
        self.table_calls += 1
        # 第二次及以后返回漂移后的布局
        raw = self.layouts[0] if self.table_calls == 1 else self.layouts[-1]
        snap = self.cache.get(lambda: raw, force=True)
        return snap, render_table(snap)

    def execute(self, action, ref):
        self.calls.append((action.metadata.get("op"), ref.name))
        self.last_exec = {"fake": True, "element": ref.name}
        return self.last_exec


class TestPlanExec(unittest.TestCase):

    def test_two_steps_executed_in_order(self):
        bridge = FakeBridge([LAYOUT_A])
        out = bridge.run_plan("打开开始菜单再显示桌面", lambda t, tb: {"steps": [
            {"op": "invoke", "target": {"name": "开始"}},
            {"op": "invoke", "target": {"name": "显示桌面"}},
        ]})
        self.assertEqual(out["decision"], "executed", out["reason"])
        self.assertTrue(out["executed"])
        self.assertEqual(out["steps_done"], 2)
        self.assertIsNone(out["failed_step"])
        self.assertEqual([c[1] for c in bridge.calls], ["开始", "显示桌面"])

    def test_second_step_tolerates_layout_drift(self):
        # 第 2 步按名称重定位：界面多了一项也不影响
        bridge = FakeBridge([LAYOUT_A, LAYOUT_B])
        out = bridge.run_plan("先搜索再显示桌面", lambda t, tb: {"steps": [
            {"op": "invoke", "target": {"name": "搜索"}},
            {"op": "invoke", "target": {"name": "显示桌面"}},
        ]})
        self.assertEqual(out["decision"], "executed", out["reason"])
        self.assertEqual([c[1] for c in bridge.calls], ["搜索", "显示桌面"])

    def test_index_on_second_step_terminates_plan(self):
        bridge = FakeBridge([LAYOUT_A])
        out = bridge.run_plan("先搜索再显示桌面", lambda t, tb: {"steps": [
            {"op": "invoke", "target": 2},
            {"op": "invoke", "target": 3},
        ]})
        self.assertEqual(out["decision"], "clarify")
        self.assertEqual(out["failed_step"], 2)
        self.assertEqual(out["steps_done"], 1)
        self.assertEqual([c[1] for c in bridge.calls], ["搜索"])

    def test_first_step_index_allowed(self):
        bridge = FakeBridge([LAYOUT_A])
        # 编号是「表格里的序号」（从 1 开始，等于元素在快照中的位置）
        out = bridge.run_plan("打开搜索", lambda t, tb: {"op": "invoke", "target": 2})
        self.assertEqual(out["decision"], "executed", out["reason"])
        self.assertEqual(bridge.calls[0][1], "搜索")

    def test_deny_on_second_step_stops_later_steps(self):
        bridge = FakeBridge([LAYOUT_A], guard=FakeGuard(deny={"搜索"}))
        out = bridge.run_plan("先开始再搜索再显示桌面", lambda t, tb: {"steps": [
            {"op": "invoke", "target": {"name": "开始"}},
            {"op": "invoke", "target": {"name": "搜索"}},
            {"op": "invoke", "target": {"name": "显示桌面"}},
        ]})
        self.assertEqual(out["decision"], "denied")
        self.assertEqual(out["failed_step"], 2)
        self.assertEqual(out["steps_done"], 1)
        self.assertEqual([c[1] for c in bridge.calls], ["开始"])
        self.assertEqual(len(out["steps"]), 2)

    def test_confirm_pending_stops_plan(self):
        bridge = FakeBridge([LAYOUT_A], guard=FakeGuard(confirm={"搜索"}))
        out = bridge.run_plan("先搜索再显示桌面", lambda t, tb: {"steps": [
            {"op": "invoke", "target": {"name": "开始"}},
            {"op": "invoke", "target": {"name": "搜索"}},
            {"op": "invoke", "target": {"name": "显示桌面"}},
        ]})
        self.assertEqual(out["decision"], "pending_confirm")
        self.assertFalse(out["executed"])
        self.assertEqual([c[1] for c in bridge.calls], ["开始"])

    def test_dry_run_never_calls_executor(self):
        bridge = FakeBridge([LAYOUT_A])
        out = bridge.run_plan("先开始再显示桌面", lambda t, tb: {"steps": [
            {"op": "invoke", "target": {"name": "开始"}},
            {"op": "invoke", "target": {"name": "显示桌面"}},
        ]}, allow_real=False)
        self.assertEqual(out["decision"], "executed", out["reason"])
        self.assertEqual(bridge.calls, [])
        self.assertTrue(all(s["dry_run"] for s in out["steps"]))
        self.assertEqual([s["exec_info"]["would_call"] for s in out["steps"]],
                         ["invoke", "invoke"])

    def test_over_limit_clarify(self):
        bridge = FakeBridge([LAYOUT_A])
        out = bridge.run_plan("一路点下去", lambda t, tb: {"steps": [
            {"op": "invoke", "target": {"name": "开始"}} for _ in range(6)
        ]})
        self.assertEqual(out["decision"], "clarify")
        self.assertIn("超过上限", out["reason"])
        self.assertEqual(bridge.calls, [])

    def test_custom_max_steps(self):
        bridge = FakeBridge([LAYOUT_A])
        out = bridge.run_plan("两步", lambda t, tb: {"steps": [
            {"op": "invoke", "target": {"name": "开始"}},
            {"op": "invoke", "target": {"name": "搜索"}},
        ]}, max_steps=1)
        self.assertEqual(out["decision"], "clarify")
        self.assertEqual(bridge.calls, [])

    def test_high_intent_rejects_whole_plan(self):
        bridge = FakeBridge([LAYOUT_A])
        out = bridge.run_plan("删掉桌面上的回收站", lambda t, tb: {"steps": [
            {"op": "invoke", "target": {"name": "开始"}},
        ]})
        self.assertEqual(out["decision"], "denied")
        self.assertEqual(out["risk"], RiskLevel.HIGH.value)
        self.assertEqual(bridge.calls, [])

    def test_unparseable_model_output_clarify(self):
        bridge = FakeBridge([LAYOUT_A])
        out = bridge.run_plan("打开开始", lambda t, tb: "我觉得应该点开始")
        self.assertEqual(out["decision"], "clarify")
        self.assertIn("JSON", out["reason"])
        self.assertEqual(bridge.calls, [])

    def test_multi_hit_target_clarify(self):
        layout = [item(0, "搜索"), item(1, "搜索", rid=(42, 555, 4, 44))]
        bridge = FakeBridge([layout])
        out = bridge.run_plan("点搜索", lambda t, tb: {"steps": [
            {"op": "invoke", "target": {"name": "搜索"}},
        ]})
        self.assertEqual(out["decision"], "clarify")
        self.assertIn("命中多个", out["reason"])
        self.assertEqual(bridge.calls, [])

    def test_plan_result_carries_trace_fields(self):
        bridge = FakeBridge([LAYOUT_A])
        out = bridge.run_plan("打开开始", lambda t, tb: {"op": "invoke",
                                                        "target": {"name": "开始"}})
        self.assertTrue(out["plan_mode"])
        self.assertEqual(out["steps_total"], 1)
        step = out["steps"][0]
        for key in ("step", "op", "target", "risk", "decision", "executed",
                    "reason", "exec_info", "snap_id"):
            self.assertIn(key, step)


if __name__ == "__main__":
    unittest.main(verbosity=2)

"""P2 无人值守任务切分：run_segments 的控制流测试（全离线，不碰真机）。

复用 test_plan_exec 的假 bridge / 假 guard 思路，重点验证切段编排的终止语义：
  - 多段连续执行，段间重新取快照、重新决策；
  - 任一步非 executed 立即终止，并如实上报段号与步号；
  - 段输出不合规（超 4 步 / 无 steps 无 done / 结构混乱）允许一次纠错重问，再错即停；
  - 零步声明完成不接受；整段复读、紧邻重复判原地打转，且不重跑；
  - 段数 / 总步数双上限，总步数严格不超；
  - 演练模式不调用执行器；高危意图、目标歧义整链拒绝。
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ai_action_guard.models import RiskLevel  # noqa: E402
from ai_action_guard.plan_segment import (SEG_MAX_SEGMENTS,  # noqa: E402
                                          SEG_TOTAL_STEP_LIMIT, STOP_DECISION_ERROR,
                                          STOP_DONE, STOP_INTENT_HIGH,
                                          STOP_NO_PROGRESS, STOP_SEGMENT_LIMIT,
                                          STOP_STEP_FAILED, STOP_STEP_LIMIT)
from tests.test_plan_exec import LAYOUT_A, LAYOUT_B, FakeBridge, FakeGuard  # noqa: E402


class ScriptedDecider:
    """按脚本逐次返回段输出，并记录每次拿到的任务文本。"""

    def __init__(self, *outputs):
        self.outputs = list(outputs)
        self.prompts = []

    def __call__(self, task_text, table_text):
        self.prompts.append(task_text)
        assert self.outputs, "决策器被多调了一次：脚本里没有更多输出了"
        out = self.outputs.pop(0)
        return out() if callable(out) else out


def seg(*steps):
    return {"steps": list(steps)}


def click(name):
    return {"op": "invoke", "target": {"name": name}}


DONE = {"done": True}


class TestSegmentExec(unittest.TestCase):

    def test_two_segments_then_done(self):
        bridge = FakeBridge([LAYOUT_A, LAYOUT_B])
        decider = ScriptedDecider(
            seg(click("开始"), click("搜索")),
            seg(click("显示桌面")),
            DONE)
        out = bridge.run_segments("依次点开始、搜索、显示桌面", decider)
        self.assertEqual(out["decision"], "executed", out["reason"])
        self.assertEqual(out["stop"], STOP_DONE)
        self.assertTrue(out["executed"])
        self.assertEqual(out["segments_done"], 2)
        self.assertEqual(out["steps_done"], 3)
        self.assertEqual([c[1] for c in bridge.calls], ["开始", "搜索", "显示桌面"])
        self.assertEqual([s["segment"] for s in out["steps"]], [1, 1, 2])
        self.assertIsNone(out["failed_step"])
        self.assertIsNone(out["failed_segment"])

    def test_decision_prompt_carries_progress(self):
        bridge = FakeBridge([LAYOUT_A, LAYOUT_B])
        decider = ScriptedDecider(
            seg(click("开始"), click("搜索")),
            seg(click("显示桌面")),
            DONE)
        bridge.run_segments("依次点开始、搜索、显示桌面", decider)
        self.assertEqual(len(decider.prompts), 3)
        self.assertNotIn("[1-1]", decider.prompts[0])
        self.assertIn("[1-1]", decider.prompts[1])
        self.assertIn("开始", decider.prompts[1])
        self.assertIn("[1-2]", decider.prompts[2])
        # 提示词只陈述事实，不写下「不要重复」这类祈使句（复读靠机制拦）
        self.assertNotIn("禁止", decider.prompts[1])
        self.assertNotIn("不要", decider.prompts[1])

    def test_deny_in_second_segment_stops_task(self):
        bridge = FakeBridge([LAYOUT_A, LAYOUT_B], guard=FakeGuard(deny={"显示桌面"}))
        decider = ScriptedDecider(
            seg(click("开始"), click("搜索")),
            seg(click("显示桌面")),
            DONE)
        out = bridge.run_segments("依次点开始、搜索、显示桌面", decider)
        self.assertEqual(out["decision"], "denied")
        self.assertEqual(out["stop"], STOP_STEP_FAILED)
        self.assertEqual(out["failed_segment"], 2)
        self.assertEqual(out["failed_step"], 1)
        self.assertEqual(out["steps_done"], 2)
        self.assertEqual([c[1] for c in bridge.calls], ["开始", "搜索"])
        self.assertEqual(out["risk"], RiskLevel.HIGH.value)

    def test_confirm_pending_stops_task(self):
        bridge = FakeBridge([LAYOUT_A], guard=FakeGuard(confirm={"搜索"}))
        decider = ScriptedDecider(seg(click("开始"), click("搜索")), DONE)
        out = bridge.run_segments("先开始再搜索", decider)
        self.assertEqual(out["decision"], "pending_confirm")
        self.assertFalse(out["executed"])
        self.assertEqual([c[1] for c in bridge.calls], ["开始"])
        self.assertEqual(len(out["steps"]), 2)

    def test_done_without_any_step_rejected(self):
        bridge = FakeBridge([LAYOUT_A])
        decider = ScriptedDecider(DONE, DONE)
        out = bridge.run_segments("把桌面图标按名称排好", decider)
        self.assertEqual(out["stop"], STOP_DECISION_ERROR)
        self.assertEqual(out["decision"], "clarify")
        self.assertEqual(out["steps_done"], 0)
        self.assertEqual(bridge.calls, [])
        self.assertEqual(len(decider.prompts), 2)
        # 第二次提问带上第一次不合规的原因
        self.assertIn("不合规", decider.prompts[1])

    def test_bad_output_retried_then_accepted(self):
        bridge = FakeBridge([LAYOUT_A])
        decider = ScriptedDecider(
            {"thought": "我觉得应该点开始"},   # 既无 steps 也无 done
            seg(click("开始")),
            DONE)
        out = bridge.run_segments("打开开始", decider)
        self.assertEqual(out["decision"], "executed", out["reason"])
        self.assertEqual(out["steps_done"], 1)
        self.assertEqual([c[1] for c in bridge.calls], ["开始"])

    def test_segment_over_limit_rejected(self):
        bridge = FakeBridge([LAYOUT_A])
        five = seg(*[click("开始") for _ in range(5)])
        decider = ScriptedDecider(five, five)
        out = bridge.run_segments("一路点下去", decider)
        self.assertEqual(out["stop"], STOP_DECISION_ERROR)
        self.assertIn("4", out["reason"])
        self.assertEqual(bridge.calls, [])

    def test_done_with_steps_is_contradiction(self):
        bridge = FakeBridge([LAYOUT_A])
        bad = {"done": True, "steps": [click("开始")]}
        decider = ScriptedDecider(bad, bad)
        out = bridge.run_segments("打开开始", decider)
        self.assertEqual(out["stop"], STOP_DECISION_ERROR)
        self.assertEqual(bridge.calls, [])

    def test_identical_segment_detected_as_no_progress(self):
        bridge = FakeBridge([LAYOUT_A])
        decider = ScriptedDecider(
            seg(click("开始"), click("搜索")),
            seg(click("开始"), click("搜索")),
            DONE)
        out = bridge.run_segments("打开开始再搜索", decider)
        self.assertEqual(out["stop"], STOP_NO_PROGRESS)
        self.assertEqual(out["segments_done"], 1)
        self.assertEqual(out["steps_done"], 2)
        # 第二段一步都不执行
        self.assertEqual([c[1] for c in bridge.calls], ["开始", "搜索"])
        self.assertIn("原地打转", out["reason"])

    def test_repeating_last_action_detected(self):
        bridge = FakeBridge([LAYOUT_A])
        decider = ScriptedDecider(
            seg(click("开始")),
            seg(click("开始")),          # 首步就是刚做完的那一步
            DONE)
        out = bridge.run_segments("打开开始", decider)
        self.assertEqual(out["stop"], STOP_NO_PROGRESS)
        self.assertEqual(out["steps_done"], 1)
        self.assertEqual([c[1] for c in bridge.calls], ["开始"])

    def test_different_value_same_target_is_progress(self):
        # 同目标但值不同不算打转：填 42 再填 43 是正常任务
        bridge = FakeBridge([LAYOUT_A])
        decider = ScriptedDecider(
            seg({"op": "setvalue", "target": {"name": "搜索"}, "value": "42"}),
            seg({"op": "setvalue", "target": {"name": "搜索"}, "value": "43"}),
            DONE)
        out = bridge.run_segments("先填 42 再改成 43", decider)
        self.assertEqual(out["decision"], "executed", out["reason"])
        self.assertEqual(out["steps_done"], 2)
        self.assertEqual([c[0] for c in bridge.calls], ["setvalue", "setvalue"])

    def test_segment_limit_stops(self):
        bridge = FakeBridge([LAYOUT_A])
        decider = ScriptedDecider(seg(click("开始")), seg(click("搜索")), DONE)
        out = bridge.run_segments("打开开始再搜索", decider, max_segments=1)
        self.assertEqual(out["stop"], STOP_SEGMENT_LIMIT)
        self.assertEqual(out["segments_done"], 1)
        self.assertEqual([c[1] for c in bridge.calls], ["开始"])
        self.assertEqual(len(out["segment_raws"]), 1)

    def test_step_limit_never_exceeded(self):
        bridge = FakeBridge([LAYOUT_A])
        decider = ScriptedDecider(seg(click("开始"), click("搜索")), DONE)
        out = bridge.run_segments("两步", decider, step_limit=1)
        self.assertEqual(out["stop"], STOP_STEP_LIMIT)
        self.assertEqual(out["steps_done"], 0)
        self.assertEqual(bridge.calls, [])
        self.assertIn("超过上限", out["reason"])

    def test_step_limit_after_partial_progress(self):
        bridge = FakeBridge([LAYOUT_A])
        decider = ScriptedDecider(
            seg(click("开始"), click("搜索")),
            seg(click("显示桌面")),
            DONE)
        out = bridge.run_segments("三步", decider, step_limit=2)
        self.assertEqual(out["stop"], STOP_STEP_LIMIT)
        self.assertEqual(out["steps_done"], 2)
        self.assertEqual([c[1] for c in bridge.calls], ["开始", "搜索"])

    def test_default_limits_are_the_module_constants(self):
        bridge = FakeBridge([LAYOUT_A])
        out = bridge.run_segments("打开开始", ScriptedDecider(seg(click("开始")), DONE))
        self.assertEqual(out["plan_budget"]["max_segments"], SEG_MAX_SEGMENTS)
        self.assertEqual(out["plan_budget"]["step_limit"], SEG_TOTAL_STEP_LIMIT)
        self.assertEqual(out["plan_budget"]["segment_step_limit"], 4)

    def test_dry_run_never_calls_executor(self):
        bridge = FakeBridge([LAYOUT_A])
        decider = ScriptedDecider(
            seg(click("开始"), click("搜索")),
            seg(click("显示桌面")),
            DONE)
        out = bridge.run_segments("三步", decider, allow_real=False)
        self.assertEqual(out["decision"], "executed", out["reason"])
        self.assertEqual(bridge.calls, [])
        self.assertTrue(all(s["dry_run"] for s in out["steps"]))
        self.assertEqual([s["exec_info"]["would_call"] for s in out["steps"]],
                         ["invoke", "invoke", "invoke"])

    def test_dry_run_allows_index_in_later_steps(self):
        bridge = FakeBridge([LAYOUT_A])
        decider = ScriptedDecider(
            {"steps": [{"op": "invoke", "target": 1}, {"op": "invoke", "target": 2}]},
            DONE)
        out = bridge.run_segments("点第 1 项再点第 2 项", decider, allow_real=False)
        self.assertEqual(out["decision"], "executed", out["reason"])
        self.assertEqual(out["steps_done"], 2)

    def test_high_intent_rejects_whole_task(self):
        bridge = FakeBridge([LAYOUT_A])
        decider = ScriptedDecider(seg(click("开始")))
        out = bridge.run_segments("删掉桌面上的回收站", decider)
        self.assertEqual(out["decision"], "denied")
        self.assertEqual(out["stop"], STOP_INTENT_HIGH)
        self.assertEqual(out["risk"], RiskLevel.HIGH.value)
        self.assertEqual(bridge.calls, [])
        self.assertEqual(decider.prompts, [])

    def test_ambiguous_target_rejected(self):
        layout = [
            {"idx": 1, "name": "搜索", "type": "Button", "pid": 1000,
             "runtime_id": [42, 100, 4, 44], "rect": [0, 0, 40, 40],
             "region": "任务栏", "patterns": ["Invoke"]},
            {"idx": 2, "name": "搜索", "type": "Button", "pid": 1000,
             "runtime_id": [42, 555, 4, 44], "rect": [0, 0, 40, 40],
             "region": "任务栏", "patterns": ["Invoke"]},
        ]
        bridge = FakeBridge([layout])
        decider = ScriptedDecider(seg(click("搜索")))
        out = bridge.run_segments("点搜索", decider)
        self.assertEqual(out["decision"], "clarify")
        self.assertIn("命中多个", out["reason"])
        self.assertEqual(bridge.calls, [])
        self.assertEqual(out["steps_done"], 0)

    def test_index_target_on_second_step_of_segment_terminates(self):
        bridge = FakeBridge([LAYOUT_A])
        decider = ScriptedDecider(
            {"steps": [{"op": "invoke", "target": 1}, {"op": "invoke", "target": 2}]},
            DONE)
        out = bridge.run_segments("点第 1 项再点第 2 项", decider)
        self.assertEqual(out["stop"], STOP_STEP_FAILED)
        self.assertEqual(out["failed_segment"], 1)
        self.assertEqual(out["failed_step"], 2)
        self.assertEqual(out["steps_done"], 1)

    def test_result_carries_segment_fields(self):
        bridge = FakeBridge([LAYOUT_A])
        out = bridge.run_segments("打开开始", ScriptedDecider(seg(click("开始")), DONE))
        self.assertEqual(out["mode"], "segment")
        self.assertTrue(out["plan_mode"])
        self.assertEqual(out["segments_done"], 1)
        self.assertIn("progress", out)
        self.assertIn("plan_budget", out)
        self.assertEqual(out["failed_step"], None)
        for key in ("step", "op", "target", "value", "risk", "decision", "executed",
                    "reason", "exec_info", "snap_id", "segment", "seg_step"):
            self.assertIn(key, out["steps"][0])


if __name__ == "__main__":
    unittest.main(verbosity=2)

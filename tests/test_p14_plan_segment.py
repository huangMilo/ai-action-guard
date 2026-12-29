"""P14：P2 无人值守上层任务切分（纯逻辑，全离线）。

覆盖四块：
  1. 段决策解析 parse_segment：done 与 steps 只有两种合法形态，其余一律不合规；
  2. 动作签名与复读判定：编号型不参与比较，名称型重复即判原地打转；
  3. done 验收：全程零步宣布完成不接受，做过动作后的收尾正常接受；
  4. 预算与终止：步数先于段数，进度渲染与提示词只陈述事实不下祈使指令。
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ai_action_guard.plan_segment import (SEG_MAX_SEGMENTS, SEG_MAX_STEPS,
                                          SEG_TOTAL_STEP_LIMIT,
                                          STOP_SEGMENT_LIMIT, STOP_STEP_LIMIT,
                                          action_signature, as_bool,
                                          done_verdict, has_index_target,
                                          is_no_progress, parse_segment,
                                          render_progress, repeats_recent,
                                          segment_budget, segment_prompt,
                                          segment_signature, should_stop,
                                          target_key)  # noqa: E402


def step(op, target, value=None):
    return {"op": op, "target": target, "value": value}


class TestAsBool(unittest.TestCase):
    def test_bool_passthrough(self):
        self.assertTrue(as_bool(True))
        self.assertFalse(as_bool(False))

    def test_numeric(self):
        self.assertTrue(as_bool(1))
        self.assertFalse(as_bool(0))
        self.assertFalse(as_bool(2))

    def test_true_words(self):
        for v in ("true", "TRUE", " true ", "yes", "Y", "1", "done", "已完成", "是"):
            self.assertTrue(as_bool(v), v)

    def test_false_words_are_not_truthy(self):
        # "false" 是非空字符串，用「非空即真」会直接反过来判错
        for v in ("false", "no", "0", "", "  ", "not done", "未完成"):
            self.assertFalse(as_bool(v), v)

    def test_other_types(self):
        self.assertFalse(as_bool(None))
        self.assertFalse(as_bool([]))
        self.assertFalse(as_bool({"done": True}))


class TestTargetKeyAndSignature(unittest.TestCase):
    def test_target_variants(self):
        self.assertEqual(target_key(None), ("", ""))
        self.assertEqual(target_key(3), ("idx", "3"))
        self.assertEqual(target_key("#3"), ("idx", "3"))
        self.assertEqual(target_key(" 3 "), ("idx", "3"))
        self.assertEqual(target_key("输入框"), ("name", "输入框"))
        self.assertEqual(target_key(" 输 入 框 "), ("name", "输入框"))
        self.assertEqual(target_key({"idx": 2}), ("idx", "2"))
        self.assertEqual(target_key({"name": "确定"}), ("name", "确定"))
        self.assertEqual(target_key({"idx": "x"}), ("name", "x"))

    def test_signature_normalizes_op_and_value(self):
        sig = action_signature(step("SetValue", " 输入框 ", " 42 "))
        self.assertEqual(sig, ("setvalue", "name", "输入框", "42"))

    def test_signature_op_prefix_choice(self):
        sig = action_signature(step("click|invoke", "确定"))
        self.assertEqual(sig[0], "click")

    def test_signature_none_value(self):
        for v in (None, "null", ""):
            self.assertIsNone(action_signature(step("click", "确定", v))[3])

    def test_signature_non_dict(self):
        self.assertEqual(action_signature("坏数据"), ("", "", "", None))

    def test_segment_signature_and_index_flag(self):
        seg = [step("click", "开始"), step("click", "搜索")]
        self.assertEqual(len(segment_signature(seg)), 2)
        self.assertFalse(has_index_target(seg))
        self.assertTrue(has_index_target([step("click", 2)]))
        self.assertFalse(has_index_target([]))


class TestNoProgress(unittest.TestCase):
    A = segment_signature([step("setvalue", "输入框", "42"), step("click", "确定")])
    B = segment_signature([step("setvalue", "输入框", "43"), step("click", "确定")])

    def test_identical_means_stuck(self):
        self.assertTrue(is_no_progress(self.A, self.A))

    def test_different_value_is_progress(self):
        self.assertFalse(is_no_progress(self.A, self.B))

    def test_empty_side(self):
        self.assertFalse(is_no_progress([], self.A))
        self.assertFalse(is_no_progress(self.A, []))

    def test_length_mismatch(self):
        self.assertFalse(is_no_progress(self.A, self.A[:1]))

    def test_index_targets_not_compared(self):
        # 两段的 #2 可能指向不同控件，按编号判复读会误杀正常任务
        idx = segment_signature([step("click", 2)])
        self.assertFalse(is_no_progress(idx, idx))


class TestRepeatsRecent(unittest.TestCase):
    hist = [action_signature(step("setvalue", "输入框", "42")),
            action_signature(step("click", "确定"))]

    def test_hits_last_action(self):
        self.assertIsNotNone(repeats_recent(step("click", "确定"), self.hist))

    def test_outside_window(self):
        # window=1 时只看最近一条，倒数第二条不算
        self.assertIsNone(repeats_recent(step("setvalue", "输入框", "42"),
                                         self.hist, window=1))

    def test_empty_history(self):
        self.assertIsNone(repeats_recent(step("click", "确定"), []))

    def test_index_target_not_judged(self):
        self.assertIsNone(repeats_recent(step("click", 2),
                                         [action_signature(step("click", 2))]))

    def test_empty_op_not_judged(self):
        self.assertIsNone(repeats_recent({"target": "确定"}, self.hist))


class TestParseSegment(unittest.TestCase):
    def test_none_and_non_dict(self):
        self.assertEqual(parse_segment(None)[0], [])
        self.assertIn("无法解析", parse_segment(None)[2])
        steps, done, err = parse_segment(["not", "dict"])
        self.assertEqual((steps, done), ([], False))
        self.assertIn("不是对象", err)

    def test_done_only(self):
        steps, done, err = parse_segment({"done": True})
        self.assertEqual((steps, done, err), ([], True, ""))

    def test_done_string_form(self):
        self.assertTrue(parse_segment({"done": "true"})[1])

    def test_done_with_steps_is_contradiction(self):
        steps, done, err = parse_segment({"done": True, "steps": [step("click", "确定")]})
        self.assertEqual((steps, done), ([], False))
        self.assertIn("自相矛盾", err)

    def test_done_with_non_list_steps(self):
        steps, done, err = parse_segment({"done": True, "steps": "click 确定"})
        self.assertEqual((steps, done), ([], False))
        self.assertIn("steps", err)

    def test_done_with_empty_steps_list_ok(self):
        self.assertEqual(parse_segment({"done": True, "steps": []}), ([], True, ""))

    def test_single_step_shorthand(self):
        steps, done, err = parse_segment({"op": "click", "target": "确定"})
        self.assertEqual((len(steps), done, err), (1, False, ""))
        self.assertEqual(steps[0]["op"], "click")

    def test_missing_both(self):
        steps, done, err = parse_segment({"thought": "我看看"})
        self.assertEqual((steps, done), ([], False))
        self.assertIn("既无 steps 也无 done", err)

    def test_steps_not_list(self):
        self.assertIn("不是数组", parse_segment({"steps": "click 确定"})[2])

    def test_empty_steps_without_done(self):
        self.assertIn("未声明 done", parse_segment({"steps": []})[2])

    def test_over_segment_limit_rejected_not_truncated(self):
        many = [step("click", f"按钮{i}") for i in range(SEG_MAX_STEPS + 1)]
        steps, done, err = parse_segment({"steps": many})
        self.assertEqual((steps, done), ([], False))
        self.assertIn("超过段上限", err)

    def test_exactly_segment_limit_ok(self):
        many = [step("click", f"按钮{i}") for i in range(SEG_MAX_STEPS)]
        self.assertEqual(len(parse_segment({"steps": many})[0]), SEG_MAX_STEPS)

    def test_bad_step_item(self):
        self.assertIn("不是对象", parse_segment({"steps": ["click"]})[2])


class TestDoneVerdict(unittest.TestCase):
    def test_not_done(self):
        self.assertEqual(done_verdict(False, 3, 2), (False, ""))

    def test_zero_steps_claim_rejected(self):
        ok, why = done_verdict(True, 0, 0)
        self.assertFalse(ok)
        self.assertIn("未执行任何动作", why)

    def test_quiet_finish_after_progress(self):
        ok, why = done_verdict(True, 6, 0)
        self.assertTrue(ok)
        self.assertIn("目标已达成", why)

    def test_finish_with_steps(self):
        ok, why = done_verdict(True, 4, 4)
        self.assertTrue(ok)
        self.assertIn("声明完成", why)


class TestBudgetAndStop(unittest.TestCase):
    def test_budget_math(self):
        b = segment_budget(2, 6)
        self.assertEqual(b["segments_left"], SEG_MAX_SEGMENTS - 2)
        self.assertEqual(b["steps_left"], SEG_TOTAL_STEP_LIMIT - 6)
        self.assertEqual(b["segments_affordable"], (6 + 3) // 4)

    def test_budget_never_negative(self):
        b = segment_budget(99, 99)
        self.assertEqual((b["segments_left"], b["steps_left"]), (0, 0))

    def test_step_limit_wins_over_segment_limit(self):
        self.assertEqual(should_stop(SEG_MAX_SEGMENTS, SEG_TOTAL_STEP_LIMIT),
                         STOP_STEP_LIMIT)
        self.assertEqual(should_stop(SEG_MAX_SEGMENTS, 1), STOP_SEGMENT_LIMIT)

    def test_not_stopped(self):
        self.assertIsNone(should_stop(0, 0))


class TestRender(unittest.TestCase):
    def test_empty(self):
        self.assertIn("尚未执行", render_progress([]))
        self.assertEqual(render_progress([], with_header=False), "")

    def test_lines_and_value(self):
        recs = [{"segment": 1, "step": 1, "op": "setvalue", "target": "输入框",
                 "value": "42", "decision": "executed"},
                {"segment": 1, "step": 2, "op": "click", "target": "确定",
                 "decision": "executed"}]
        out = render_progress(recs, with_header=False)
        self.assertIn('[1-1] setvalue "输入框"="42" -> executed', out)
        self.assertIn('[1-2] click "确定" -> executed', out)

    def test_truncation_note(self):
        recs = [{"segment": 1, "step": i, "op": "click", "target": f"B{i}",
                 "decision": "executed"} for i in range(1, 5)]
        out = render_progress(recs, max_items=2)
        self.assertIn("共 4 条", out)
        self.assertNotIn("[1-1]", out)
        self.assertIn("[1-4]", out)

    def test_missing_fields_do_not_crash(self):
        self.assertIn("?", render_progress([{}], with_header=False))

    def test_no_imperative_wording(self):
        # 复读靠机制拦，不靠提示词祈使句
        out = render_progress([{"segment": 1, "step": 1, "op": "click",
                                "target": "确定", "decision": "executed"}])
        self.assertNotIn("禁止", out)
        self.assertNotIn("不要", out)

    def test_prompt_contains_goal_budget_and_done_hint(self):
        p = segment_prompt("填 42 再点确定", [{"segment": 1, "step": 1, "op": "click",
                                          "target": "确定", "decision": "executed"}],
                           1, 1)
        self.assertIn("填 42 再点确定", p)
        self.assertIn(f"最多 {SEG_MAX_STEPS} 步", p)
        self.assertIn('"done": true', p)
        self.assertIn("1/", p)


if __name__ == "__main__":
    unittest.main()

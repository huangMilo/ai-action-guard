# -*- coding: utf-8 -*-
"""P6-B 标定回归：用真机全量固化样本锁住容差 0.70 与读数型名称通道的实测表现。

与 `test_p6_numeric_drift.py` 的分工
------------------------------------
后者是手写的小样例（可读、逐条说明意图），本文件是**真机语料的统计回归**：
夹具 `tests/fixtures/p6_name_pairs.json` 取自 2026-12-28 只读采集
（任务管理器 / 设置 / 计算器 / 记事本 / 系统托盘，10 窗口 651 元素两次快照，
快照 B 1232 元素，按 (pid, RuntimeId) 对齐得 90 对漂移 + 1133 对稳定）。

原始语料 `temp/name_drift.json`、`temp/name_corpus.json` 与标定报告
`temp/b_tolerance_calibration.md` 位于 temp/（.gitignore 忽略，一次性本地产物），
故把标定所需样本固化进夹具，报告正文入库于 `reports/b_tolerance_calibration.md`。

锁定的实测结论（阈值 0.70）
--------------------------
- P1 真机读数漂移 88 对：仅名称容差 1/88，叠加读数通道后 88/88（100%）
- P2 真机语义换人 2 对：两种路径均 0/2（必须拒绝）
- N2 子串陷阱 23 对：两种路径均 0/23（必须拒绝，最关键）
- N1 同窗口同类异名 60 对（抽样自 8201）：容差 0/60，叠加读数通道 ≤2/60

任一条走样即说明 `_NAME_TOLERANCE`、`_names_match`、`_names_match_numeric`
或 `remap_ref` 的放行语义被改动，需要重新标定而非直接改断言。
"""
import json
import os
import unittest

import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from ai_action_guard.uia import (  # noqa: E402
    _NAME_TOLERANCE, _names_match, _names_match_numeric,
)

FIXTURE = os.path.join(ROOT, "tests", "fixtures", "p6_name_pairs.json")


def load_pairs(key):
    with open(FIXTURE, encoding="utf-8") as f:
        data = json.load(f)
    return [(row["before"], row["after"]) for row in data[key]]


def hits(pairs, with_numeric):
    n = 0
    for a, b in pairs:
        ok = _names_match(a, b)
        if with_numeric:
            ok = ok or _names_match_numeric(a, b)
        n += 1 if ok else 0
    return n


class TestFixtureProvenance(unittest.TestCase):
    """夹具来源可与标定报告逐项对上"""

    def test_source_matches_report(self):
        with open(FIXTURE, encoding="utf-8") as f:
            src = json.load(f)["source"]
        self.assertEqual(src["windows"], 10)
        self.assertEqual(src["elements_one_pass"], 651)
        self.assertEqual(src["snapshot_b_elements"], 1232)
        self.assertEqual(src["drift_pairs"], 90)
        self.assertEqual(src["stable_pairs"], 1133)

    def test_sample_sizes(self):
        self.assertEqual(len(load_pairs("P1_numeric_drift")), 88)
        self.assertEqual(len(load_pairs("P2_semantic_drift")), 2)
        self.assertEqual(len(load_pairs("N2_substring_trap")), 23)
        self.assertEqual(len(load_pairs("N1_same_window_diff_name")), 60)
        # 漂移对总量自洽：P1 + P2 = 90
        self.assertEqual(len(load_pairs("P1_numeric_drift"))
                         + len(load_pairs("P2_semantic_drift")), 90)


class TestToleranceBaseline(unittest.TestCase):
    """仅名称容差时：读数漂移基本救不回，这正是 P6-B 通道的存在理由"""

    def test_tolerance_is_070(self):
        self.assertAlmostEqual(_NAME_TOLERANCE, 0.7)

    def test_p1_mostly_rejected_by_tolerance_alone(self):
        p1 = load_pairs("P1_numeric_drift")
        got = hits(p1, with_numeric=False)
        self.assertLessEqual(got, 2, f"容差单独放行了 {got}/88，标定结论已变")
        self.assertGreaterEqual(got, 0)

    def test_p2_semantic_drift_rejected(self):
        self.assertEqual(hits(load_pairs("P2_semantic_drift"), False), 0)

    def test_n2_traps_rejected(self):
        self.assertEqual(hits(load_pairs("N2_substring_trap"), False), 0)

    def test_n1_no_false_accept(self):
        self.assertEqual(hits(load_pairs("N1_same_window_diff_name"), False), 0)


class TestNumericChannelGain(unittest.TestCase):
    """开启读数通道后：P1 全收，且 P2/N2 仍为 0、N1 误放受控"""

    def test_p1_fully_rescued(self):
        p1 = load_pairs("P1_numeric_drift")
        self.assertEqual(hits(p1, True), len(p1),
                         "读数通道未把真机 P1 全部救回，与标定 88/88 不符")

    def test_p2_still_rejected(self):
        pairs = load_pairs("P2_semantic_drift")
        self.assertEqual(hits(pairs, True), 0)

    def test_n2_still_rejected(self):
        pairs = load_pairs("N2_substring_trap")
        self.assertEqual(hits(pairs, True), 0)

    def test_n1_false_accept_bounded(self):
        pairs = load_pairs("N1_same_window_diff_name")
        got = hits(pairs, True)
        self.assertLessEqual(got, 2,
                             f"读数通道在 N1 上误放 {got}/60，超出标定的 1.1% 量级")


class TestPerPairSemantics(unittest.TestCase):
    """逐条对照：读数漂移放行、语义换人拒绝"""

    def test_every_p1_pair_passes_numeric(self):
        bad = [(a, b) for a, b in load_pairs("P1_numeric_drift")
               if not _names_match_numeric(a, b)]
        self.assertEqual(bad, [])

    def test_every_p2_pair_fails_numeric(self):
        bad = [(a, b) for a, b in load_pairs("P2_semantic_drift")
               if _names_match_numeric(a, b)]
        self.assertEqual(bad, [])

    def test_every_n2_pair_fails_numeric(self):
        bad = [(a, b) for a, b in load_pairs("N2_substring_trap")
               if _names_match_numeric(a, b)]
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()

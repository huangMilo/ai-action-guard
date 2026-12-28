# -*- coding: utf-8 -*-
"""B 项：读数型名称通道（`_names_match_numeric`）与 remap 数值漂移放行。

全部样例取自真机只读采集（temp/name_drift.json / temp/name_corpus.json）：
    2026-12-28 采集，任务管理器 / 设置 / 计算器 / 记事本 / 系统托盘共 1231 个元素，
    两次快照按 (pid, RuntimeId) 对齐得到 90 个真实漂移对。
标定报告：temp/b_tolerance_calibration.md
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ai_action_guard.uia import (  # noqa: E402
    SnapshotCache, _names_match, _names_match_numeric, _normalize_numeric_name,
    _normalize_numeric_name as norm, _NAME_TOLERANCE, remap_ref,
)


def make_raw(idx, name, ctype="Button", pid=1000, rid=None):
    return {
        "idx": idx, "name": name, "type": ctype, "pid": pid,
        "runtime_id": list(rid or (42, idx * 100, 4, 44)),
        "rect": [0, 0, 40, 40], "region": "任务管理器", "patterns": ["Invoke"],
    }


def snap(pairs, ttl=1.5):
    """pairs: (name, ctype, pid, runtime_id)"""
    cache = SnapshotCache(ttl=ttl)
    raw = [make_raw(i, n, ctype=c, pid=p, rid=r)
           for i, (n, c, p, r) in enumerate(pairs, 1)]
    return cache.get(lambda: raw, force=True), cache


RID = (42, 777, 4, 44)


class TestNumericNormalize(unittest.TestCase):
    def test_digits_become_placeholder(self):
        self.assertEqual(norm("82%"), "#")
        self.assertEqual(norm("0.1 MB/秒"), "# mb 秒")
        self.assertEqual(norm("14:41"), "# #")

    def test_invisible_chars_removed(self):
        # 真机任务栏时钟名字含 LRM（\u200e），必须归一掉
        self.assertEqual(norm("时钟 17:49\n\u200e2026/\u200e12/\u200e28"),
                         norm("时钟 17:50\n\u200e2026/\u200e12/\u200e28"))

    def test_chinese_text_kept(self):
        self.assertIn("内存", norm("内存 82%. 按 Enter 更改排序。"))


class TestNumericMatch(unittest.TestCase):
    """真机 P1：读数变化，应放行"""

    def test_memory_percent_drift(self):
        self.assertTrue(_names_match_numeric(
            "内存 82%. 按 Enter 更改排序。", "内存 83%. 按 Enter 更改排序。"))

    def test_throughput_drift(self):
        self.assertTrue(_names_match_numeric("0.1 MB/秒", "0 MB/秒"))
        self.assertTrue(_names_match_numeric("0 Mbps", "0.1 Mbps"))

    def test_percent_pair(self):
        self.assertTrue(_names_match_numeric("82%", "83%"))
        self.assertTrue(_names_match_numeric("7%", "27%"))

    def test_clock_drift(self):
        self.assertTrue(_names_match_numeric(
            "时钟 17:49\n\u200e2026/\u200e12/\u200e28",
            "时钟 17:50\n\u200e2026/\u200e12/\u200e28"))

    def test_instance_count_drift(self):
        self.assertTrue(_names_match_numeric("Marvis. 26 实例。", "Marvis. 27 实例。"))


class TestNumericRejectsSemanticDrift(unittest.TestCase):
    """真机 P2/N2：RuntimeId 被列表复用或名字互为子串，必须拒绝"""

    def test_process_row_reuse_rejected(self):
        # 真机实测：同一 TreeItem RuntimeId 从 MoUSO 变成 dllhost
        self.assertFalse(_names_match_numeric(
            "MoUSO Core Worker Process", "dllhost.exe (32 位)"))

    def test_substring_trap_rejected(self):
        self.assertFalse(_names_match_numeric("清除", "清除条目"))
        self.assertFalse(_names_match_numeric("记忆调用", "记忆加法"))
        self.assertFalse(_names_match_numeric("最小化 计算器", "关闭 计算器"))

    def test_no_digit_no_channel(self):
        self.assertFalse(_names_match_numeric("显示桌面", "显示设置"))
        self.assertFalse(_names_match_numeric("", "82%"))
        self.assertFalse(_names_match_numeric("82%", ""))


class TestToleranceStillGuards(unittest.TestCase):
    """标定结论：阈值 0.7 不得下调，否则真机子串陷阱会被放行"""

    def test_tolerance_is_070(self):
        self.assertAlmostEqual(_NAME_TOLERANCE, 0.7)

    def test_substring_pairs_still_rejected_by_tolerance(self):
        self.assertFalse(_names_match("清除", "清除条目"))
        self.assertFalse(_names_match("记忆调用", "记忆加法"))

    def test_clock_lrm_still_accepted(self):
        self.assertTrue(_names_match("时钟 17:49\n\u200e2026/\u200e12/\u200e28",
                                     "时钟 17:50\n\u200e2026/\u200e12/\u200e28"))


class TestRemapNumericDrift(unittest.TestCase):
    def setUp(self):
        self.old, _ = snap([("0.1 MB/秒", "TextControl", 1000, RID)])
        self.new, _ = snap([("0 MB/秒", "TextControl", 1000, RID)])
        self.ref = self.old.resolve(1)

    def test_default_off_still_drift(self):
        rm = remap_ref(self.old, self.ref, self.new)
        self.assertEqual(rm.status, "drift")
        self.assertFalse(rm.ok)

    def test_numeric_channel_remaps(self):
        rm = remap_ref(self.old, self.ref, self.new, allow_numeric_drift=True)
        self.assertEqual(rm.status, "remapped")
        self.assertTrue(rm.ok)
        self.assertEqual(rm.ref.name, "0 MB/秒")
        self.assertIn("数值通道", rm.reason)

    def test_control_type_still_strict(self):
        new, _ = snap([("0 MB/秒", "EditControl", 1000, RID)])
        rm = remap_ref(self.old, self.ref, new, allow_numeric_drift=True)
        self.assertEqual(rm.status, "drift")

    def test_identity_still_required(self):
        # RuntimeId 不同 → 身份命中失败，数值通道无从生效
        new, _ = snap([("0 MB/秒", "TextControl", 1000, (42, 888, 4, 44))])
        rm = remap_ref(self.old, self.ref, new, allow_numeric_drift=True)
        self.assertIn(rm.status, ("vanished", "drift"))
        self.assertFalse(rm.ok)

    def test_semantic_drift_not_rescued(self):
        old, _ = snap([("MoUSO Core Worker Process", "TreeItemControl", 1000, RID)])
        new, _ = snap([("dllhost.exe (32 位)", "TreeItemControl", 1000, RID)])
        rm = remap_ref(old, old.resolve(1), new, allow_numeric_drift=True)
        self.assertEqual(rm.status, "drift")

    def test_snapshot_cache_passthrough(self):
        cache = SnapshotCache(ttl=1.5)
        raw_a = [make_raw(1, "内存 82%. 按 Enter 更改排序。", ctype="HeaderItem",
                          rid=RID)]
        old = cache.get(lambda: raw_a, force=True)
        raw_b = [make_raw(1, "内存 83%. 按 Enter 更改排序。", ctype="HeaderItem",
                          rid=RID)]
        new, rm = cache.remap(lambda: raw_b, old, old.resolve(1),
                              allow_numeric_drift=True)
        self.assertEqual(rm.status, "remapped", rm.reason)
        self.assertEqual(new.resolve(1).name, "内存 83%. 按 Enter 更改排序。")


if __name__ == "__main__":
    unittest.main()

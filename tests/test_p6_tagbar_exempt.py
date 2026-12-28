"""A 项：Win11 标签栏落在标题栏带内 → 按 op 白名单（focus/select）豁免抬级。

背景
----
`window_zones()` 把整条标题栏标成 MEDIUM（拖拽/双击最大化风险）。Win11 起
记事本/资源管理器/浏览器的标签栏就长在这条带里，点标签页只是切页，却被无差别
抬成 MEDIUM，导致正常切页也要走高风险路径。

策略
----
只对「不改变窗口几何状态」的操作放行：focus / select / selectitem / 选中 / 聚焦。
click / invoke / 拖拽仍按 MEDIUM 抬级，标题栏拖拽防护不回退；关闭簇、系统菜单
图标不参与豁免。
"""
import pytest

from ai_action_guard.models import RiskLevel
from ai_action_guard.uia import ElementRef, build_action
from ai_action_guard.zones import (Zone, judge_zone_risk, window_zones)

WIN = (100, 100, 900, 700)
_RANK = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}


def _ref(idx, name, ctype, rect, pid=100, rid=None):
    return ElementRef(idx=idx, name=name, control_type=ctype, pid=pid,
                      runtime_id=tuple(rid or (1, idx)), rect=rect)


# 标题栏带内（window_rect=(100,100,900,700)，标题栏高约 48）的标签页
TAB = _ref(1, "文档1", "TabItem", (200, 110, 320, 140))
# 标题栏带内的关闭按钮
CLOSE = _ref(2, "关闭", "Button", (860, 105, 890, 125))
# 系统菜单图标
SYSICON = _ref(3, "系统菜单", "MenuItem", (105, 110, 140, 140))


def _build(ref, op, zones):
    return build_action("切换标签页", op, ref, zones=zones)


def _baseline(ref, op):
    """同一元素在不带区域库时的风险级，作为"是否被区域抬级"的对照。"""
    return _build(ref, op, None).metadata["risk_hint"]


class TestTagbarExempt:
    @pytest.mark.parametrize("op", ["select", "focus", "selectitem",
                                    "SelectionItem_Select", "选中", "聚焦"])
    def test_exempt_ops_not_raised(self, op):
        """白名单内的操作命中标题栏带：风险级与无区域时一致，且不要二次确认。"""
        zones = window_zones(WIN)
        a = _build(TAB, op, zones)
        assert _RANK[a.metadata["risk_hint"]] == _RANK[_baseline(TAB, op)]
        assert a.metadata.get("require_second_confirm") is not True
        assert a.metadata["zone_op_exempt"] is True
        assert "豁免" in a.metadata["zone_op_exempt_reason"]

    @pytest.mark.parametrize("op", ["click", "invoke", "drag", "双击", "最大化"])
    def test_non_exempt_ops_still_raised(self, op):
        """click/invoke/拖拽等仍按标题栏区域抬级，防护不回退。"""
        zones = window_zones(WIN)
        a = _build(TAB, op, zones)
        assert _RANK[a.metadata["risk_hint"]] >= _RANK[RiskLevel.MEDIUM]
        assert "zone_op_exempt" not in a.metadata
        assert "标题栏" in a.metadata["zone_name"]

    def test_close_cluster_never_exempt(self):
        """关闭簇不参与豁免：即便 op 在白名单里，也是 HIGH + 二次确认。"""
        zones = window_zones(WIN)
        a = _build(CLOSE, "select", zones)
        assert a.metadata["risk_hint"] == RiskLevel.HIGH
        assert a.metadata.get("require_second_confirm") is True
        assert "关闭簇" in a.metadata["zone_name"]
        assert "zone_op_exempt" not in a.metadata

    def test_system_menu_zone_not_exempt(self):
        """系统菜单图标区不带豁免名单，select 也照旧抬级。"""
        zones = window_zones(WIN)
        a = _build(SYSICON, "select", zones)
        assert "zone_op_exempt" not in a.metadata
        assert a.metadata["zone_name"]

    def test_op_none_keeps_legacy_behaviour(self):
        """不传 op 时行为与改造前完全一致（向后兼容）。"""
        zones = window_zones(WIN)
        a = build_action("点击标题栏", "invoke", TAB, zones=zones)
        assert _RANK[a.metadata["risk_hint"]] >= _RANK[RiskLevel.MEDIUM]
        assert "zone_op_exempt" not in a.metadata

    def test_whitelist_does_not_contain_dangerous_ops(self):
        """白名单必须是白名单：不得混入 click/invoke/close/drag。"""
        tabbar = [z for z in window_zones(WIN) if "标题栏" in z.name][0]
        banned = {"click", "invoke", "close", "drag", "doubleclick",
                  "maximize", "minimize", "关闭", "双击", "最大化"}
        assert not banned & {o.lower() for o in tabbar.op_exempt}


class TestJudgeZoneRiskOp:
    def test_exempt_returns_none_with_reason(self):
        zones = window_zones(WIN)
        risk, reason, hit = judge_zone_risk(zones, rect=(200, 110, 320, 140),
                                            op="select")
        assert risk is None
        assert hit is not None and "标题栏" in hit.name
        assert "豁免" in reason

    def test_non_exempt_returns_severity(self):
        zones = window_zones(WIN)
        risk, reason, hit = judge_zone_risk(zones, rect=(200, 110, 320, 140),
                                            op="click")
        assert risk == RiskLevel.MEDIUM
        assert "标题栏" in reason

    def test_op_not_in_exempt_list_untouched(self):
        """自定义区域不填 op_exempt 时，任何 op 都不改变判定。"""
        z = Zone("测试区", (0, 0, 100, 100), RiskLevel.HIGH, "测试", True)
        assert judge_zone_risk([z], rect=(10, 10, 50, 50), op="select")[0] == RiskLevel.HIGH

    def test_op_normalization(self):
        """大小写/空格/下划线不敏感。"""
        z = Zone("测试区", (0, 0, 100, 100), RiskLevel.HIGH, "测试", True,
                 ("Select_Item",))
        assert judge_zone_risk([z], rect=(10, 10, 50, 50), op=" selectitem ")[0] is None
        assert judge_zone_risk([z], rect=(10, 10, 50, 50), op="SELECT_ITEM")[0] is None

    def test_to_dict_carries_op_exempt(self):
        tabbar = [z for z in window_zones(WIN) if "标题栏" in z.name][0]
        assert "select" in tabbar.to_dict()["op_exempt"]


class TestExemptKeepsAuditTrail:
    def test_metadata_records_op_and_zone(self):
        zones = window_zones(WIN)
        a = _build(TAB, "select", zones)
        assert a.metadata["zone_op_exempt_op"] == "select"
        assert a.metadata["zone_name"]
        assert a.metadata["zone_severity"] == RiskLevel.MEDIUM.value
        assert "豁免" in a.metadata["risk_reason"]

    def test_exempt_does_not_lower_existing_risk(self):
        """豁免只是"不抬级"，不能把元素名已经判出的风险拉低。"""
        zones = window_zones(WIN)
        tab = _ref(9, "删除全部文件", "TabItem", (200, 110, 320, 140))
        a = _build(tab, "select", zones)
        assert _RANK[a.metadata["risk_hint"]] == _RANK[_baseline(tab, "select")]

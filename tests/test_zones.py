"""敏感区域矩形库（zones）离线单测。"""
import pytest

from ai_action_guard.models import RiskLevel
from ai_action_guard.zones import (Zone, judge_zone_risk, merge_zones,
                                   screen_corner_zones, taskbar_zones,
                                   window_zones, zone_at, zone_for_rect)

SCREEN = (0, 0, 1920, 1080)


class TestZoneBasics:
    def test_contains(self):
        z = Zone("t", (10, 10, 20, 20))
        assert z.contains(10, 10)
        assert not z.contains(20, 10)      # 右下开区间
        assert not z.contains(9, 10)

    def test_intersects(self):
        z = Zone("t", (10, 10, 20, 20))
        assert z.intersects((15, 15, 25, 25))
        assert z.intersects((0, 0, 11, 11))     # 只压到一角也算
        assert not z.intersects((20, 20, 30, 30))   # 仅边界相接不算

    def test_to_dict(self):
        d = Zone("t", (1, 2, 3, 4), RiskLevel.MEDIUM, "note").to_dict()
        assert d["name"] == "t" and d["rect"] == [1, 2, 3, 4]
        assert d["severity"] == "medium" and d["note"] == "note"


class TestTaskbarZones:
    def test_no_geometry_no_zones(self):
        assert taskbar_zones() == []

    def test_start_button_and_tray(self):
        zones = taskbar_zones(screen=SCREEN)
        assert zone_at(zones, 10, 1060).name == "任务栏-开始按钮"
        z = zone_at(zones, 1910, 1060)
        assert z is not None and z.name == "任务栏-系统托盘"
        assert z.severity == RiskLevel.HIGH

    def test_explicit_taskbar_rect(self):
        zones = taskbar_zones(taskbar=(0, 1000, 1000, 1040))
        assert zone_at(zones, 500, 1020) is None      # 中段无敏感区域
        assert zone_at(zones, 5, 1020).name == "任务栏-开始按钮"

    def test_screen_corner(self):
        zones = screen_corner_zones(SCREEN)
        assert zone_at(zones, 1900, 10).name == "屏幕-右上角"
        assert zone_at(zones, 10, 10) is None


class TestWindowZones:
    WIN = (100, 100, 900, 700)

    def test_close_cluster(self):
        zones = window_zones(self.WIN)
        hit = zone_for_rect(zones, (860, 105, 890, 125))
        assert hit is not None and "关闭簇" in hit.name
        assert hit.severity == RiskLevel.HIGH
        assert hit.second_confirm is True

    def test_titlebar_drag_is_medium(self):
        zones = window_zones(self.WIN)
        hit = zone_for_rect(zones, (300, 105, 400, 125))
        assert hit is not None and "标题栏" in hit.name
        assert hit.severity == RiskLevel.MEDIUM
        assert hit.second_confirm is False

    def test_body_is_not_zone(self):
        zones = window_zones(self.WIN)
        assert zone_for_rect(zones, (300, 400, 500, 500)) is None

    def test_zero_area_rect_ignored(self):
        zones = window_zones(self.WIN)
        assert zone_for_rect(zones, (0, 0, 0, 0)) is None
        assert zone_for_rect(zones, ()) is None

    def test_degenerate_window(self):
        assert window_zones((10, 10, 10, 10)) == []


class TestJudgeZoneRisk:
    def test_hit_returns_severity_and_reason(self):
        zones = window_zones((100, 100, 900, 700))
        risk, reason, zone = judge_zone_risk(zones, rect=(860, 105, 890, 125))
        assert risk == RiskLevel.HIGH
        assert "关闭簇" in reason
        assert zone is not None

    def test_miss_returns_none(self):
        zones = window_zones((100, 100, 900, 700))
        risk, reason, zone = judge_zone_risk(zones, rect=(300, 400, 500, 500))
        assert risk is None and reason == "" and zone is None

    def test_point_fallback(self):
        zones = taskbar_zones(screen=SCREEN)
        risk, _, zone = judge_zone_risk(zones, point=(1910, 1060))
        assert risk == RiskLevel.HIGH and zone.name == "任务栏-系统托盘"

    def test_take_higher_of_rect_and_point(self):
        zones = merge_zones(
            window_zones((100, 100, 900, 700)),
            [Zone("实测区", (0, 0, 500, 500), RiskLevel.LOW, "", False)],
        )
        # rect 命中 LOW 区，point 命中 HIGH 关闭簇 → 取 HIGH
        risk, _, zone = judge_zone_risk(zones, rect=(10, 10, 20, 20), point=(870, 110))
        assert risk == RiskLevel.HIGH and "关闭簇" in zone.name


class TestMergeZones:
    def test_dedupe_and_order(self):
        a = [Zone("x", (0, 0, 10, 10))]
        b = [Zone("x", (0, 0, 10, 10)), Zone("y", (20, 20, 30, 30))]
        merged = merge_zones(a, b)
        assert [z.name for z in merged] == ["x", "y"]

    def test_none_groups(self):
        assert merge_zones(None, [Zone("x", (0, 0, 1, 1))], None)[0].name == "x"

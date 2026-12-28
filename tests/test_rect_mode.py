"""矩形坐标系语义：快照 (l,t,w,h) 与区域库 (l,t,r,b) 必须显式归一。"""
from ai_action_guard.models import RiskLevel
from ai_action_guard.uia import ElementRef, build_action
from ai_action_guard.zones import window_zones

WIN = (100, 100, 900, 700)          # 窗口 (l,t,r,b)
CLOSE_LTBR = (860, 105, 890, 125)   # 关闭按钮真实 (l,t,r,b)


def _ref(rect, mode="ltbr", name="关闭", ctype="Button"):
    return ElementRef(idx=1, name=name, control_type=ctype, pid=100,
                      runtime_id=(1, 1), rect=rect, rect_mode=mode)


class TestRectMode:
    def test_default_is_ltbr(self):
        assert ElementRef(idx=1, name="x", control_type="Button", pid=1,
                          runtime_id=(1,)).rect_mode == "ltbr"

    def test_ltbr_passthrough(self):
        assert _ref(CLOSE_LTBR).as_ltbr() == CLOSE_LTBR

    def test_xywh_converted(self):
        r = _ref((860, 105, 30, 20), mode="xywh")
        assert r.as_ltbr() == (860, 105, 890, 125)

    def test_xywh_alias_ltwh(self):
        assert _ref((860, 105, 30, 20), mode="ltwh").as_ltbr() == (860, 105, 890, 125)

    def test_degenerate_rect(self):
        assert _ref((0, 0, 0, 0), mode="xywh").as_ltbr() == (0, 0, 0, 0)

    def test_wrong_length_rect(self):
        r = ElementRef(idx=1, name="x", control_type="Button", pid=1,
                       runtime_id=(1,), rect=(1, 2), rect_mode="xywh")
        assert r.as_ltbr() == (0, 0, 0, 0)

    def test_from_dict_keeps_mode(self):
        a = ElementRef.from_dict({"idx": 1, "name": "关闭", "type": "Button", "pid": 100,
                                  "runtime_id": [1, 1], "rect": [860, 105, 30, 20],
                                  "rect_mode": "xywh"})
        assert a.rect_mode == "xywh" and a.as_ltbr() == (860, 105, 890, 125)
        b = ElementRef.from_dict({"idx": 1, "name": "关闭", "type": "Button", "pid": 100,
                                  "runtime_id": [1, 1], "rect": [860, 105, 890, 125]})
        assert b.rect_mode == "ltbr" and b.as_ltbr() == CLOSE_LTBR


class TestZoneJudgeUsesNormalizedRect:
    def test_xywh_close_button_hits_zone(self):
        """若把 (l,t,w,h) 直接当 (l,t,r,b)，右边界会变成 30 → 判不到关闭簇。"""
        zones = window_zones(WIN)
        a = build_action("点击关闭按钮", "invoke", _ref((860, 105, 30, 20), mode="xywh"),
                         zones=zones)
        assert a.metadata["risk_hint"] == RiskLevel.HIGH
        assert a.metadata.get("require_second_confirm") is True
        assert a.metadata["ui_rect_mode"] == "xywh"
        assert a.metadata["ui_rect_ltbr"] == [860, 105, 890, 125]

    def test_ltbr_close_button_hits_zone(self):
        zones = window_zones(WIN)
        a = build_action("点击关闭按钮", "invoke", _ref(CLOSE_LTBR), zones=zones)
        assert a.metadata["risk_hint"] == RiskLevel.HIGH
        assert a.metadata["ui_rect_ltbr"] == list(CLOSE_LTBR)

    def test_body_element_not_in_zone_both_modes(self):
        zones = window_zones(WIN)
        for mode, rect in (("ltbr", (400, 400, 470, 430)), ("xywh", (400, 400, 70, 30))):
            a = build_action("聚焦正文", "focus", _ref(rect, mode=mode, name="正文",
                                                      ctype="Edit"), zones=zones)
            assert a.metadata.get("zone_name") is None
            assert a.metadata["risk_hint"] == RiskLevel.LOW

    def test_empty_rect_leaves_risk_unchanged(self):
        zones = window_zones(WIN)
        a = build_action("点击关闭按钮", "invoke", _ref((0, 0, 0, 0), mode="xywh"),
                         zones=zones)
        assert a.metadata.get("zone_name") is None
        assert a.metadata.get("require_second_confirm") is None

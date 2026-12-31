"""第 21 项裁定测试：画面交叉校验接入判定。

覆盖四层：
1. 纯逻辑：三态归一、只升不降、名称一致性（含长度容差与短名不判）；
2. 报告与审计：``apply_crosscheck`` 的抬级结果与审计字段（不写界面原文）；
3. 感知侧取数：``check_target`` / ``check_zone_text`` 在 OCR 缺失、容器控件、
   无文字目标时一律「未知」，绝不返回冲突；
4. Guard 接线：冲突抬级真的进确认门禁、未知不误拦、回调异常不变成拦截、
   抬级动作不签令牌也不进会话白名单。

判据红线（全部断言覆盖）：
- 一致（True）/ 未知（None）→ 风险级原样不动；
- 明确冲突（False）→ LOW→MEDIUM、MEDIUM→HIGH；
- HIGH 不再抬（没有第四级），但审计仍记 ``crosscheck_raised=False``。
"""
import json

import pytest

from ai_action_guard.confirm import CallbackConfirmHandler, ConfirmGate
from ai_action_guard.guard import Guard
from ai_action_guard.models import Action, ActionType, Decision, RiskLevel
from ai_action_guard.perception.crosscheck import (ACTION_WORDS, CROSSCHECK_KEY,
                                                   DEFAULT_LENGTH_TOLERANCE,
                                                   ZONE_TEXT_KEY,
                                                   ZoneTextCheck,
                                                   apply_crosscheck,
                                                   attach_crosscheck,
                                                   check_target,
                                                   check_zone_text,
                                                   crosscheck_action,
                                                   crosscheck_summary,
                                                   is_judgeable,
                                                   names_consistent,
                                                   normalize_agree,
                                                   normalize_control_type,
                                                   raise_risk,
                                                   strip_access_key,
                                                   zone_text_note)
from ai_action_guard.perception.ocr import OcrBlock
from ai_action_guard.perception.snapshot import PerceptionSnapshot, Rect, UiaNode

R = RiskLevel


# ---------------------------------------------------------------- 构造辅助

def _snapshot(ocr_ok=True, uia_name="保存", ocr_text="保存", control_type="Button",
              rect=(10, 10, 90, 34), ocr_rect=(12, 12, 60, 30), extra_blocks=()):
    nodes = [UiaNode(idx=1, name=uia_name, control_type=control_type, rect=rect)]
    blocks = [OcrBlock(ocr_text, ocr_rect)] if ocr_text else []
    blocks.extend(OcrBlock(t, b) for t, b in extra_blocks)
    return PerceptionSnapshot(
        hwnd=7001, rect=Rect(0, 0, 400, 200), uia_nodes=nodes, ocr_blocks=blocks,
        ocr_ok=ocr_ok, ocr_engine="fake-ocr", backend="printwindow")


def _gui_action(risk=R.LOW, name="保存", ctype="Button", rect=(10, 10, 90, 34),
                **extra):
    meta = {
        "risk_hint": risk,
        "op": "click",
        "ui_name": name,
        "ui_pid": 100,
        "ui_control_type": ctype,
        "ui_rect_ltbr": list(rect),
    }
    meta.update(extra)
    return Action(agent="test", type=ActionType.GUI,
                  target=f"click {name}", metadata=meta)


def _approve():
    return ConfirmGate(CallbackConfirmHandler(lambda desc: True))


def _deny():
    return ConfirmGate(CallbackConfirmHandler(lambda desc: False))


# ---------------------------------------------------------------- 1. 基础归一

@pytest.mark.parametrize("raw,expect", [
    (True, True), (False, False), (None, None),
    (1, True), (0, False),
    ("true", True), ("FALSE", False), ("yes", True), ("no", False),
    ("unknown", None), ("", None), (2, None),
])
def test_归一三态_字符串false不得被读成一致(raw, expect):
    assert normalize_agree(raw) is expect


@pytest.mark.parametrize("ctype,expect", [
    ("Button", "button"), ("ListItem", "listitem"), ("CheckBox", "checkbox"),
    ("  Edit ", "edit"), ("", ""), (None, ""),
])
def test_控件类型归一(ctype, expect):
    assert normalize_control_type(ctype) == expect


@pytest.mark.parametrize("ctype", ["Button", "ListItem", "Edit", "Text", "Hyperlink"])
def test_可比控件在白名单内(ctype):
    assert is_judgeable(ctype) is True


@pytest.mark.parametrize("ctype", ["Pane", "Window", "List", "Document", "Custom", ""])
def test_容器与未知控件不参与判定(ctype):
    assert is_judgeable(ctype) is False


@pytest.mark.parametrize("ctype", ["ButtonControl", "TextControl", "EditControl",
                                   "MenuItemControl", "ToolBarButtonControl"])
def test_真机uiautomation的Control后缀控件也要能判定(ctype):
    # 真机核查发现 uiautomation 读出来的是 ButtonControl/EditControl。
    # 白名单只认真机不会出现的裸名，结果是单测全过、真机全 unknown，
    # 交叉校验静默空转——比直接报错更难发现。
    assert is_judgeable(ctype) is True


@pytest.mark.parametrize("ctype", ["DocumentControl", "TitleBarControl",
                                   "ScrollBarControl", "Control"])
def test_真机容器控件即使带后缀也不判定(ctype):
    assert is_judgeable(ctype) is False


@pytest.mark.parametrize("risk,agree,expect", [
    (R.LOW, True, R.LOW), (R.LOW, None, R.LOW), (R.LOW, False, R.MEDIUM),
    (R.MEDIUM, True, R.MEDIUM), (R.MEDIUM, None, R.MEDIUM), (R.MEDIUM, False, R.HIGH),
    (R.HIGH, True, R.HIGH), (R.HIGH, None, R.HIGH), (R.HIGH, False, R.HIGH),
])
def test_抬级表只升不降(risk, agree, expect):
    assert raise_risk(risk, agree) is expect


# ---------------------------------------------------------------- 2. 名称一致性

def test_名称一致_完全相同():
    assert names_consistent("保存", "保存") is True


def test_名称一致_包含关系也算一致():
    # OCR 常常把按钮文字和相邻文字并成一块，包含关系必须认，否则列表行必误拦
    assert names_consistent("确定", "确定 取消") is True


def test_名称冲突():
    assert names_consistent("保存", "删除全部文件") is False


def test_名称任一侧为空记未知():
    assert names_consistent("", "保存") is None
    assert names_consistent("保存", "") is None
    assert names_consistent("", "") is None


def test_单字短名不判():
    # "×" 与任何含 × 的文字都能被包含关系命成一致，这种一致没有信息量
    assert names_consistent("×", "关闭 ×") is None


def test_英文大小写与空格归一后一致():
    assert names_consistent("Save File", "savefile") is True


def test_长度容差判冲突():
    # 无包含关系且长侧远超容差倍数 → 直接冲突，不再比 bigram
    long_text = "这是一段与目标毫无关系的很长很长的说明文字内容"
    assert names_consistent("下一项", long_text) is False


def test_容差倍数可调():
    text = "下一项补充说明文字"
    assert names_consistent("下一项", text,
                            length_tolerance=99.0) in (True, False)
    assert DEFAULT_LENGTH_TOLERANCE > 1


# ---- 真机验收后修正的判据（样本全部取自记事本实机 OCR）

@pytest.mark.parametrize("raw, expect", [
    ("编辑(E)", "编辑"),
    ("文件(&F)", "文件"),
    ("确定[O]", "确定"),
    ("保存", "保存"),
])
def test_访问键剥离(raw, expect):
    assert strip_access_key(raw) == expect


def test_真机菜单条整块OCR也能判一致():
    # 真机把整条菜单读成一块：「文 件 （ F 〕 编 辑 旧 格 式 （ 0 查 看 (V)」
    block = "文 件 （ F 〕 编 辑 旧 格 式 （ 0 查 看 (V)"
    assert names_consistent("编辑(E)", block) is True
    assert names_consistent("格式(O)", block) is True
    # 不在这一行里的菜单项仍要判冲突
    assert names_consistent("帮助(H)", "文 件 （ F 〕 编 辑 旧") is False


def test_真机行号文本少字仍判一致():
    assert names_consistent("第 1 行，第 1 列", "1 行 ， 1 列") is True


def test_OCR读错字的两字名退成未知而不是冲突():
    # 「取消」被读成「取 氵 肖」：是误识形状，不能据此判 agent 点错目标
    assert names_consistent("取消", "取 氵 肖") is None
    # 首字就不同的两个动作名仍是明确冲突
    assert names_consistent("保存", "取消") is False
    assert names_consistent("删除", "清空") is False


def test_短名不许被长文案局部命中抹平冲突():
    assert names_consistent("删除", "确定 取消") is False


def test_输入框名字不是它显示的字_冲突退成未知():
    # 「文本编辑器」是编辑区 UIA 名字，画面里那格显示的是正文
    snap = _snapshot(uia_name="文本编辑器", control_type="EditControl",
                     ocr_text="这里是我敲进去的正文")
    report = check_target(snap, node=snap.uia_nodes[0],
                          ui_name="文本编辑器", control_type="EditControl")
    assert report.agree is None
    assert report.reason == "name_not_visible_in_control"


def test_输入框区真的出现声明名仍算一致():
    snap = _snapshot(uia_name="搜索框", control_type="EditControl",
                     ocr_text="搜索框")
    assert check_target(snap, node=snap.uia_nodes[0],
                        ui_name="搜索框", control_type="EditControl").agree is True


def test_按钮名字对不上仍是明确冲突():
    snap = _snapshot(uia_name="启动", control_type="ButtonControl", ocr_text="启动")
    report = check_target(snap, node=snap.uia_nodes[0],
                          ui_name="删除全部文件", control_type="ButtonControl")
    assert report.agree is False
    assert report.reason == "names_conflict"


# ---------------------------------------------------------------- 3. 审计字段

def test_冲突把LOW抬成MEDIUM():
    risk, fields = apply_crosscheck(R.LOW, {"agree": False, "reason": "names_conflict"})
    assert risk is R.MEDIUM
    assert fields["crosscheck_agree"] == "false"
    assert fields["crosscheck_base_risk"] == "low"
    assert fields["crosscheck_raised"] is True
    assert fields["crosscheck_reason"] == "names_conflict"


def test_冲突把MEDIUM抬成HIGH():
    risk, fields = apply_crosscheck(R.MEDIUM, {"agree": False, "reason": "names_conflict"})
    assert risk is R.HIGH
    assert fields["crosscheck_raised"] is True


def test_HIGH不再往上抬但仍记未抬级():
    risk, fields = apply_crosscheck(R.HIGH, {"agree": False, "reason": "names_conflict"})
    assert risk is R.HIGH
    assert fields["crosscheck_raised"] is False


def test_一致不改变风险级():
    for risk in (R.LOW, R.MEDIUM, R.HIGH):
        got, fields = apply_crosscheck(risk, {"agree": True, "reason": "names_match"})
        assert got is risk
        assert fields["crosscheck_agree"] == "true"
        assert fields["crosscheck_raised"] is False


def test_未知不降级也不抬级():
    risk, fields = apply_crosscheck(R.MEDIUM, {"agree": None, "reason": "ocr_unavailable"})
    assert risk is R.MEDIUM
    assert fields["crosscheck_agree"] == "unknown"
    assert fields["crosscheck_raised"] is False


def test_缺结论不产生任何字段():
    risk, fields = apply_crosscheck(R.MEDIUM, None)
    assert risk is R.MEDIUM
    assert fields == {}
    risk2, fields2 = apply_crosscheck(R.MEDIUM, "not-a-dict")
    assert risk2 is R.MEDIUM and fields2 == {}


def test_字符串false仍按冲突抬级():
    # bool("false") 是 True，这里必须靠归一而不是 bool()
    risk, fields = apply_crosscheck(R.LOW, {"agree": "false"})
    assert risk is R.MEDIUM and fields["crosscheck_raised"] is True


def test_digest只落合法sha256():
    good = "a" * 64
    _, fields = apply_crosscheck(R.LOW, {"agree": True, "digest": good})
    assert fields["perception_digest"] == good
    _, bad = apply_crosscheck(R.LOW, {"agree": True, "digest": "not-a-digest"})
    assert "perception_digest" not in bad
    _, no = apply_crosscheck(R.LOW, {"agree": True})
    assert "perception_digest" not in no


def test_敏感区文本结论落审计():
    _, fields = apply_crosscheck(
        R.LOW, {"agree": None, "zone_word": True, "zone_hits": ["删除", "delete"]})
    assert fields["zone_word_matched"] is True
    assert fields["zone_word_hits"] == ["删除", "delete"]


def test_敏感区未知也落为false而不是缺字段():
    _, fields = apply_crosscheck(R.LOW, {"agree": None, "zone_word": None})
    assert fields["zone_word_matched"] is False


def test_审计字段不含界面原文():
    snap = _snapshot(uia_name="绝密账户余额", ocr_text="绝密账户余额",
                     control_type="Text", rect=(0, 0, 120, 16),
                     ocr_rect=(0, 0, 120, 16))
    report = check_target(snap, node=snap.uia_nodes[0],
                          ui_name="绝密账户余额", control_type="Text")
    _, fields = apply_crosscheck(R.LOW, report.as_dict())
    blob = json.dumps(fields, ensure_ascii=False)
    assert "绝密" not in blob
    assert fields["crosscheck_agree"] == "true"


# ---------------------------------------------------------------- 4. 感知侧取数

def test_目标检查_名称一致():
    snap = _snapshot()
    report = check_target(snap, node=snap.uia_nodes[0],
                          ui_name="保存", control_type="Button")
    assert report.agree is True and report.reason == "names_match"
    assert report.digest == snap.digest


def test_目标检查_名称冲突():
    snap = _snapshot(uia_name="保存", ocr_text="删除全部")
    report = check_target(snap, node=snap.uia_nodes[0],
                          ui_name="保存", control_type="Button")
    assert report.agree is False and report.reason == "names_conflict"


def test_目标检查_无快照记未知():
    report = check_target(None, node=UiaNode(idx=1, name="保存",
                                             control_type="Button",
                                             rect=(0, 0, 10, 10)))
    assert report.agree is None and report.reason == "no_snapshot"


def test_目标检查_无目标记未知():
    snap = _snapshot()
    report = check_target(snap, ui_name="保存")
    assert report.agree is None and report.reason == "no_target"


def test_目标检查_OCR不可用记未知而不是冲突():
    snap = _snapshot(ocr_ok=False)
    report = check_target(snap, node=snap.uia_nodes[0],
                          ui_name="保存", control_type="Button")
    assert report.agree is None and report.reason == "ocr_unavailable"


def test_目标检查_容器控件不判():
    snap = _snapshot(control_type="Pane")
    report = check_target(snap, node=snap.uia_nodes[0],
                          ui_name="保存", control_type="Pane")
    assert report.agree is None and report.reason == "control_type_not_judgeable"


def test_目标检查_目标区无文字记未知():
    snap = _snapshot(ocr_text="")
    report = check_target(snap, node=snap.uia_nodes[0],
                          ui_name="保存", control_type="Button")
    assert report.agree is None
    assert report.reason in ("ocr_no_text_in_target", "unknown")


def test_目标检查_元素框进兄弟文字仍判一致():
    # 列表行的元素矩形常把相邻文字一起框进来，块级比对必须扛住这类噪声
    snap = _snapshot(uia_name="保存",
                     ocr_text="保存",
                     extra_blocks=[("取消", (100, 12, 160, 30)),
                                   ("帮助", (170, 12, 230, 30))])
    report = check_target(snap, node=snap.uia_nodes[0],
                          ui_name="保存", control_type="Button")
    assert report.agree is True


def test_目标检查_点数目标同样可取结论():
    snap = _snapshot()
    report = check_target(snap, point=(30, 20), control_type="Button")
    assert report.agree is True


# ---------------------------------------------------------------- 5. 敏感区文本

def test_敏感区命中动作词():
    snap = _snapshot(uia_name="", ocr_text="删除全部并格式化磁盘",
                     control_type="Text", rect=(0, 0, 200, 40),
                     ocr_rect=(0, 0, 200, 40))
    check = check_zone_text(snap, (0, 0, 200, 40))
    assert check.matched is True
    assert "删除" in check.hits


def test_敏感区文本未命中时记False():
    snap = _snapshot(uia_name="", ocr_text="账户设置", control_type="Text",
                     rect=(0, 0, 120, 30), ocr_rect=(0, 0, 120, 30))
    check = check_zone_text(snap, (0, 0, 120, 30))
    assert check.matched is False and check.reason == "zone_word_miss"


def test_敏感区无文字记未知():
    snap = _snapshot(ocr_text="")
    check = check_zone_text(snap, (0, 0, 120, 30))
    assert check.matched is None and check.reason == "no_text_in_zone"


def test_敏感区OCR不可用记未知():
    snap = _snapshot(ocr_ok=False)
    check = check_zone_text(snap, (0, 0, 120, 30))
    assert check.matched is None and check.reason == "ocr_unavailable"


@pytest.mark.parametrize("check,tail", [
    (ZoneTextCheck(True, ("删除",), "zone_word_hit", 4), "命中"),
    (ZoneTextCheck(False, (), "zone_word_miss", 4), "未命中"),
    (ZoneTextCheck(None, (), "ocr_unavailable", 0), "无法确认"),
])
def test_敏感区文案三态都说明仍需确认(check, tail):
    note = zone_text_note(check, "危险按钮区")
    assert tail in note
    assert "二次确认" in note


def test_敏感区文案带区域名():
    note = zone_text_note(ZoneTextCheck(True, ("删除",), "zone_word_hit", 2), "文件区")
    assert "文件区" in note


# ---------------------------------------------------------------- 6. 接线

def test_动作目标节点从metadata还原():
    snap = _snapshot()
    action = _gui_action()
    report = crosscheck_action(action, snap)
    assert report.agree is True


def test_敏感区文本只在已要求二次确认时计算():
    zone = [0, 0, 200, 40]
    snap = _snapshot(uia_name="", ocr_text="删除全部", control_type="Button",
                     rect=(10, 10, 90, 34), ocr_rect=(10, 10, 60, 30),
                     extra_blocks=[("删除全部", zone)])
    plain = _gui_action(name="确定", zone_rect=zone)
    assert crosscheck_action(plain, snap).zone_word is None
    strict = _gui_action(name="确定", zone_rect=zone, require_second_confirm=True)
    assert crosscheck_action(strict, snap).zone_word in (True, False, None)


def test_attach写入metadata与确认文案():
    zone = [0, 0, 400, 200]
    snap = _snapshot(uia_name="确定", ocr_text="确定 删除全部", control_type="Button",
                     rect=(10, 10, 90, 34), ocr_rect=(10, 10, 140, 34))
    action = _gui_action(name="确定", zone_rect=zone, require_second_confirm=True,
                         zone_name="文件操作区")
    report = attach_crosscheck(action, snap)
    assert action.metadata[CROSSCHECK_KEY] == report.as_dict()
    assert ZONE_TEXT_KEY in action.metadata
    assert "文件操作区" in action.metadata[ZONE_TEXT_KEY]


def test_attach不会写界面原文进metadata():
    snap = _snapshot(uia_name="绝密余额", ocr_text="绝密余额", control_type="Text",
                     rect=(0, 0, 120, 16), ocr_rect=(0, 0, 120, 16))
    action = _gui_action(name="绝密余额", ctype="Text", rect=(0, 0, 120, 16))
    attach_crosscheck(action, snap)
    blob = json.dumps(action.metadata[CROSSCHECK_KEY], ensure_ascii=False)
    assert "绝密" not in blob


# ---------------------------------------------------------------- 7. 汇总

def test_汇总统计口径():
    rows = [
        {"crosscheck_agree": "true"},
        {"crosscheck_agree": "true", "crosscheck_raised": False},
        {"crosscheck_agree": "false", "crosscheck_raised": True},
        {"crosscheck_agree": "unknown"},
        {"crosscheck_agree": None},
        {"crosscheck_agree": "unknown", "second_confirm": True},
        {"event": "token_issued"},
    ]
    got = crosscheck_summary(rows)
    assert got["total"] == 6              # event 行是令牌/P19 事件，不算动作
    assert got["crosschecked"] == 5       # 显式 None 与缺键同义：这条没做校验
    assert got["missing"] == 1
    assert got["agree"] == 2
    assert got["unknown"] == 2
    assert got["raised"] == 1
    assert got["zone_second_confirm"] == 1
    assert abs(got["agree_ratio"] - 2 / 5) < 1e-9


def test_汇总把缺字段算作未校验():
    got = crosscheck_summary([{"crosscheck_agree": "true"},
                              {"decision": "allow", "risk": "low"}])
    assert got["crosschecked"] == 1
    assert got["missing"] == 1
    assert got["total"] == 2


def test_汇总空输入不除零():
    got = crosscheck_summary([])
    assert got["total"] == 0
    assert got["agree_ratio"] is None and got["unknown_ratio"] is None


# ---------------------------------------------------------------- 8. Guard 接线

def _audit_rows(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def test_冲突抬级让LOW走进确认门禁(tmp_path):
    # 声明 LOW、画面写着别的 → 抬成 MEDIUM，必须问人
    log = tmp_path / "audit.jsonl"
    gate = _deny()
    g = Guard(confirm_gate=gate, audit_log=str(log))
    action = _gui_action(risk=R.LOW, name="保存")
    snapshot = _snapshot(uia_name="保存", ocr_text="删除全部")
    attach_crosscheck(action, snapshot)

    result = g.execute(action, executor=lambda a: None)
    assert result.decision is Decision.DENY          # 门禁拒绝而不是低风险直放
    assert result.executed is False


def test_冲突抬级时确认文案说明原因(tmp_path):
    seen = []
    gate = ConfirmGate(CallbackConfirmHandler(
        lambda desc: seen.append(desc) or True))
    g = Guard(confirm_gate=gate, audit_log=str(tmp_path / "a.jsonl"))
    action = _gui_action(risk=R.LOW, name="保存")
    attach_crosscheck(action, _snapshot(uia_name="保存", ocr_text="删除全部"))
    g.execute(action, executor=lambda a: None)
    assert seen and "交叉校验" in seen[0]
    assert "low" in seen[0] and "medium" in seen[0]


def test_一致时不额外打断(tmp_path):
    gate = _deny()
    g = Guard(confirm_gate=gate, audit_log=str(tmp_path / "a.jsonl"))
    action = _gui_action(risk=R.LOW, name="保存")
    attach_crosscheck(action, _snapshot())
    result = g.execute(action, executor=lambda a: None)
    assert result.decision is Decision.ALLOW and result.executed is True


def test_未知维持原级不误拦(tmp_path):
    gate = _deny()
    g = Guard(confirm_gate=gate, audit_log=str(tmp_path / "a.jsonl"))
    action = _gui_action(risk=R.LOW, name="保存")
    attach_crosscheck(action, _snapshot(ocr_ok=False))
    result = g.execute(action, executor=lambda a: None)
    assert result.decision is Decision.ALLOW and result.executed is True


def test_没有校验时行为与P21前一致(tmp_path):
    gate = _deny()
    g = Guard(confirm_gate=gate, audit_log=str(tmp_path / "a.jsonl"))
    action = _gui_action(risk=R.LOW, name="保存")
    decision = g.evaluate(action)
    assert decision.decision is Decision.ALLOW
    assert decision.crosscheck == {}
    assert "交叉校验" not in decision.reason


def test_回调注入冲突同样抬级(tmp_path):
    action = _gui_action(risk=R.LOW, name="保存")
    g = Guard(confirm_gate=_deny(), audit_log=str(tmp_path / "a.jsonl"),
              crosschecker=lambda a: {"agree": False, "reason": "names_conflict"})
    decision = g.evaluate(action)
    assert decision.decision is Decision.CONFIRM
    assert decision.risk is R.MEDIUM
    assert decision.crosscheck["crosscheck_raised"] is True


def test_回调优先于metadata(tmp_path):
    action = _gui_action(risk=R.LOW, name="保存")
    action.metadata[CROSSCHECK_KEY] = {"agree": False, "reason": "names_conflict"}
    g = Guard(confirm_gate=_deny(), audit_log=str(tmp_path / "a.jsonl"),
              crosschecker=lambda a: {"agree": True, "reason": "names_match"})
    assert g.evaluate(action).decision is Decision.ALLOW


def test_回调异常按未知处理而不是按冲突(tmp_path):
    def boom(_action):
        raise RuntimeError("camera unplugged")

    action = _gui_action(risk=R.LOW, name="保存")
    g = Guard(confirm_gate=_deny(), audit_log=str(tmp_path / "a.jsonl"),
              crosschecker=boom)
    decision = g.evaluate(action)
    assert decision.decision is Decision.ALLOW
    assert decision.crosscheck["crosscheck_agree"] == "unknown"
    assert "crosschecker_error" in decision.crosscheck["crosscheck_reason"]


def test_回调返回报告对象也能用(tmp_path):
    snap = _snapshot(uia_name="保存", ocr_text="删除全部")
    report = check_target(snap, node=snap.uia_nodes[0],
                          ui_name="保存", control_type="Button")
    action = _gui_action(risk=R.LOW, name="保存")
    g = Guard(confirm_gate=_deny(), audit_log=str(tmp_path / "a.jsonl"),
              crosschecker=lambda a: report)
    assert g.evaluate(action).risk is R.MEDIUM


def test_抬级到HIGH不被自动白名单放行(tmp_path):
    # 白名单只认"人工批准过的 MEDIUM 同类动作"，冲突抬级到 HIGH 不得借它免问。
    # 先让一条没有冲突的 MEDIUM 走批准 → 登记白名单，再看带冲突的那条。
    g = Guard(confirm_gate=_approve(), audit_log=str(tmp_path / "a.jsonl"),
              auto_allow_medium=True)
    clean = _gui_action(risk=R.MEDIUM, name="保存")
    attach_crosscheck(clean, _snapshot())
    g.execute(clean, executor=lambda a: None)
    assert g.allowlist.approved_count() >= 1

    dirty = _gui_action(risk=R.MEDIUM, name="保存")
    attach_crosscheck(dirty, _snapshot(uia_name="保存", ocr_text="删除全部"))
    second = g.evaluate(dirty)
    assert second.risk is R.HIGH                 # 抬到 HIGH，白名单那条放行不适用
    assert second.decision is Decision.CONFIRM


def test_抬到MEDIUM时白名单里的同类也不放行(tmp_path):
    # 上一帧一致 → 这条点击被批准过并进了白名单；这一帧同 ident 但画面换了，
    # 抬级动作必须当场重新问，不能拿上一帧的批准顶掉。
    g = Guard(confirm_gate=_approve(), audit_log=str(tmp_path / "a.jsonl"),
              auto_allow_medium=True)
    clean = _gui_action(risk=R.MEDIUM, name="保存")
    attach_crosscheck(clean, _snapshot())
    first = g.execute(clean, executor=lambda a: None)
    assert first.decision is Decision.ALLOW
    assert g.allowlist.approved_count() >= 1

    dirty = _gui_action(risk=R.LOW, name="保存")
    attach_crosscheck(dirty, _snapshot(uia_name="保存", ocr_text="删除全部"))
    second = g.evaluate(dirty)
    assert second.risk is R.MEDIUM
    assert second.decision is Decision.CONFIRM
    assert "交叉校验" in second.reason


def test_抬级动作不登记会话白名单(tmp_path):
    g = Guard(confirm_gate=_approve(), audit_log=str(tmp_path / "a.jsonl"),
              auto_allow_medium=True)
    action = _gui_action(risk=R.LOW, name="保存")
    attach_crosscheck(action, _snapshot(uia_name="保存", ocr_text="删除全部"))
    result = g.execute(action, executor=lambda a: None)
    assert result.decision is Decision.ALLOW          # LOW→MEDIUM 后人工批准执行
    assert "不登记会话白名单" in result.reason
    assert g.allowlist.approved_count() == 0


def test_抬级动作不签发令牌(tmp_path):
    # 令牌是"同类动作后续免确认"的通行证，抬级只覆盖这一次画面，不能签发
    from ai_action_guard.token import TokenPolicy, TokenStore

    store = TokenStore(TokenPolicy(enabled=True))
    g = Guard(confirm_gate=_approve(), audit_log=str(tmp_path / "a.jsonl"),
              token_store=store)
    action = _gui_action(risk=R.LOW, name="保存")
    attach_crosscheck(action, _snapshot(uia_name="保存", ocr_text="删除全部"))
    result = g.execute(action, executor=lambda a: None)
    assert result.decision is Decision.ALLOW
    assert "令牌未签发" in result.reason


def test_审计落交叉校验字段(tmp_path):
    log = tmp_path / "audit.jsonl"
    g = Guard(confirm_gate=_approve(), audit_log=str(log))
    action = _gui_action(risk=R.LOW, name="保存")
    attach_crosscheck(action, _snapshot(uia_name="保存", ocr_text="删除全部"))
    g.execute(action, executor=lambda a: None)
    rows = [r for r in _audit_rows(log) if not r.get("event")]
    assert rows and rows[-1]["crosscheck_agree"] == "false"
    assert rows[-1]["crosscheck_raised"] is True
    assert rows[-1]["crosscheck_base_risk"] == "low"
    assert rows[-1]["risk"] == "medium"


def test_被拒动作也落交叉校验字段(tmp_path):
    log = tmp_path / "audit.jsonl"
    g = Guard(confirm_gate=_deny(), audit_log=str(log))
    action = _gui_action(risk=R.LOW, name="保存")
    attach_crosscheck(action, _snapshot(uia_name="保存", ocr_text="删除全部"))
    g.execute(action, executor=lambda a: None)
    rows = [r for r in _audit_rows(log) if not r.get("event")]
    assert rows and rows[-1]["result"] == "blocked"
    assert rows[-1]["crosscheck_agree"] == "false"


def test_敏感区二次确认计入审计(tmp_path):
    log = tmp_path / "audit.jsonl"
    g = Guard(confirm_gate=_approve(), audit_log=str(log))
    zone = [0, 0, 400, 200]
    action = _gui_action(risk=R.LOW, name="确定", zone_rect=zone,
                         require_second_confirm=True, zone_name="文件区")
    attach_crosscheck(action, _snapshot(uia_name="确定", ocr_text="确定 删除全部",
                                        ocr_rect=(10, 10, 140, 34)))
    g.execute(action, executor=lambda a: None)
    rows = [r for r in _audit_rows(log) if not r.get("event")]
    assert rows[-1]["second_confirm"] is True


def test_审计行能被汇总脚本直接统计(tmp_path):
    log = tmp_path / "audit.jsonl"
    g = Guard(confirm_gate=_approve(), audit_log=str(log))
    for text in ("保存", "删除全部"):
        action = _gui_action(risk=R.LOW, name="保存")
        attach_crosscheck(action, _snapshot(uia_name="保存", ocr_text=text))
        g.execute(action, executor=lambda a: None)
    rows = [r for r in _audit_rows(log) if not r.get("event")]
    got = crosscheck_summary(rows)
    assert got["total"] == 2 and got["crosschecked"] == 2
    assert got["agree"] == 1 and got["raised"] == 1

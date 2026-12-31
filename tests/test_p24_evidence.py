"""L1 收敛测试：``names_conflict`` 假阳性的负向证据门槛。

P22 验收里 5/89 = 5.6% 的 ``names_conflict`` 是假阳性，真机逐例剖析后是
**两个不同机制**，本文件的用例分别锁住它们：

1. **元素矩形为空**（离屏 / 被折叠 / 未布局）：``BoundingRectangle`` 是
   ``(0, 0, 0, 0)``，旧实现把查找范围退化成整窗，于是拿整个界面的文字去和
   一个离屏元素的名字比，必然判冲突。explorer 单窗 7 例假阳性里 5 例都是它。
   修正口径：元素在画面上没有区域 → ``agree=None`` / ``no_target_rect``。
2. **图标型按钮只被 OCR 认出一个字符**（「此电脑」读成 ``口``、「刷新」读成
   ``C``）：单个字符构不成"画面上写的是别的东西"这一陈述。
   修正口径：负向证据强度不足 → ``agree=None`` / ``weak_negative_evidence``。

判据红线（本文件重点守的）：**门槛只拦"一个字符"，不拦"一个控件名"**。
真实点错目标时，目标位置上至少读得到一个完整名字（≥2 字），那条拦截必须还在——
误报减少不能靠牺牲真拦截换来。
"""
from ai_action_guard.models import RiskLevel
from ai_action_guard.perception.crosscheck import (MIN_CONFLICT_BLOCKS,
                                                   MIN_CONFLICT_CHARS,
                                                   apply_crosscheck,
                                                   block_coverage,
                                                   check_target,
                                                   has_negative_evidence,
                                                   likely_ocr_misread,
                                                   negative_evidence_strength,
                                                   owns_block)
from ai_action_guard.perception.ocr import OcrBlock
from ai_action_guard.perception.snapshot import PerceptionSnapshot, Rect, UiaNode

R = RiskLevel

ZERO = (0, 0, 0, 0)


def _snapshot(uia_name="保存", control_type="Button", rect=(10, 10, 90, 34),
              ocr_text="保存", ocr_rect=(12, 12, 60, 30), extra_blocks=()):
    nodes = [UiaNode(idx=1, name=uia_name, control_type=control_type, rect=rect)]
    blocks = [OcrBlock(ocr_text, ocr_rect)] if ocr_text else []
    blocks.extend(OcrBlock(t, b) for t, b in extra_blocks)
    return PerceptionSnapshot(
        hwnd=7002, rect=Rect(0, 0, 400, 200), uia_nodes=nodes, ocr_blocks=blocks,
        ocr_ok=True, ocr_engine="fake-ocr", backend="printwindow")


# ---------------------------------------------------------------- 1. 空矩形

def test_空矩形元素判未知而不是冲突():
    # 真机复现：explorer 地址栏离屏 SplitButton，name 有值、rect 全 0
    snap = _snapshot(uia_name="AppData", control_type="SplitButtonControl",
                     rect=ZERO, ocr_text="此电脑 Windows 系统 C盘 用户")
    report = check_target(snap, node=snap.uia_nodes[0], ui_name="AppData",
                          control_type="SplitButtonControl")
    assert report.agree is None
    assert report.reason == "no_target_rect"


def test_空矩形不再退化成整窗():
    # 感知层直接给答案：没有区域就没有"这个元素写着什么"这一事实
    snap = _snapshot(uia_name="MarvisEngine", control_type="SplitButtonControl",
                     rect=ZERO, ocr_text="此电脑 Windows 系统 C盘 用户")
    fact = snap.resolve_target(snap.uia_nodes[0])
    assert fact.agree is None
    assert fact.reason == "no_target_rect"
    assert fact.name_from_ocr == ""          # 不把整窗文字当成它的画面事实
    assert fact.ocr_block_count == 0


def test_空矩形即使给了点也不按点改判():
    # 元素是声明侧的身份、点是落点；元素优先，两处判据不能各说一套。
    # 元素矩形为空时结论仍是"未知"——不能因为给了个点就把它判成冲突。
    snap = _snapshot(uia_name="用户", control_type="SplitButtonControl",
                     rect=ZERO, ocr_text="删除全部", ocr_rect=(40, 10, 120, 30))
    report = check_target(snap, node=snap.uia_nodes[0], point=(50, 20),
                          ui_name="用户", control_type="SplitButtonControl")
    assert report.agree is None
    assert report.reason == "no_target_rect"


def test_只有点没有元素时按点判():
    # 无元素（模型只报了落点）时仍要能判冲突，否则 C1 在这种入口上完全失效。
    # 点±pad 只是查找范围，不施加"块属于目标"的覆盖度判据。
    snap = _snapshot(uia_name="保存", control_type="Button",
                     ocr_text="删除全部", ocr_rect=(40, 10, 120, 30))
    report = check_target(snap, point=(50, 20), ui_name="保存",
                          control_type="Button")
    assert report.agree is False
    assert report.reason == "names_conflict"


def test_没有目标仍是no_target而不是no_target_rect():
    snap = _snapshot()
    assert check_target(snap, ui_name="保存").reason == "no_target"


# ---------------------------------------------------------------- 2. 单字符证据

def test_图标按钮只认出一个字判未知():
    # 真机复现：SplitButton「此电脑」矩形里 OCR 只认出一个「口」
    snap = _snapshot(uia_name="此电脑", control_type="SplitButtonControl",
                     rect=(333, 79, 410, 115), ocr_text="口",
                     ocr_rect=(334, 85, 356, 107))
    report = check_target(snap, node=snap.uia_nodes[0], ui_name="此电脑",
                          control_type="SplitButtonControl")
    assert report.agree is None
    assert report.reason == "weak_negative_evidence"


def test_单个英文字符也判未知():
    # 真机复现：Button「刷新"(F5)」矩形里 OCR 只认出一个「C」
    snap = _snapshot(uia_name='刷新"output"(F5)', control_type="ButtonControl",
                     rect=(244, 73, 292, 121), ocr_text="C",
                     ocr_rect=(259, 88, 277, 106))
    report = check_target(snap, node=snap.uia_nodes[0],
                          ui_name='刷新"output"(F5)',
                          control_type="ButtonControl")
    assert report.agree is None and report.reason == "weak_negative_evidence"


def test_单块短名的真实错位仍判冲突():
    # 红线：目标位置上写着「删除」、声明是「保存」——一块两字，证据够，必须抬级
    snap = _snapshot(uia_name="保存", ocr_text="删除", control_type="ButtonControl")
    report = check_target(snap, node=snap.uia_nodes[0], ui_name="保存",
                          control_type="ButtonControl")
    assert report.agree is False
    assert report.reason == "names_conflict"


def test_两个字的负向证据也够():
    snap = _snapshot(uia_name="确定", ocr_text="取消", control_type="ButtonControl")
    assert check_target(snap, node=snap.uia_nodes[0], ui_name="确定",
                        control_type="ButtonControl").agree is False


def test_弱控件豁免优先于证据门槛():
    # 输入框的豁免原因要保留它自己的名字，不能被证据门槛改写成 weak_negative_evidence
    snap = _snapshot(uia_name="文本编辑器", control_type="EditControl",
                     ocr_text="删除全部文件")
    report = check_target(snap, node=snap.uia_nodes[0], ui_name="文本编辑器",
                          control_type="EditControl")
    assert report.agree is None
    assert report.reason == "name_not_visible_in_control"


# ---------------------------------------------------------------- 3. 强度度量

def test_强度函数只数非空块():
    blocks = [OcrBlock("删除", (0, 0, 10, 10)),
              OcrBlock("", (0, 0, 10, 10)),
              OcrBlock("   ", (0, 0, 10, 10)),
              OcrBlock("取消", (0, 0, 10, 10))]
    assert negative_evidence_strength(blocks) == (2, 4)
    assert has_negative_evidence(blocks) is True


def test_强度函数对空列表返回零():
    assert negative_evidence_strength([]) == (0, 0)
    assert has_negative_evidence([]) is False


def test_门槛默认值只拦单字符():
    one = [OcrBlock("口", (0, 0, 10, 10))]
    two = [OcrBlock("删除", (0, 0, 10, 10))]
    assert (MIN_CONFLICT_BLOCKS, MIN_CONFLICT_CHARS) == (1, 2)
    assert has_negative_evidence(one) is False
    assert has_negative_evidence(two) is True


def test_门槛可显式收紧():
    blocks = [OcrBlock("删除", (0, 0, 10, 10))]
    assert has_negative_evidence(blocks, min_blocks=2, min_chars=6) is False
    both = [OcrBlock("删除", (0, 0, 10, 10)), OcrBlock("取消全部", (0, 0, 10, 10))]
    assert has_negative_evidence(both, min_blocks=2, min_chars=6) is True


# ---------------------------------------------------------------- 4. 审计口径

def test_弱证据走未知不抬级():
    risk, fields = apply_crosscheck(R.LOW, {"agree": None,
                                            "reason": "weak_negative_evidence"})
    assert risk is R.LOW
    assert fields["crosscheck_agree"] == "unknown"
    assert fields["crosscheck_raised"] is False
    assert fields["crosscheck_reason"] == "weak_negative_evidence"


def test_矩形缺失走未知不抬级():
    risk, fields = apply_crosscheck(R.MEDIUM, {"agree": None,
                                               "reason": "no_target_rect"})
    assert risk is R.MEDIUM
    assert fields["crosscheck_raised"] is False


def test_报告字段照旧不含界面原文():
    snap = _snapshot(uia_name="绝密账户", control_type="ButtonControl",
                     ocr_text="口")
    report = check_target(snap, node=snap.uia_nodes[0], ui_name="绝密账户",
                          control_type="ButtonControl")
    row = report.as_dict()
    assert row["agree"] is None
    assert row["reason"] == "weak_negative_evidence"
    assert "绝密" not in str(row)


# ---------------------------------------------------------------- 5. 块归属

def test_擦边块不算目标的证据():
    # 真机复现：记事本菜单项「系统」（33×33），相交到的块是窗口标题
    # 「p20_range.txt - 记事本」，覆盖比 0.09、块中心在矩形外
    snap = _snapshot(uia_name="系统", control_type="MenuItemControl",
                     rect=(353, 353, 386, 386), ocr_text="p20_range.txt - 记事本",
                     ocr_rect=(366, 352, 574, 376))
    report = check_target(snap, node=snap.uia_nodes[0], ui_name="系统",
                          control_type="MenuItemControl")
    assert report.agree is None
    assert report.reason == "negative_evidence_outside_target"


def test_覆盖度函数():
    block = OcrBlock("abcd", (0, 0, 100, 10))
    assert block_coverage(block, Rect(0, 0, 100, 10)) == 1.0
    assert block_coverage(block, Rect(50, 0, 150, 10)) == 0.5
    assert block_coverage(block, Rect(90, 0, 200, 10)) == 0.1
    assert block_coverage(block, Rect(200, 0, 300, 10)) == 0.0
    assert owns_block(block, Rect(0, 0, 100, 10)) is True
    assert owns_block(block, Rect(90, 0, 200, 10)) is False


def test_过半落在框内的块仍算证据():
    # taskmgr 的重叠 TextControl：块 0.63 落在框内，属于这个目标
    block = OcrBlock("田 运 行 新 亻", (1462, 687, 1557, 710))
    assert owns_block(block, Rect(1497, 686, 1587, 710)) is True


# ---------------------------------------------------------------- 6. OCR 误识

def test_首尾字被读错的多字名判未知():
    # 真机复现：「运行新任务」读成「田 运 行 新 亻」，中间三字连续正确
    assert likely_ocr_misread("运行新任务", "田 运 行 新 亻") is True
    snap = _snapshot(uia_name="运行新任务", control_type="ButtonControl",
                     rect=(1443, 662, 1605, 734), ocr_text="田 运 行 新 亻",
                     ocr_rect=(1462, 687, 1557, 710))
    report = check_target(snap, node=snap.uia_nodes[0], ui_name="运行新任务",
                          control_type="ButtonControl")
    assert report.agree is None


def test_不同动作名不判误识():
    # 红线：不同按钮名之间不该被"误识"规则抹平
    assert likely_ocr_misread("保存", "删除") is False
    assert likely_ocr_misread("确定", "取消") is False
    assert likely_ocr_misread("删除", "清空") is False
    snap = _snapshot(uia_name="运行新任务", control_type="ButtonControl",
                     rect=(1443, 662, 1605, 734), ocr_text="关闭窗口",
                     ocr_rect=(1462, 687, 1557, 710))
    assert check_target(snap, node=snap.uia_nodes[0], ui_name="运行新任务",
                        control_type="ButtonControl").agree is False
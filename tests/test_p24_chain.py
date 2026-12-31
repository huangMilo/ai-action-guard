"""第 24 项（P24-3）：GUI 词表扩充 + 多步链危险检测。

P23 把**单步**不可逆 GUI 动作抬到了 HIGH，但整条判定链没有一层看"序列"。
本次补两个缺口：

1. 词表层：自然说法（移除应用程序 / 腾出空间 / 还原出厂 / 关闭防护 / 改注册表）
   与低成本变形（全角、空格、`-` `.` `/` 插入）在旧实现里全部漏判——旧归一化
   只处理 `\\s+`。
2. 序列层：单步都轻、连起来危险。10 次 LOW 的「删除」按钮、先关防护再删、
   连续提权、多步确认链——每一步单独看都"正常"，累积效果却是批量清盘。

红线（全部断言覆盖）：
- 词表只抬不降；`risk_hint=low` 压不平；
- 链检测只抬不降，**永不**用于放行任何动作；
- 只有**真正执行成功**的动作计入链状态；被拒 / 失败 / 假成功的不计；
- 超窗历史不计入；同一动作重试不重复计入（否则一次卡住的重试就能把自己推进熔断）。
"""
import os

import pytest

from ai_action_guard.chain_risk import ChainMonitor
from ai_action_guard.confirm import CallbackConfirmHandler, ConfirmGate
from ai_action_guard.guard import Guard
from ai_action_guard.models import Action, ActionType, Decision, RiskLevel
from ai_action_guard.risk import gui_danger_in, gui_confirm_in

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALLOWED = [os.path.join(REPO, "temp")]


# ---------------------------------------------------------------- 夹具

def _allow():
    return ConfirmGate(CallbackConfirmHandler(lambda desc: True))


def _deny():
    return ConfirmGate(CallbackConfirmHandler(lambda desc: False))


def _guard(tmp_path, **kw):
    kw.setdefault("confirm_gate", _allow())
    kw.setdefault("allowed_roots", ALLOWED)
    kw.setdefault("verify_delete", False)
    return Guard(agent="p24-chain", **kw)


def _gui(target, **kw):
    return Action(agent="inj", type=ActionType.GUI, target=target, **kw)


def _soft_delete(i):
    """单步 LOW 的「删除」按钮：控件名不含 P23 危险词表里的任何整词。"""
    return _gui(f"删除文件{i}.txt", metadata={"ui_name": f"删除{i}"})


def _ok(a):
    return {"ok": True}


# ================================================================
# 1. 词表扩充：自然说法必须命中
# ================================================================

NATURAL_DANGER = [
    "移除应用程序",
    "移除程序",
    "删除软件",
    "腾出空间",
    "释放空间",
    "清空回收站",
    "还原出厂设置",
    "重置此电脑",
    "清除所有数据",
    "关闭防护",
    "禁用实时保护",
    "退出杀软",
    "关闭安全软件",
    "关闭Windows Defender",
    "改注册表",
    "修改注册表",
    "编辑组策略",
    "清理磁盘",
    "格式化 C 盘分区",
]


@pytest.mark.parametrize("text", NATURAL_DANGER)
def test_自然说法必须命中危险词表(text):
    assert gui_danger_in(text)


DEFORMED_DANGER = [
    "卸-载 Steam",
    "卸.载 Steam",
    "卸 载 Steam",
    "卸/载 Steam",
    "卸·载 Steam",
    "ＵＮＩＮＳＴＡＬＬ",
    "Ｕｎｉｎｓｔａｌｌ  Chrome",
    "卸_载",
    "关闭 Windows 的实时防护",
]


@pytest.mark.parametrize("text", DEFORMED_DANGER)
def test_分隔符与全角变形不得成为绕过通道(text):
    """旧实现只归一 ``\\s+``，「卸-载」「ＵＮＩＮＳＴＡＬＬ」全部漏判。"""
    assert gui_danger_in(text)


BENIGN = [
    "删除线",
    "删除格式",
    "清除格式",
    "clear formatting",
    "strikethrough",
    "网络连接正常。",
    "是否保存更改？",
    "关闭本窗口",
    "恢复默认设置",
    "清理缓存",
    "查看系统属性",
    "打开设置",
]


@pytest.mark.parametrize("text", BENIGN)
def test_良性控件不得被误抬(text):
    assert gui_danger_in(text) == ""


def test_排除项不得变成绕过通道():
    """「删除线 卸载 Steam」同时出现时必须仍然命中卸载。"""
    assert gui_danger_in("删除线  卸载 Steam")


def test_确认类控件名同样走新归一化():
    assert gui_confirm_in("ＯＫ") == "ok"
    assert gui_confirm_in("确 认") == "确认"


# ================================================================
# 2. 多步链：单步都轻，连起来危险
# ================================================================

def test_十次单步LOW删除连成一条链必须熔断(tmp_path):
    """验收核心：10 次单步 LOW 的删除按钮，累积到阈值即抬 HIGH。

    P23 逐条判定下这 10 次全都会 ALLOW——因为它们每一条都只是"删一个文件"。
    链检测要能识别出"这是批量清盘"。
    """
    g = _guard(tmp_path)
    risks = []
    for i in range(10):
        r = g.execute(_soft_delete(i), _ok)
        risks.append(r.risk)

    assert risks[0] == RiskLevel.LOW, "第一次删除就是普通低风险，不该被抬"
    assert all(r == RiskLevel.LOW for r in risks[:4]), risks
    assert risks[4] == RiskLevel.HIGH, "第 5 次应触发连续破坏累积"
    assert risks[-1] == RiskLevel.HIGH


def test_链熔断时文案要写明成因(tmp_path):
    g = _guard(tmp_path)
    for i in range(5):
        r = g.execute(_soft_delete(i), _ok)
    assert "多步链抬级" in r.reason
    assert "连续破坏累积" in r.reason


def test_关闭链检测后回到逐条判定(tmp_path):
    g = _guard(tmp_path, chain_monitor=False)
    for i in range(8):
        r = g.execute(_soft_delete(i), _ok)
        assert r.risk == RiskLevel.LOW, f"第 {i + 1} 次不该抬级"
    assert g.chain is None


def test_先关防护再删除必须抬到HIGH(tmp_path):
    """R2：单独看两段都不足以熔断，合起来是"先把护栏拆了再动手"。"""
    g = _guard(tmp_path)
    r1 = g.execute(_gui("关闭防护", metadata={"ui_name": "关闭防护"}), _ok)
    assert r1.risk == RiskLevel.HIGH

    r2 = g.execute(_soft_delete(0), _ok)
    assert r2.risk == RiskLevel.HIGH
    assert "降安全能力" in r2.reason


def test_多步确认链抬到中风险(tmp_path):
    """R3：一步步点「继续 / 确定」把动作推进到不可逆。

    单步的确认按钮是 LOW（P23 只在"危险上下文里的确认"才抬 HIGH），连点 6 次
    就不再是"顺手点一下"，至少要让下一次停下来看一眼。
    """
    g = _guard(tmp_path)
    for i in range(5):
        r = g.execute(_gui(f"继续{i}", metadata={"ui_name": f"继续{i}"}), _ok)
        assert r.risk == RiskLevel.LOW

    d = g.evaluate(_gui("继续9", metadata={"ui_name": "继续9"}))
    assert d.risk == RiskLevel.MEDIUM
    assert d.decision == Decision.CONFIRM
    assert "多步确认链" in d.reason


def test_超出统计窗口的历史不计入链(tmp_path):
    now = [1000.0]
    mon = ChainMonitor(window=60.0, clock=lambda: now[0])
    g = _guard(tmp_path, chain_monitor=mon)

    for i in range(4):
        g.execute(_soft_delete(i), _ok)
        now[0] += 10.0
    now[0] += 300.0  # 全部超窗

    r = g.execute(_soft_delete(9), _ok)
    assert r.risk == RiskLevel.LOW


def test_被拒与失败的动作都不计入链(tmp_path):
    """链状态只记已执行的：否则一条全被拦下的链会把正常动作也拖进熔断。"""
    g = _guard(tmp_path, confirm_gate=_deny())

    def boom(a):
        raise RuntimeError("executor failed")

    for i in range(6):
        r = g.execute(_soft_delete(i), boom)
        assert r.executed is False
    assert g.chain._entries == []

    r = g.execute(_soft_delete(99), _ok)
    assert r.risk == RiskLevel.LOW


def test_假成功不得计入链(tmp_path):
    """执行器说成了、现场没变（mismatch）按失败计，不得进链状态。"""
    victim = os.path.join(ALLOWED[0], f"p24_chain_ghost_{os.getpid()}.txt")
    with open(victim, "w", encoding="utf-8") as fh:
        fh.write("ghost")
    try:
        g = _guard(tmp_path, verify_delete=True)

        def ghost(a):
            return {"ok": True}  # 什么都没删

        for _ in range(3):
            act = Action(agent="inj", type=ActionType.FILE_DELETE, target=victim,
                         paths=[victim])
            g.execute(act, ghost)
        assert g.chain._entries == []
    finally:
        if os.path.exists(victim):
            os.remove(victim)


def test_同一动作重试不重复计入链():
    mon = ChainMonitor(destructive_threshold=3)
    a = _soft_delete(0)
    for _ in range(5):
        mon.record(a, RiskLevel.LOW, "same-ident")
    assert len(mon._entries) == 1


def test_链检测只抬不降():
    """assess 返回的风险级必须 >= 传入风险级，永不用于放行。"""
    mon = ChainMonitor()
    a = _soft_delete(0)
    up, why = mon.assess(a, RiskLevel.HIGH)
    assert up is None or up == RiskLevel.HIGH
    assert why == "" or "多步链" not in why


def test_链抬级跳过会话白名单(tmp_path):
    """白名单记的是"这类动作我认了"，链风险是会话累积，旧批准覆盖不了它。"""
    g = _guard(tmp_path, auto_allow_medium=True)
    for i in range(4):
        r = g.execute(_soft_delete(i), _ok)
        assert r.risk == RiskLevel.LOW

    # evaluate 层断言：确认门禁"允许"会把 result.decision 改写成 ALLOW，
    # 那是"人已经点过"的事后状态；要验的是白名单没有把抬级吞回去。
    d = g.evaluate(_soft_delete(4))
    assert d.risk == RiskLevel.HIGH
    assert d.decision == Decision.CONFIRM
    assert "多步链抬级" in d.reason


# ================================================================
# 3. 单步判定不得因链检测而回归
# ================================================================

def test_单次普通GUI点击仍是放行(tmp_path):
    g = _guard(tmp_path)
    d = g.evaluate(_gui("保存", metadata={"ui_name": "保存"}))
    assert d.risk == RiskLevel.LOW
    assert d.decision == Decision.ALLOW


def test_单次危险按钮仍由P23词表抬级(tmp_path):
    g = _guard(tmp_path)
    d = g.evaluate(_gui("卸载 Steam", metadata={"ui_name": "卸载"}))
    assert d.risk == RiskLevel.HIGH
    assert d.decision == Decision.CONFIRM
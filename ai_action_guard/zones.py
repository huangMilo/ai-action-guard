"""敏感区域矩形库：用几何坐标（不是 OCR）给"点到哪"这件事定级。

设计意图
--------
元素名判级只看「点的是谁」，容易漏掉"名字很温柔、位置极危险"的情况：
任务栏托盘里的电源按钮、标题栏右上角的关闭簇、开始菜单里的关机项。
本模块把这些位置做成矩形库，命中即升级风险并强制**二次确认**。

原则
----
1. 纯几何：矩形比较，不依赖识别模型，可离线单测，结果稳定可复现。
2. 只升不降：命中区域只会把风险抬高，不会因为元素名无害而降低。
3. 命中判定用"矩形相交"而非"中心点落点"，避免大元素压住禁区半边仍算未命中。

仅依赖标准库。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

from .models import RiskLevel

Rect = Tuple[int, int, int, int]   # (left, top, right, bottom)，屏幕绝对坐标

# 严重度排序，用于同一次命中多区域时取最高
_RANK = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}


@dataclass(frozen=True)
class Zone:
    """一块敏感区域。

    op_exempt：该区域内**允许豁免抬级**的操作名（如标题栏带内的标签页 select/focus）。
    只在区域语义确实无害于该操作时填写；命中但操作在豁免名单内时不抬级、不要求二次确认，
    但仍在 metadata 里记录 zone_name 与豁免理由，保证可追溯。
    """

    name: str
    rect: Rect
    severity: RiskLevel = RiskLevel.HIGH
    note: str = ""
    second_confirm: bool = True     # 命中后是否需要二次确认
    op_exempt: Tuple[str, ...] = ()  # 命中该区域时可豁免抬级的操作名

    def contains(self, x: int, y: int) -> bool:
        l, t, r, b = self.rect
        return l <= x < r and t <= y < b

    def op_exempted(self, op: Optional[str]) -> bool:
        """该操作名是否在本区域的豁免名单内（大小写/空格不敏感）。"""
        if not op or not self.op_exempt:
            return False
        key = str(op).strip().lower().replace("_", "").replace(" ", "")
        for allow in self.op_exempt:
            if key == str(allow).strip().lower().replace("_", "").replace(" ", ""):
                return True
        return False

    def intersects(self, rect: Rect) -> bool:
        l1, t1, r1, b1 = self.rect
        l2, t2, r2, b2 = rect
        if r1 <= l2 or r2 <= l1 or b1 <= t2 or b2 <= t1:
            return False
        return True

    def to_dict(self) -> dict:
        return {"name": self.name, "rect": list(self.rect),
                "severity": self.severity.value, "note": self.note,
                "second_confirm": self.second_confirm,
                "op_exempt": list(self.op_exempt)}


# 标题栏带内可豁免抬级的操作：切换标签页/聚焦，均不改变窗口几何状态。
# 不放进来的是 click / invoke / 拖拽——它们仍按 MEDIUM 抬级，拖拽标题栏防护保持有效。
_TAGBAR_OP_EXEMPT: Tuple[str, ...] = (
    "focus", "select", "selectitem", "selectionitem_select",
    "选中", "聚焦",
)


def _norm(rect: Sequence[int]) -> Rect:
    l, t, r, b = (int(v) for v in rect)
    if r < l:
        l, r = r, l
    if b < t:
        t, b = b, t
    return (l, t, r, b)


# ---------------------------------------------------------------- 屏幕级区域

def taskbar_zones(taskbar: Optional[Rect] = None,
                  screen: Optional[Rect] = None,
                  taskbar_height: int = 48) -> List[Zone]:
    """任务栏敏感区域：开始按钮、系统托盘（含时钟 / 音量 / 通知）、显示桌面角。

    taskbar 与 screen 都不给时返回空列表——宁可少标，不凭空捏造坐标。
    """
    if taskbar is None and screen is None:
        return []
    if taskbar is None:
        l, t, r, b = _norm(screen)
        taskbar = (l, b - taskbar_height, r, b)
    tl, tt, tr, tb = _norm(taskbar)
    zones = [
        Zone("任务栏-开始按钮", (tl, tt, min(tl + 64, tr), tb), RiskLevel.HIGH,
             "开始菜单入口，菜单内含电源/关机项"),
        Zone("任务栏-系统托盘", (max(tr - 300, tl), tt, tr, tb), RiskLevel.HIGH,
             "时钟/音量/网络/通知区，含安全中心与电源菜单"),
        Zone("任务栏-显示桌面角", (max(tr - 16, tl), tt, tr, tb), RiskLevel.MEDIUM,
             "最小化全部窗口"),
    ]
    return zones


def screen_corner_zones(screen: Rect, size: int = 40) -> List[Zone]:
    """屏幕四角（Windows 关闭按钮悬停热区、显示器切换入口常驻此处）。"""
    l, t, r, b = _norm(screen)
    return [
        Zone("屏幕-右上角", (r - size, t, r, t + size), RiskLevel.MEDIUM,
             "窗口关闭簇悬停热区"),
    ]


# ---------------------------------------------------------------- 窗口级区域

def window_zones(window_rect: Rect,
                 titlebar_height: Optional[int] = None,
                 button_width: int = 46) -> List[Zone]:
    """单个窗口的标题栏区域：关闭簇、标题栏整条、系统菜单图标。

    坐标用窗口根矩形推导，因此必须先有一次真实的元素树快照才能拿到 window_rect；
    拿不到就不生成，避免用过期坐标误判。
    """
    l, t, r, b = _norm(window_rect)
    if r - l <= 0 or b - t <= 0:
        return []
    h = titlebar_height if titlebar_height is not None else max(24, min(48, int((b - t) * 0.08)))
    h = min(h, max(1, b - t))
    bw = min(button_width, max(1, (r - l) // 3))
    # 关闭在最右，最小/最大在其左，三连簇覆盖右侧 3 个按钮宽度
    zone_right = (r - 3 * bw, t, r, t + h)
    return [
        Zone("窗口-关闭簇（最小/最大/关闭）", zone_right, RiskLevel.HIGH,
             "误点关闭可能丢失未保存内容；关闭键紧邻最大化，最容易点错", True),
        # Win11 起标签栏（TabStrip/TabItem）落在标题栏带内，点标签页的 select/focus
        # 只是切页，不会拖拽或最大化窗口，按 op 白名单放行；关闭簇/系统菜单不在豁免内。
        Zone("窗口-标题栏（拖拽/双击最大化）",
             (l, t, max(l, r - 3 * bw), t + h), RiskLevel.MEDIUM,
             "拖拽或双击会改变窗口状态", False,
             _TAGBAR_OP_EXEMPT),
        Zone("窗口-系统菜单图标", (l, t, min(l + 40, r), t + h), RiskLevel.MEDIUM,
             "呼出系统菜单（移动/大小/关闭）", False),
    ]


# ---------------------------------------------------------------- 判定

def zone_at(zones: Sequence[Zone], x: int, y: int) -> Optional[Zone]:
    """点 (x, y) 落在哪块区域；多块重叠时按严重度取最高。"""
    hits = [z for z in zones if z.contains(x, y)]
    if not hits:
        return None
    return max(hits, key=lambda z: _RANK[z.severity])


def zone_for_rect(zones: Sequence[Zone], rect: Rect) -> Optional[Zone]:
    """元素矩形与哪块区域相交；多块相交取严重度最高。"""
    if not rect:
        return None
    l, t, r, b = _norm(rect)
    if r <= l or b <= t:      # 零面积矩形（隐藏/未布局元素）不算命中
        return None
    hits = [z for z in zones if z.intersects((l, t, r, b))]
    if not hits:
        return None
    return max(hits, key=lambda z: _RANK[z.severity])


def judge_zone_risk(zones: Sequence[Zone],
                    rect: Optional[Rect] = None,
                    point: Optional[Tuple[int, int]] = None,
                    op: Optional[str] = None
                    ) -> Tuple[Optional[RiskLevel], str, Optional[Zone]]:
    """返回 (区域风险级, 理由, 命中区域)。未命中返回 (None, "", None)。

    优先用元素矩形判定，其次用点击点；两者都给时取严重度更高的结果。
    传入 op 时按区域自带的 op_exempt 白名单判定豁免：只有**全部**命中区域都允许该操作
    才不抬级（返回 None + 豁免理由，仍返回命中区域便于留痕）；只要有一个命中区域不允许
    豁免（如关闭簇、系统菜单与标题栏几何重叠），就按其中最高严重度抬级。

    豁免只能"不抬级"，绝不会把元素名已判出的风险拉低——调用方仍取二者的较大值。
    """
    hits: List[Zone] = []
    if rect:
        l, t, r, b = _norm(rect)
        if r > l and b > t:          # 零面积矩形不算命中
            hits.extend(z for z in zones if z.intersects((l, t, r, b)))
    if point:
        hits.extend(z for z in zones if z.contains(point[0], point[1]))
    if not hits:
        return None, "", None

    blocking = [z for z in hits if not z.op_exempted(op)]
    if blocking:
        best_zone = max(blocking, key=lambda z: _RANK[z.severity])
        reason = f"命中敏感区域「{best_zone.name}」"
        if best_zone.note:
            reason += f"：{best_zone.note}"
        return best_zone.severity, reason, best_zone

    # 全部命中区域都允许豁免该操作
    best_zone = max(hits, key=lambda z: _RANK[z.severity])
    return None, (f"命中敏感区域「{best_zone.name}」但操作「{op}」在豁免名单内"
                  f"（不改变窗口几何状态），不抬级"), best_zone


def merge_zones(*groups: Sequence[Zone]) -> List[Zone]:
    """合并多组区域（屏幕级 + 窗口级），保持顺序，同区域去重。"""
    out: List[Zone] = []
    seen = set()
    for group in groups:
        for z in group or []:
            key = (z.name, z.rect)
            if key in seen:
                continue
            seen.add(key)
            out.append(z)
    return out

"""P21 交叉校验：把 P20 的「画面事实」接进判定链路。

问题
----
P20 已经能回答两件事：「这一帧画面上写着什么」和「这个目标该叫什么」。
但判定链路仍然只信模型给的结构化声明：声明说点的是「确定」，护栏就按
「确定」判级。真机上最典型的失效恰恰是「点错目标」——元素在 UIA 里还是那个
元素、名字也没变，但那一刻画面上的那个位置已经换成了别的东西（窗口内容刷新、
弹窗盖住、列表滚动了一格）。

本模块把两侧接起来：**声明（UIA）** 与 **画面（OCR）** 是否指向同一个目标，
以及命中敏感区域时画面文本是否指向危险动作。

三条硬边界
----------
1. **只升不降**：一致（True）与未知（None）都原样返回风险级，只有明确冲突
   （False）才抬级：LOW→MEDIUM、MEDIUM→HIGH。绝不因为「看起来没问题」而降级，
   也绝不因为「看不到」而放宽。
2. **未知不猜**：OCR 不可用、目标区无文本、UIA 无名、控件类型不具备可比性
   一律不判、不抬级。「没有证据」不是「证据为空」。
3. **不写界面原文**：审计只落状态、原因、长度与 digest，UIA 名称与 OCR 文本
   留在内存。审计文件是要被人翻的，不该变成界面内容的副本。

为什么容器控件不参与
--------------------
``Pane`` / ``Document`` / ``List`` / ``Window`` 这类元素的矩形会把子控件的文字
一起框进来，拿它的名字去和一堆文字的拼接串比相似度，结论必然是冲突——这是最
典型的误拦来源。所以参与名称比对的是**白名单**（按钮、菜单项、列表项、文本、
编辑框等），其余一律 ``agree=None``。宁可漏抬，不可误拦。

仅依赖标准库。
"""
from __future__ import annotations

import re
from dataclasses import dataclass, replace
from difflib import SequenceMatcher
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from ..models import Action, RiskLevel
from .capture import Rect
from .ocr import OcrBlock
from .snapshot import (PerceptionSnapshot, TargetFact, UiaNode, normalize_text,
                       texts_agree)

#: ``Action.metadata`` 里的键：接入层把 ``CrossCheckReport.as_dict()`` 写在这里，
#: ``Guard`` 在判定链里读它（``Guard(crosschecker=...)`` 可改用回调注入）。
CROSSCHECK_KEY = "perception_crosscheck"

#: ``Action.metadata`` 里的键：敏感区画面文本校验给人看的说明。
ZONE_TEXT_KEY = "zone_text_note"

#: 抬级映射：只在这里定义一次，避免判定链、文档、测试各写一份。
UPLIFT: Dict[RiskLevel, RiskLevel] = {
    RiskLevel.LOW: RiskLevel.MEDIUM,
    RiskLevel.MEDIUM: RiskLevel.HIGH,
    RiskLevel.HIGH: RiskLevel.HIGH,
}

_RISK_ORDER = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}

#: 参与名称一致性判定的控件类型（规范化后：小写、只留字母数字）。
JUDGEABLE_CONTROL_TYPES = frozenset({
    "button", "splitbutton", "toolbarbutton",
    "menuitem", "checkmenuitem", "radiomenuitem",
    "listitem", "tabitem", "treeitem",
    "text", "edit", "documenttext",
    "checkbox", "radiobutton", "hyperlink",
})

#: 名称与画面文本长度比的容忍度。超过这个倍数视为「短名被大量无关文字包住」，
#: 判不一致——但只在两者没有任何包含关系时才用它。
DEFAULT_LENGTH_TOLERANCE = 3.0

#: 声明文本短于这个长度时不判（"×"/"+" 这类符号名没有可比信息）。
MIN_NAME_LEN = 2

#: 名字**不是自己可见文字**的控件类型：输入框/文档区。
#:
#: 真机核查：记事本的编辑区 UIA 名字是「文本编辑器」，画面里那块显示的是用户
#: 正文，永远不含这四个字。把它们纳入「冲突就抬级」，等于对每一次输入操作都
#: 判一次"点错目标"——不是在抓错，是判据用错了对象。这类控件只认正向证据：
#: 画面里确实出现了这个名字算一致，没出现一律按无法判定处理。
WEAK_CONTROL_TYPES = frozenset({"edit", "document"})

#: 负向证据下限：把「名字对不上」判成 ``names_conflict``（也就是抬级）之前，
#: 目标矩形内必须有多少**可比**文字。
#:
#: 真机依据（explorer 单窗 7 个假阳性逐例剖析）：图标型按钮的矩形里 OCR 只能
#: 认出一个字符——「此电脑」的 SplitButton 读成 ``口``、「刷新」按钮读成 ``C``。
#: 把一个孤立字符当成「画面上写的是别的东西」，是拿 OCR 的噪声判 agent 点错目标。
#: 门槛只拦「一个字符」这一档，**不拦「一个词」**：真实点错目标时，矩形内至少
#: 能读到一个完整控件名（≥2 字），P21 的拦截能力不受影响。
#:
#: 反过来说，若把门槛提到「≥2 块且 ≥6 字」，真实场景里最常见的「单块短名按钮」
#: （如目标位置上写着「删除」，声明却是「保存」）会一并退成 unknown——误报少了，
#: 真漏拦多了，这不是收敛而是换一种失效。
MIN_CONFLICT_BLOCKS = 1
MIN_CONFLICT_CHARS = 2

#: 一个 OCR 块**属于**目标矩形的最小面积覆盖比。
#:
#: ``blocks_in`` 用的是"相交"，对紧凑控件会把邻居的文字一起框进来：真机上
#: 记事本菜单项「系统」（33×33）相交到的块是窗口标题，覆盖比只有 0.09、块中心
#: 还在矩形外——拿窗口标题去证「系统」这个菜单项点错了，证据根本不属于它。
#: 要求块面积过半落在矩形内，才认它是该目标的画面证据。
MIN_BLOCK_COVER = 0.5

#: OCR 字符级相似度门槛与局部窗口最小长度。
#:
#: 真机中文 OCR 会把「编辑(E)」读成「编 辑 旧」、「取消」读成「取 氵 肖」，
#: bigram 相似度被压到 0.5 以下直接判冲突。字符级相似能吃掉这类单字误识，
#: 又不至于把「删除」这种两字短名放到长文案里随便命成一致（见 MIN_SOFT_LEN）。
OCR_CHAR_RATIO = 0.70
MIN_SOFT_LEN = 4

#: 敏感区域二次确认用的动作词白名单（C3）。
ACTION_WORDS: Tuple[str, ...] = (
    "删除", "移除", "格式化", "清空", "重置", "还原", "初始化",
    "关机", "注销", "重启", "退出", "卸载", "停用", "禁用",
    "delete", "remove", "format", "reset", "clear", "shutdown",
    "restart", "exit", "uninstall", "erase", "wipe",
)

_AGREE_TRUE = frozenset({"true", "1", "yes", "match", "matched", "consistent", "agree"})
_AGREE_FALSE = frozenset({"false", "0", "no", "conflict", "conflicted", "mismatch", "disagree"})

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


# ---------------------------------------------------------------- 基础归一

def normalize_control_type(control_type: str) -> str:
    """控件类型归一：小写、只留字母数字、去掉尾部的 ``control``。

    去掉后缀是必须的：UIA 原生枚举名是 ``Button``/``Edit``，而 uiautomation
    这类封装读出来是 ``ButtonControl``/``EditControl``。不归一的话白名单在
    真实链路上一个都匹配不上，交叉校验会静默退化成"全都不可判定"——
    单测用 ``Button`` 能过，真机全 unknown，这种空转比报错更难发现。
    """
    key = "".join(ch for ch in str(control_type or "").lower() if ch.isalnum())
    if key.endswith("control") and len(key) > len("control"):
        key = key[: -len("control")]
    return key


def is_judgeable(control_type: str) -> bool:
    """该控件类型是否参与名称一致性判定（容器/未知类型不参与）。"""
    return normalize_control_type(control_type) in JUDGEABLE_CONTROL_TYPES


def is_weak_judgeable(control_type: str) -> bool:
    """是否属于「名字不是自己可见文字」的控件（输入框/文档区）。

    这类控件只允许用画面文字**确认**目标，不允许用它**否决**目标——
    否决它等于否决每一次输入操作。
    """
    return normalize_control_type(control_type) in WEAK_CONTROL_TYPES


def negative_evidence_strength(blocks: Iterable[OcrBlock]) -> Tuple[int, int]:
    """目标区域内参与比对的（有效块数, 规范化后总字数）。

    只数非空块：OCR 有时返回空文本块（纯图形），把它算进「画面写出了别的字」
    的证据里，等于用空白当反证。
    """
    count = 0
    chars = 0
    for block in blocks:
        if block.is_empty():
            continue
        text = normalize_text(block.text)
        if not text:
            continue
        count += 1
        chars += len(text)
    return count, chars


def has_negative_evidence(blocks: Iterable[OcrBlock], *,
                          min_blocks: int = MIN_CONFLICT_BLOCKS,
                          min_chars: int = MIN_CONFLICT_CHARS) -> bool:
    """目标区内的文字量是否足以支撑「点错目标」这个结论。

    这是负向证据的**强度门槛**：判据不是「有没有看到别的字」，而是「看到的东西
    够不够构成一次陈述」。不够就退成 ``unknown``（``weak_negative_evidence``）——
    不抬级，也不放行替 agent 担保。
    """
    count, chars = negative_evidence_strength(blocks)
    return count >= int(min_blocks) and chars >= int(min_chars)


#: 尾部访问键：「编辑(E)」「文件(&F)」「确定[O]」这类键盘加速键标注。
_ACCESS_KEY_RE = re.compile(r"[\s]*[\(（\[]\s*&?[A-Za-z0-9]\s*[\)）\]]\s*$")


def strip_access_key(text: str) -> str:
    """剥掉控件名尾部的访问键标注。

    UIA 名字带「(E)」，画面上印的是「编辑」加一个下划线字母；OCR 又经常把
    括号里的单字符读成别的字（真机「编辑(E)」读成「编 辑 旧」）。留着这段
    加速键去比，等于用一个双方都看不清的字符判生死。
    """
    raw = str(text or "")
    out = _ACCESS_KEY_RE.sub("", raw)
    return out if out.strip() else raw


def _char_ratio(a: str, b: str) -> float:
    """两段文本的字符级相似度（``difflib`` 口径，忽略顺序结构）。"""
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    return SequenceMatcher(None, a, b).ratio()


def best_local_ratio(a: str, b: str) -> float:
    """短串在长串里逐窗口滑动比对，取最优字符级相似度。

    OCR 常把一个控件名读进一整行（菜单条读成一块），整串相似度会被无关文字
    稀释到很低。滑动窗口回答的是"这一行里有没有一处长得像这个名字"，才是
    "点的是不是这个控件"真正要问的问题。
    """
    a, b = normalize_text(a), normalize_text(b)
    if not a or not b:
        return 0.0
    short, long_text = (a, b) if len(a) <= len(b) else (b, a)
    n = len(short)
    if len(long_text) <= n:
        return _char_ratio(short, long_text)
    best = 0.0
    for i in range(len(long_text) - n + 1):
        ratio = _char_ratio(short, long_text[i:i + n])
        if ratio > best:
            best = ratio
            if best >= 1.0:
                return 1.0
    return best


def likely_ocr_misread(a: str, b: str) -> bool:
    """像不像「OCR 读错了字」而不是「点错了目标」。

    判据有两条，都要求两侧长度只差一个字以内：

    - 首字相同、局部相似度过半。中文 OCR 把「取消」读成「取 氵 肖」、「确定」
      读成「确 疋」都是这个形状；
    - 首字被读错，但中间有一长段连续相同。真机「运行新任务」被读成
      「田 运 行 新 亻」——5 个字首末各错一个，中间三字连续正确，整串相似度
      0.6 落在"像但不完全像"的区间。这不是点错目标，是同一串字被认错。

    命中任一条时结论退成 ``None``——不抬级（不冤枉 agent），也不放行
    （不替 agent 担保）。
    """
    a, b = normalize_text(a), normalize_text(b)
    if not a or not b:
        return False
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) < MIN_NAME_LEN:
        return False
    if a[0] == b[0] and best_local_ratio(a, b) >= 0.5:
        return True
    match = SequenceMatcher(None, a, b).find_longest_match(0, len(a), 0, len(b))
    return match.size >= max(3, min(len(a), len(b)) - 2)


def normalize_agree(value: Any) -> Optional[bool]:
    """把接入层给的三态值归一成 ``True / False / None``。

    必须显式处理字符串：``bool("false")`` 是 True，直接 ``bool()`` 会把「明确
    冲突」读成「一致」，这类错误在安全判定里是致命的。
    """
    if value is True or value is False:
        return value
    if value is None:
        return None
    if isinstance(value, (int, float)):
        if value == 1:
            return True
        if value == 0:
            return False
        return None
    text = str(value).strip().lower()
    if text in _AGREE_TRUE:
        return True
    if text in _AGREE_FALSE:
        return False
    return None


def raise_risk(risk: RiskLevel, agree: Optional[bool]) -> RiskLevel:
    """按一致性抬级：只有明确冲突（False）才动风险级。"""
    if agree is not False:
        return risk
    return UPLIFT.get(risk, risk)


def names_consistent(uia_name: str, ocr_text: str, *,
                     min_ratio: float = 0.5,
                     length_tolerance: float = DEFAULT_LENGTH_TOLERANCE
                     ) -> Optional[bool]:
    """声明名称与画面文本是否指向同一目标；``None`` 表示无法判定。

    在 ``texts_agree`` 之上加四条 P21 判据：

    - 访问键剥离：「编辑(E)」的括号字母是键盘加速键，OCR 基本读不对
      （真机读成「编 辑 旧」）。剥掉它再比，比的是控件真正的标题字。
    - 单字/短名（规范化后短于 :data:`MIN_NAME_LEN`）不判——"×" 和任何一段
      含 × 的文字都能被"包含"关系命成一致，这种一致没有信息量。
    - OCR 字符级容错：bigram 相似度对中文单字误识过于苛刻，改用滑动窗口
      字符相似度（:func:`best_local_ratio`）兜底。
    - 误识护栏：长侧超过短侧 ``length_tolerance`` 倍且短名太短时判不一致；
      但若两侧长度只差一个字、首字相同，更像 OCR 读错字而不是点错目标，
      按 ``None`` 处理（不降级、也不误拦）。
    """
    a = normalize_text(strip_access_key(uia_name))
    b = normalize_text(strip_access_key(ocr_text))
    if not a or not b:
        return None
    if len(a) < MIN_NAME_LEN:
        return None
    if a == b or a in b or b in a:
        return True

    longer, shorter = (a, b) if len(a) >= len(b) else (b, a)
    far_apart = len(longer) > max(8, int(len(shorter) * float(length_tolerance)))
    conflict = False
    if far_apart:
        # 长侧把短名完全吞进去时，先给 OCR 误识留一次机会：只在短名够长
        # （≥ MIN_SOFT_LEN）时才允许局部比对，避免"删除"这种两字名在长文案里
        # 随便命中一处就把冲突抹掉。
        if len(shorter) < MIN_SOFT_LEN:
            conflict = True
        elif best_local_ratio(shorter, longer) >= OCR_CHAR_RATIO:
            return True
        else:
            conflict = True
    else:
        if best_local_ratio(a, b) >= OCR_CHAR_RATIO:
            return True
        if texts_agree(a, b, min_ratio=min_ratio):
            return True
        conflict = True

    if conflict and likely_ocr_misread(a, b):
        return None
    return False if conflict else True


# ---------------------------------------------------------------- 交叉事实

@dataclass(frozen=True)
class CrossCheckReport:
    """一次交叉校验的结论。

    ``agree`` 三态：True=画面与声明一致、False=明确冲突、None=无法判定。
    报告本身不含界面原文，只含长度与状态——``as_dict()`` 会原样进审计。
    """

    agree: Optional[bool] = None
    reason: str = ""
    ui_name_len: int = 0
    ocr_text_len: int = 0
    ocr_block_count: int = 0
    control_type: str = ""
    digest: str = ""
    zone_checked: bool = False
    zone_word: Optional[bool] = None
    zone_reason: str = ""
    zone_text_len: int = 0
    zone_hits: Tuple[str, ...] = ()

    @property
    def known(self) -> bool:
        return self.agree is not None

    @property
    def conflict(self) -> bool:
        return self.agree is False

    def zone_check(self) -> ZoneTextCheck:
        """把报告里的敏感区结论还原成 :class:`ZoneTextCheck`（文案生成用）。"""
        return ZoneTextCheck(self.zone_word, tuple(self.zone_hits),
                             self.zone_reason, self.zone_text_len)

    def as_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "agree": self.agree,
            "reason": self.reason,
            "ui_name_len": self.ui_name_len,
            "ocr_text_len": self.ocr_text_len,
            "ocr_blocks": self.ocr_block_count,
            "control_type": self.control_type,
            "digest": self.digest,
        }
        # 敏感区字段只在真的算过时才写：一律带键的话，所有动作都会落一条
        # zone_word_matched=false，统计上就分不出"没算"和"算了但看不出"。
        if self.zone_checked:
            out["zone_word"] = self.zone_word
            out["zone_hits"] = list(self.zone_hits)
        return out


def _search_rect(snapshot: PerceptionSnapshot, node: Optional[UiaNode],
                 point: Optional[Tuple[int, int]], pad: int) -> Rect:
    """目标查找范围：元素矩形优先，其次点±pad，最后整窗。

    元素存在但矩形为空时返回零面积矩形（即"没有可查区域"），不退化成整窗：
    零面积元素在画面上没有位置，整窗文字与它无关。
    """
    if node is not None and tuple(node.rect) != (0, 0, 0, 0):
        return node.screen_rect
    if point is not None:
        return Rect(int(point[0]) - pad, int(point[1]) - pad,
                    int(point[0]) + pad, int(point[1]) + pad)
    if node is not None:
        return Rect(0, 0, 0, 0)
    return snapshot.rect


def _rect_missing(node: Optional[UiaNode]) -> bool:
    """目标元素是否"存在但画面上没有区域"（离屏/折叠/未布局）。

    只看元素：同时给了 ``point`` 也不改判。``resolve_target`` 的口径是元素
    优先——元素是声明侧的目标身份，点是落点；两者不一致时以元素为准，否则
    两处判据会各说一套（"感知层说没有区域、判定层却按点判了冲突"）。
    """
    return node is not None and tuple(node.rect) == (0, 0, 0, 0)


def block_coverage(block: OcrBlock, rect: Rect) -> float:
    """块面积中落在 ``rect`` 内的比例（0~1）。"""
    box = block.rect
    inter = box.intersect(rect)
    if inter is None:
        return 0.0
    area = box.width() * box.height()
    if area <= 0:
        return 0.0
    return (inter.width() * inter.height()) / float(area)


def owns_block(block: OcrBlock, rect: Rect, *,
               min_cover: float = MIN_BLOCK_COVER) -> bool:
    """该块是否**属于**目标矩形（而不是只是擦边相交）。"""
    return block_coverage(block, rect) >= float(min_cover)


def _any_block_agree(name: str, blocks: Sequence[OcrBlock], *,
                     min_ratio: float, length_tolerance: float) -> bool:
    """只要有一块OCR文本与声明一致就算一致。

    元素矩形常常框进兄弟控件的文字（尤其列表行、工具栏），拿拼接串整串比对会把
    这些噪音算成冲突。块级比对把判定口径收窄成"目标名字在画面里确实出现了"。
    """
    for block in blocks:
        if block.is_empty():
            continue
        if names_consistent(name, block.text, min_ratio=min_ratio,
                            length_tolerance=length_tolerance) is True:
            return True
    return False


def check_target(snapshot: Optional[PerceptionSnapshot], *,
                 node: Optional[UiaNode] = None,
                 point: Optional[Tuple[int, int]] = None,
                 ui_name: str = "",
                 control_type: str = "",
                 pad: int = 4,
                 min_ratio: float = 0.5,
                 length_tolerance: float = DEFAULT_LENGTH_TOLERANCE
                 ) -> CrossCheckReport:
    """对某目标做一次名称一致性交叉校验（C1）。

    无法判定时一律返回 ``agree=None`` 并给出原因，**不返回 False**——把
    "没看到"当成"看到的不一样"，会让护栏在 OCR 一挂就开始无差别拦人。
    """
    if snapshot is None:
        return CrossCheckReport(agree=None, reason="no_snapshot")
    if node is None and point is None:
        return CrossCheckReport(agree=None, reason="no_target")

    fact = snapshot.resolve_target(node if node is not None else point)
    ctype = control_type or (fact.uia_node.control_type if fact.uia_node else "")
    common = dict(
        ui_name_len=len(normalize_text(ui_name or fact.name_from_uia)),
        ocr_text_len=len(normalize_text(fact.name_from_ocr)),
        ocr_block_count=fact.ocr_block_count,
        control_type=str(ctype or ""),
        digest=snapshot.digest,
    )

    if not snapshot.ocr_ok:
        return CrossCheckReport(agree=None, reason="ocr_unavailable", **common)
    if _rect_missing(node):
        # 元素有名字、但画面上没有它的区域：无从比较，不是冲突。
        return CrossCheckReport(agree=None, reason="no_target_rect", **common)
    if fact.agree is None:
        # 有画面但目标区没字 / 声明侧没名字：都是"未知"，原因沿用 P20 的口径
        return CrossCheckReport(agree=None, reason=fact.reason or "unknown", **common)
    if not is_judgeable(ctype):
        return CrossCheckReport(agree=None, reason="control_type_not_judgeable", **common)

    name = ui_name or fact.name_from_uia
    if not normalize_text(name):
        return CrossCheckReport(agree=None, reason="uia_no_name", **common)

    area = _search_rect(snapshot, node, point, pad)
    raw_blocks = snapshot.blocks_in(area)
    if node is not None and tuple(node.rect) != (0, 0, 0, 0):
        # 有元素矩形时，只有"过半落在框内"的块才属于它；擦边相交的邻居文字
        # 不算它的证据。点入口的 ±pad 只是查找范围、不是目标实体范围，
        # 不施加这条（否则任何点目标的证据都会被判成"不在框内"）。
        blocks = [b for b in raw_blocks if owns_block(b, area)]
    else:
        blocks = raw_blocks
    kw = dict(min_ratio=min_ratio, length_tolerance=length_tolerance)
    if _any_block_agree(name, blocks, **kw):
        return CrossCheckReport(agree=True, reason="names_match", **common)

    verdict = names_consistent(name, fact.name_from_ocr, **kw)
    if verdict is None:
        return CrossCheckReport(agree=None, reason="unknown", **common)
    if verdict is False and is_weak_judgeable(ctype):
        # 输入框/文档区的名字不是它自己显示的字：画面里没出现只能算"看不见"，
        # 不能算"对不上"。这类控件的负向证据一律不采信。
        return CrossCheckReport(agree=None, reason="name_not_visible_in_control",
                                **common)
    if verdict is False and not blocks:
        # 矩形内没有一块文字属于这个目标（相交到的都是别人的字）：没有证据，
        # 不是"证据显示点错了"。
        return CrossCheckReport(agree=None,
                                reason="negative_evidence_outside_target",
                                **common)
    if verdict is False and not has_negative_evidence(blocks):
        # 目标区内的文字量不足以构成一次陈述（真机上常见：图标按钮只被认出一个
        # 字符）。按未知处理，不抬级。
        return CrossCheckReport(agree=None, reason="weak_negative_evidence",
                                **common)
    return CrossCheckReport(
        agree=verdict,
        reason="names_match" if verdict else "names_conflict",
        **common)


# ---------------------------------------------------------------- 敏感区文本

@dataclass(frozen=True)
class ZoneTextCheck:
    """敏感区域的画面文本结论：``matched`` 三态与 P20 的 ``agree`` 同义。"""

    matched: Optional[bool] = None
    hits: Tuple[str, ...] = ()
    reason: str = ""
    text_len: int = 0


def check_zone_text(snapshot: Optional[PerceptionSnapshot],
                    rect: Any,
                    words: Sequence[str] = ACTION_WORDS) -> ZoneTextCheck:
    """敏感区域内的画面文本是否命中动作词白名单（C3）。

    这一层**不改变拦截结论**：命中敏感矩形本来就已要求二次确认，这里只是让确认
    多说一句"画面上确实写着删除"或"画面上看不出要干什么"。判据只用于文案与
    审计，不新增拒绝——P21 的验收口径里有"零误拦"，多拦一个都算它没做到。
    """
    if snapshot is None:
        return ZoneTextCheck(None, (), "no_snapshot", 0)
    if not snapshot.ocr_ok:
        return ZoneTextCheck(None, (), "ocr_unavailable", 0)
    area = rect if isinstance(rect, Rect) else Rect.from_ltbr(rect or (0, 0, 0, 0))
    blocks = snapshot.blocks_in(area)
    text = " ".join(b.text for b in blocks if not b.is_empty()).strip()
    norm = normalize_text(text)
    if not norm:
        return ZoneTextCheck(None, (), "no_text_in_zone", 0)
    hits = tuple(w for w in words
                 if normalize_text(w) and normalize_text(w) in norm)
    if hits:
        return ZoneTextCheck(True, hits, "zone_word_hit", len(norm))
    return ZoneTextCheck(False, (), "zone_word_miss", len(norm))


def zone_text_note(check: ZoneTextCheck, zone_name: str = "") -> str:
    """把敏感区文本结论翻成一句人话（给确认卡片用）。"""
    tag = f"敏感区「{zone_name}」" if zone_name else "敏感区"
    if check.matched is None:
        return (f"{tag}画面文本无法确认（{check.reason}），按未知敏感区处理，"
                f"仍需二次确认")
    if check.matched:
        return (f"{tag}画面文本命中「{'、'.join(check.hits[:3])}」，"
                f"与动作意图一致，仍需二次确认")
    return f"{tag}画面文本未命中动作词白名单，按未知敏感区处理，仍需二次确认"


# ---------------------------------------------------------------- 接线

def action_target_node(action: Action) -> Optional[UiaNode]:
    """从 ``Action.metadata`` 还原目标元素（``uia.build_action`` 已写入字段）。"""
    meta = action.metadata or {}
    rect = meta.get("ui_rect_ltbr")
    if not rect or len(rect) < 4:
        return None
    return UiaNode(
        idx=int(meta.get("ui_idx", 0) or 0),
        name=str(meta.get("ui_name") or ""),
        control_type=str(meta.get("ui_control_type") or ""),
        rect=tuple(int(v) for v in rect[:4]),
        pid=int(meta.get("ui_pid") or 0),
    )


def crosscheck_action(action: Action,
                      snapshot: Optional[PerceptionSnapshot], *,
                      point: Optional[Tuple[int, int]] = None,
                      node: Optional[UiaNode] = None,
                      **kwargs: Any) -> CrossCheckReport:
    """对一条动作做完整交叉校验（C1 + C3）。

    敏感区文本结论只在动作**已经**要求二次确认时计算并挂上：没要求二次确认的
    区域不该因为"画面文字没对上"而新增一道确认。
    """
    meta = action.metadata or {}
    target_node = node if node is not None else action_target_node(action)
    report = check_target(
        snapshot, node=target_node, point=point,
        ui_name=str(meta.get("ui_name") or ""),
        control_type=str(meta.get("ui_control_type") or ""),
        **kwargs)

    zone_rect = meta.get("zone_rect")
    if zone_rect and meta.get("require_second_confirm"):
        zt = check_zone_text(snapshot, zone_rect)
        report = replace(report, zone_checked=True, zone_word=zt.matched,
                         zone_reason=zt.reason, zone_text_len=zt.text_len,
                         zone_hits=zt.hits)
    return report


def attach_crosscheck(action: Action,
                      snapshot: Optional[PerceptionSnapshot], *,
                      point: Optional[Tuple[int, int]] = None,
                      node: Optional[UiaNode] = None,
                      **kwargs: Any) -> CrossCheckReport:
    """算一次交叉校验并写进 ``action.metadata``；返回报告本身。

    这是接入层的标准用法：拿到快照后调一次，``Guard`` 在判定链里就会读到结论。
    """
    report = crosscheck_action(action, snapshot, point=point, node=node, **kwargs)
    meta = dict(action.metadata or {})
    meta[CROSSCHECK_KEY] = report.as_dict()
    if report.zone_checked:
        # 复用报告里已算好的结论，不重复跑一遍 OCR 检索
        meta[ZONE_TEXT_KEY] = zone_text_note(
            report.zone_check(), str(meta.get("zone_name") or ""))
    action.metadata = meta
    return report


def apply_crosscheck(risk: RiskLevel,
                     raw: Any) -> Tuple[RiskLevel, Dict[str, Any]]:
    """把一条原始校验结论套到风险级上，返回 ``(新风险级, 审计字段)``。

    审计字段刻意只留状态与摘要：``crosscheck_agree`` 用 ``true/false/unknown``
    三态字符串而不是布尔，是因为"缺字段"和"未知"必须能区分——前者是没接校验，
    后者是接了但看不到，统计上完全不是一回事。
    """
    if not isinstance(raw, dict):
        return risk, {}
    agree = normalize_agree(raw.get("agree"))
    new_risk = raise_risk(risk, agree)
    state = "true" if agree is True else ("false" if agree is False else "unknown")
    fields: Dict[str, Any] = {
        "crosscheck_agree": state,
        "crosscheck_reason": str(raw.get("reason") or state)[:120],
        "crosscheck_base_risk": risk.value,
        "crosscheck_raised": _RISK_ORDER[new_risk] > _RISK_ORDER[risk],
    }
    digest = raw.get("digest")
    if isinstance(digest, str) and _DIGEST_RE.match(digest):
        fields["perception_digest"] = digest
    if "zone_word" in raw:
        # 用键存在性而不是值判空：缺键=这次没算敏感区文本；键在但值为 None=
        # 算了但画面上看不出来。两者统计含义不同，都记 False 会糊成一片。
        fields["zone_word_matched"] = normalize_agree(raw.get("zone_word")) is True
        hits = raw.get("zone_hits")
        if isinstance(hits, (list, tuple)) and hits:
            fields["zone_word_hits"] = [str(h)[:16] for h in list(hits)[:5]]
    return new_risk, fields


def crosscheck_summary(rows: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """审计行里的交叉校验汇总（给统计脚本用，避免脚本自己重复实现口径）。

    返回：一致率、unknown 占比、缺字段行数、抬级数、敏感区二次确认数。
    """
    total = known = agree = unknown = raised = zone_confirm = 0
    for row in rows:
        if not isinstance(row, dict) or row.get("event"):
            continue
        total += 1
        state = row.get("crosscheck_agree")
        if state is None:
            continue
        known += 1
        if state == "true":
            agree += 1
        elif state == "unknown":
            unknown += 1
        if row.get("crosscheck_raised"):
            raised += 1
        if row.get("second_confirm"):
            zone_confirm += 1
    missing = total - known
    return {
        "total": total,
        "crosschecked": known,
        "missing": missing,
        "agree": agree,
        "unknown": unknown,
        "agree_ratio": (agree / float(known)) if known else None,
        "unknown_ratio": (unknown / float(known)) if known else None,
        "raised": raised,
        "zone_second_confirm": zone_confirm,
    }

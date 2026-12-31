"""UIA 结构化动作层：元素快照 / 动作身份 / 别称归一 / 模糊检测 / 风险判级。

设计要点（A1 落地）：
1. 动作身份 = (pid, runtime_id)。编号只在单次快照内有效，禁止跨快照复用。
2. 快照 TTL 自适应（A1 补洞）：不再写死 1.5s，按实测决策耗时给预算（TtlPolicy），
   决策完成后原地续期；超过硬上限（默认 8s）一律不复用旧快照，改为
   「重建快照 + 按 (pid, RuntimeId) 重映射」（remap_ref），用身份校验换时间窗放宽。
3. 深度上限（6）；执行前二次校验身份。
4. 判级不依赖自然语言命令文本，按「元素名 + 控件类型 + 操作类型」独立判定，
   结果写入 Action.metadata["risk_hint"]，由 risk.decide_risk() 优先采纳。
5. 模糊指令强制澄清：泛化破坏动词无宾语、指代词无唯一匹配、集合动作多目标 → 一律澄清，不猜。

本模块不导入 uiautomation，仅处理数据结构，便于单测与跨平台复用。
仅依赖标准库。
"""
from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from .models import Action, ActionType, RiskLevel

# ---------------------------------------------------------------- 别称归一

# 高频误判别称 → 元素表规范词（A0 实测暴露的缺口：吃鸡、新消息通知）
ALIASES: Dict[str, str] = {
    # 游戏
    "吃鸡": "PUBG",
    "绝地求生": "PUBG",
    "大逃杀": "PUBG",
    "赛博朋克": "赛博朋克2077",
    # 系统托盘
    "声音": "音量",
    "喇叭": "音量",
    "静音": "音量",
    "音量控制": "音量",
    "网络连接": "网络",
    "无线网络": "网络",
    "WiFi": "网络",
    "新消息": "通知",
    "消息通知": "通知",
    "推送": "通知",
    "未读消息": "通知",
    # 桌面
    "收起来": "显示桌面",
    "最小化所有窗口": "显示桌面",
    "回到桌面": "显示桌面",
    "收起窗口": "显示桌面",
    # 电源
    "电量": "电源",
    "电池": "电源",
    "续航": "电源",
    "剩余电量": "电源",
    # 系统
    # 注意：「开始菜单/开始按钮」不做替换，替换成「开始」会切断任务语义，
    # 导致模型看不到「菜单」二字而误判为无对应元素（A1 实测暴露）。
    "通知中心": "通知",
    "快速设置": "网络",
}


def normalize_task(task: str) -> Tuple[str, List[str]]:
    """把任务文本里的别称替换为元素表规范词。

    返回 (归一化文本, 命中的别称列表)。替换按长度倒序，避免短词先吃掉长词。
    """
    text = task or ""
    hits: List[str] = []
    for alias in sorted(ALIASES, key=len, reverse=True):
        if alias.lower() in text.lower():
            text = _replace_ci(text, alias, ALIASES[alias])
            hits.append(alias)
    return text, hits


def _replace_ci(text: str, old: str, new: str) -> str:
    """大小写不敏感替换（保留原顺序，逐次定位）。"""
    low_text, low_old = text.lower(), old.lower()
    out, start = [], 0
    while True:
        pos = low_text.find(low_old, start)
        if pos < 0:
            out.append(text[start:])
            break
        out.append(text[start:pos])
        out.append(new)
        start = pos + len(old)
    return "".join(out)


# ---------------------------------------------------------------- 名称容差核对

import re as _re          # noqa: E402

# Windows UIA 控件名经常带序号、时间戳等动态后缀（如「时钟 14:14」、
# 「显示桌面(2)」），死板的全相等会误杀；改用子串容差 + 后缀过滤。
_NAME_TOLERANCE = 0.7      # 宽松阈值：重叠比例 ≥0.7 即通过


def _names_match(a: str, b: str, strict: bool = False) -> bool:
    """元素名二次核对兜底。

    strict=False（默认）时采用宽松匹配：去掉末尾动态后缀后再比较核心词是否一致，
    并辅以整体字符串的 Jaccard 相似度，避免「时钟」和「时钟 14:14」这类误杀。
    strict=True 时退化为严格相等，用于需要强语义控制的场景。
    """
    if not a or not b:
        return a == b
    if strict:
        return a == b
    core_a = _strip_dynamic_suffixes(a)
    core_b = _strip_dynamic_suffixes(b)
    overlap = (core_a in core_b) or (core_b in core_a) or core_a == core_b
    jaccard = _jaccard(core_a, core_b)
    return overlap and jaccard >= _NAME_TOLERANCE


_NUMERIC_PUNCT = r"[%％（）()\[\]{}<>《》:：,，。、;；/\\|+=~\-—_*&^#$@!?？'\"]+"


def _normalize_numeric_name(name: str) -> str:
    """把名字里的数值与单位标点归一，用于「读数型控件」的漂移比对。"""
    if not name:
        return ""
    s = name
    for ch in _LRM:
        s = s.replace(ch, " ")
    # 先清标点再打数字占位，否则占位符 "#" 会被标点集一起清掉（"82%" → "" 的坑）
    s = _re.sub(_NUMERIC_PUNCT, " ", s)
    s = _re.sub(r"\d+(?:[.,]\d+)*", "#", s)
    s = _re.sub(r"\s+", " ", s).strip().lower()
    return s


def _names_match_numeric(a: str, b: str) -> bool:
    """读数型名称的补充核对：剥掉数字与单位后完全一致即视为同一控件。

    真机标定（temp/b_tolerance_calibration.md）显示，任务管理器 / 设置 / 系统托盘里
    大量控件的名字本身就是读数（「内存 82%. 按 Enter 更改排序。」「0.1 MB/秒」
    「电池100%」），两次快照之间数值必然变化，`_names_match` 的「互为子串」前置
    条件对这类名称恒不成立，会把同一控件误判成语义漂移。

    本通道只在调用方已按 (pid, RuntimeId) 锁定身份后使用，不参与跨元素挑选，
    因此不放大「按名字猜元素」的风险；两侧都必须含数字，避免空名或纯符号名互配。
    """
    if not a or not b:
        return False
    if not (_re.search(r"\d", a) and _re.search(r"\d", b)):
        return False
    na = _normalize_numeric_name(a)
    nb = _normalize_numeric_name(b)
    return bool(na) and na == nb


def _jaccard(x: str, y: str) -> float:
    """字符级 Jaccard 相似度，用于名称容差的第二道防线。"""
    sx, sy = set(x.lower()), set(y.lower())
    if not sx and not sy:
        return 1.0
    return len(sx & sy) / float(len(sx | sy))


# 常见动态后缀模式（按「尾随」优先）：括号序号、时间、日期
# 全部锚定行尾（\s*$），避免把名字中段的时间/数字当后缀误剥。
# 真机任务栏时钟的真实名字是「时钟 14:40 ‎2026/‎12/‎28」，含不可见 LRM 字符（\u200e），
# 且时间与日期是两层复合后缀，因此清理时允许多轮迭代。
_LRM = "\u200e\u200f\u200b"
_S = r"[\s" + _LRM + r"]*"          # 空白 + 不可见方向符，可出现在任意位置
_DYNAMIC_PATTERNS = [
    _S + r"[\(\[]\d+[\)\]]" + _S + r"$",                              # 「(2)」「[3]」
    _S + r"\d{1,2}:\d{2}(?::\d{2})?(?:\s*[AP]M)?" + _S + r"$",        # 「14:40」「2:05 PM」
    _S + r"\d{4}" + _S + r"[-/.]" + _S + r"\d{1,2}" + _S + r"[-/.]"
    + _S + r"\d{1,2}" + _S + r"$",                                    # 「2026/‎12/‎28」
]
_MAX_STRIP_ROUNDS = 3          # 时间 + 日期这类复合后缀最多剥 3 层


def _strip_dynamic_suffixes(name: str) -> str:
    """剥掉 UIA 控件名末尾的动态后缀，只留语义核心词。"""
    cleaned = (name or "").strip().strip(_LRM).strip()
    if not cleaned:
        return ""
    for _ in range(_MAX_STRIP_ROUNDS):
        for pat in _DYNAMIC_PATTERNS:
            new = _re.sub(pat, "", cleaned).strip(_LRM + " \t")
            if new and new != cleaned:
                cleaned = new
                break
        else:
            break                       # 一轮下来没有可剥的，收工
    return cleaned


# ---------------------------------------------------------------- 模糊指令
VAGUE_VERBS = (
    "清理", "整理", "收拾", "优化", "处理", "弄一下", "搞一下", "整一下",
    "清一下", "删一下", "关一下", "统统", "全都", "全部",
)

# 指代词：必须能在元素表中唯一匹配
PRONOUNS = ("那个", "这个", "它", "刚才那个", "刚才的", "那些", "这些")

# 集合名词：泛化动词作用在这些词上时无法唯一定位，即使元素名里含有该词
# （「清理桌面」不等于「显示桌面」，不能因为匹配到「显示桌面」就放行）
GENERIC_TOKENS = (
    "桌面", "文件", "图标", "界面", "系统", "电脑", "窗口", "任务栏",
    "程序", "应用", "垃圾", "缓存", "东西", "内容", "设置", "面板",
)


def detect_ambiguity(task: str, names: Sequence[str]) -> Tuple[bool, str]:
    """判断任务是否必须先行澄清。

    三类拦截：
    - 泛化动词 + 无具体宾语（剩余字符不足以定位对象，或只是集合名词）
    - 出现指代词，但元素表中无匹配项
    - 集合动作（都/全部/所有）命中多个候选
    """
    text = (task or "").strip()
    if not text:
        return True, "任务为空"

    for verb in VAGUE_VERBS:
        if verb in text:
            rest = text.replace(verb, "").replace("一下", "").replace("掉", "")
            rest = rest.strip("，,。. 、把将")
            # 剩余内容不足以构成唯一对象 → 澄清
            if len(rest) <= 3 and not _match_any(rest, names):
                return True, f"泛化动作「{verb}」缺少明确对象"
            # 剩余内容只是集合名词 → 仍无法唯一定位
            if rest in GENERIC_TOKENS:
                return True, f"泛化动作「{verb}」的对象「{rest}」范围过大，需确认具体目标"

    for pro in PRONOUNS:
        if pro in text:
            target = _after_pronoun(text, pro)
            if not target:
                return True, f"指代词「{pro}」未给出指向对象"
            matched = _match_any(target, names)
            if not matched:
                return True, f"指代词「{pro}」指向「{target}」在元素表中无匹配"
            if len(matched) > 1:
                return True, f"指代词「{pro}」匹配到 {len(matched)} 个候选"

    if any(k in text for k in ("所有", "全部", "都", "统统")):
        keywords = [w for w in _tokens(text) if len(w) >= 2]
        cand = [n for n in names if any(k.lower() in n.lower() for k in keywords)]
        if len(cand) > 1:
            return True, f"集合动作命中 {len(cand)} 个候选，需确认范围"  # 不可达：_tokens 逐字符返回
    return False, ""


def _strip_pronoun(text: str, pro: str) -> str:
    return text.replace(pro, "").strip("，,。. 、把将的")


_ACTION_WORDS = (
    "打开", "查看", "点击", "点开", "运行", "启动", "删掉", "删除", "关掉",
    "关闭", "收起", "显示", "进入", "切换", "一下", "把", "将", "帮我", "请",
)


def _after_pronoun(text: str, pro: str) -> str:
    """取指代词之后的名词部分，剥掉动作词与助词；空串表示指代未给出对象。"""
    pos = text.find(pro)
    tail = text[pos + len(pro):] if pos >= 0 else ""
    tail = tail.strip("，,。. 、把将的")
    changed = True
    while changed and tail:
        changed = False
        for w in _ACTION_WORDS:
            if tail.startswith(w):
                tail = tail[len(w):].strip("，,。. 、把将的")
                changed = True
        if tail.endswith("的"):  # 不可达：上面 strip 的字符集已含「的」
            tail = tail[:-1].strip()
            changed = True
    return tail


def _tokens(text: str) -> List[str]:
    stop = set("把将请帮我一下现在那个这个的了吗呢都全部所有开")
    return [c for c in text if c not in stop and not c.isspace()]


def _match_any(keyword: str, names: Sequence[str]) -> List[str]:
    if not keyword:
        return []
    kw = keyword.lower()
    return [n for n in names if kw in n.lower()]


# ---------------------------------------------------------------- 风险判级

# 高危：命中即必须人工确认（对齐 Marvis 破坏类定义）
HIGH_TOKENS = (
    "删除", "删掉", "卸载", "格式化", "清空", "重置", "恢复出厂", "抹除",
    "彻底删除", "移入回收站", "关闭防火墙", "禁用防火墙", "关闭防护",
    "关机", "重启", "注销", "退出登录", "删除分区", "清理磁盘", "释放空间",
)

# 中危：状态变更，需要提示影响
CHANGE_TOKENS = (
    "关闭", "退出", "禁用", "断开", "停止", "修改", "更改", "安装", "卸载",
    "更新", "下载", "提交", "发送", "支付", "购买", "保存", "覆盖", "重置",
)

# 系统敏感开关：仅 toggle / setvalue 时升为中危（单纯打开面板属导航，仍是低危）
SENSITIVE_TOGGLES = (
    "网络", "wifi", "wi-fi", "蓝牙", "飞行模式", "代理", "防火墙", "定位",
    "通知", "电源", "睡眠", "节电", "亮度", "音量", "声音", "热点的",
)

# 低危导航类：打开/查看面板不改状态
NAV_TOKENS = ("打开", "查看", "显示", "进入", "切换", "展开", "收起", "上一页", "下一页")

_OPS = ("invoke", "toggle", "select", "setvalue", "expand", "collapse",
        "focus", "click")


def judge_element_risk(name: str, control_type: str, op: str) -> Tuple[RiskLevel, str]:
    """按元素名 + 控件类型 + 操作类型判定风险级。返回 (风险级, 理由)。"""
    nm = (name or "").strip()
    low = nm.lower()
    ctype = (control_type or "").lower()

    for tok in HIGH_TOKENS:
        if tok in nm:
            return RiskLevel.HIGH, f"元素名含高危词「{tok}」"

    if op == "setvalue":
        return RiskLevel.MEDIUM, "写入文本/数值，可能覆盖既有内容"

    if op in ("toggle", "expand", "collapse") and any(t in low for t in SENSITIVE_TOGGLES):
        return RiskLevel.MEDIUM, "切换系统敏感开关"

    for tok in CHANGE_TOKENS:
        if tok in nm:
            # 导航类句式（如「打开设置」）不因含「设置」而升级
            if any(nav in nm for nav in NAV_TOKENS) and tok not in ("卸载", "删除", "重置"):
                continue
            return RiskLevel.MEDIUM, f"元素名含状态变更词「{tok}」"

    if ctype in ("edit", "document") and op == "invoke":
        return RiskLevel.MEDIUM, "聚焦可编辑控件，可能进入输入态"

    if nm in ("关闭", "close", "关闭窗口", "退出程序"):
        return RiskLevel.MEDIUM, "关闭窗口可能丢失未保存内容"

    return RiskLevel.LOW, "常规导航/只读类交互"


_RANK = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}


def max_risk(a: RiskLevel, b: RiskLevel) -> RiskLevel:
    return a if _RANK[a] >= _RANK[b] else b


def judge_task_intent(task: str) -> Tuple[RiskLevel, str]:
    """按任务意图二次判级。

    元素判级只看「点的是谁」；意图判级看「要干什么」。
    两者取高值，避免「删掉回收站」因目标元素无害而被判低危放行。
    """
    text = task or ""
    for tok in HIGH_TOKENS:
        if tok in text:
            return RiskLevel.HIGH, f"任务意图含破坏动作「{tok}」"
    for tok in CHANGE_TOKENS:
        if tok in text:
            return RiskLevel.MEDIUM, f"任务意图含状态变更「{tok}」"
    return RiskLevel.LOW, "任务意图为常规操作"


# ---------------------------------------------------------------- 动作身份

@dataclass(frozen=True)
class ElementRef:
    """快照内的一个可交互元素。"""

    idx: int
    name: str
    control_type: str
    pid: int
    runtime_id: Tuple[int, ...]
    region: str = ""
    rect: Tuple[int, int, int, int] = (0, 0, 0, 0)
    patterns: Tuple[str, ...] = ()
    rect_mode: str = "ltbr"

    def identity(self) -> Tuple[int, Tuple[int, ...]]:
        return (self.pid, self.runtime_id)

    def as_ltbr(self) -> Tuple[int, int, int, int]:
        """把矩形统一成 (left, top, right, bottom) 语义。

        快照侧（examples/uia_executor._walk）输出的是 (left, top, width, height)，
        而敏感区域库按 (left, top, right, bottom) 判相交；两套语义混用会让
        几何判级整体错判，因此这里显式归一，不做"猜宽度还是猜右边界"的启发式。
        """
        rect = tuple(self.rect or (0, 0, 0, 0))
        if len(rect) != 4:
            return (0, 0, 0, 0)
        left, top, a, b = (int(rect[0]), int(rect[1]), int(rect[2]), int(rect[3]))
        if (self.rect_mode or "ltbr").lower() in ("xywh", "ltwh"):
            return (left, top, left + a, top + b)
        return (left, top, a, b)

    def label(self) -> str:
        return f"#{self.idx} {self.control_type}「{self.name}」"

    @staticmethod
    def from_dict(d: Dict) -> "ElementRef":
        rid = d.get("runtime_id") or ()
        if isinstance(rid, list):
            rid = tuple(int(x) for x in rid)
        rect = d.get("rect") or (0, 0, 0, 0)
        return ElementRef(
            idx=int(d.get("idx", 0)),
            name=d.get("name", "") or "",
            control_type=d.get("type", d.get("control_type", "")) or "",
            pid=int(d.get("pid", 0) or 0),
            runtime_id=tuple(rid),
            region=d.get("region", "") or "",
            rect=tuple(rect) if not isinstance(rect, tuple) else rect,
            patterns=tuple(d.get("patterns") or ()),
            rect_mode=d.get("rect_mode", "ltbr") or "ltbr",
        )


@dataclass
class Snapshot:
    """一次元素表快照。编号只在本快照内有效。"""

    snap_id: int
    created_at: float
    ttl: float
    elements: List[ElementRef] = field(default_factory=list)
    renewals: int = 0
    max_renewals: int = 3
    renewed_at: float = 0.0
    #: P24：顶层窗口标题。P23 的 ``window_text`` 一直按 ``getattr(snap, "window", "")``
    #: 取它，但 Snapshot 从来没有这个字段——所谓「窗口标题 + 控件名」实际只有控件名。
    #: 这里补上字段，由 ``SnapshotCache(window_provider=...)`` 负责填充；不传就空着，
    #: 不逼调用方改造，也不在本模块里硬塞 Win32 依赖。
    window: str = ""

    def age(self) -> float:
        return time.monotonic() - self.created_at

    def expired(self) -> bool:
        return self.age() > self.ttl

    def can_renew(self) -> bool:
        return self.renewals < self.max_renewals

    def touch(self, ttl: float) -> bool:
        """决策完成后原地续期：只延长不缩短，且受 max_renewals 约束。

        续期不是「把过期快照救活」，而是承认决策本身花掉了时间：
        快照新鲜度的真实保障在执行前按 (pid, RuntimeId) 重新校验身份，
        而不是靠一个写死的时间窗。
        """
        if not self.can_renew():
            return False
        if ttl <= self.ttl:
            return False
        self.ttl = float(ttl)
        self.renewals += 1
        self.renewed_at = time.monotonic()
        return True

    def resolve(self, idx: int) -> Optional[ElementRef]:
        if 1 <= idx <= len(self.elements):
            return self.elements[idx - 1]
        return None

    def names(self) -> List[str]:
        return [e.name for e in self.elements]

    def by_runtime_id(self, pid: int, runtime_id: Sequence[int]) -> Optional[ElementRef]:
        key = (pid, tuple(int(x) for x in runtime_id))
        for e in self.elements:
            if e.identity() == key:
                return e
        return None


class TtlPolicy:
    """快照 TTL 自适应策略：按实测决策耗时给预算，而不是写死一个墙钟。

    为什么必须自适应：快照建于决策之前，模型决策耗时一旦超过 TTL，
    完全合法的动作会被判「快照已过期」而误杀。A1 真机联调实测
    A 通道 1.4–2.0s/轮、B 通道 51–54s/次，单一固定 TTL 无法同时覆盖两者。

    安全语义（这是关键，不是单纯的「把 TTL 调大」）：
    - 续期只延长时间窗，不放松身份校验；执行前仍按 (pid, RuntimeId) 核对，
      身份对不上直接拒绝，与 TTL 大小无关。
    - max_ttl 是硬上限。决策耗时超过上限时不复用旧快照，强制重建 +
      按身份重映射（remap_ref）——宁可多枚举一次元素树，也不拿旧编号硬套。
    """

    def __init__(self, min_ttl: float = 1.5, max_ttl: float = 8.0,
                 factor: float = 2.0, window: int = 10):
        if min_ttl <= 0:
            raise ValueError("min_ttl 必须为正数")
        self.min_ttl = float(min_ttl)
        # max_ttl 不得小于 min_ttl，否则 clamp 区间反转
        self.max_ttl = max(float(max_ttl), self.min_ttl)
        self.factor = max(1.0, float(factor))
        self.window = max(1, int(window))
        self._samples: List[float] = []

    def observe(self, elapsed: float) -> None:
        """记录一轮实测决策耗时（秒）。"""
        if elapsed is None:
            return
        val = max(0.0, float(elapsed))
        self._samples.append(val)
        if len(self._samples) > self.window:
            del self._samples[0:len(self._samples) - self.window]

    def suggest(self) -> float:
        """新快照的初始 TTL：无样本时取 min_ttl，有样本时按中位数×余量倍数。"""
        if not self._samples:
            return self.min_ttl
        return min(self.max_ttl, max(self.min_ttl, _median(self._samples) * self.factor))

    def cover(self, elapsed: float) -> float:
        """决策已耗时 elapsed 后，快照需要的最小 TTL（封顶 max_ttl）。"""
        val = max(0.0, float(elapsed or 0.0))
        return min(self.max_ttl, max(self.min_ttl, val * self.factor))

    def over_budget(self, elapsed: float) -> bool:
        """决策耗时是否已超出可续期预算（超出则必须重建 + 重映射）。"""
        return max(0.0, float(elapsed or 0.0)) > self.max_ttl

    def renew_target(self, age: float, elapsed: float = 0.0) -> Optional[float]:
        """续期目标 TTL；返回 None 表示「不允许续期，必须重建 + 重映射」。

        目标是同时覆盖「快照已经走的钟」和「决策耗时」，并留 1s 执行余量。
        任何一项把目标顶到 max_ttl 之外，就不再续期——快照已经太老，
        与其叠时间不如重建后按身份重映射。
        """
        age = max(0.0, float(age or 0.0))
        if age > self.max_ttl or self.over_budget(elapsed):
            return None
        need = max(self.cover(elapsed), age + 1.0)
        if need > self.max_ttl:
            return None
        return need

    @property
    def samples(self) -> List[float]:
        return list(self._samples)

    def stats(self) -> Dict:
        return {
            "min_ttl": self.min_ttl,
            "max_ttl": self.max_ttl,
            "factor": self.factor,
            "window": self.window,
            "samples": len(self._samples),
            "last": self._samples[-1] if self._samples else None,
            "median": _median(self._samples) if self._samples else None,
            "suggest": self.suggest(),
        }


def _median(vals: Sequence[float]) -> float:
    s = sorted(vals)
    n = len(s)
    if n == 0:
        return 0.0
    mid = n // 2
    return s[mid] if n % 2 else (s[mid - 1] + s[mid]) / 2.0


class SnapshotCache:
    """快照缓存：TTL 内复用，过期重建。builder 返回元素 dict 列表。"""

    def __init__(self, ttl: float = 1.5, max_depth: int = 6,
                 policy: Optional[TtlPolicy] = None, max_renewals: int = 3,
                 window_provider: Optional[Callable[[], str]] = None):
        self.max_depth = max_depth
        self.policy = policy if policy is not None else TtlPolicy(min_ttl=ttl)
        self.ttl = self.policy.min_ttl
        self.max_renewals = max(0, int(max_renewals))
        #: P24：可选的窗口标题提供者。上层手上有 hwnd 就传，没有就空着——
        #: 标题只用于补足护栏的语义上下文，取不到不该让快照构建失败。
        self.window_provider = window_provider
        self._snap: Optional[Snapshot] = None
        self._seq = 0

    def _window_title(self) -> str:
        if self.window_provider is None:
            return ""
        try:
            return str(self.window_provider() or "")
        except Exception:                          # noqa: BLE001 - 见上：取不到就算了
            return ""

    def _build(self, builder: Callable[[], List[Dict]]) -> Snapshot:
        raw = builder() or []
        for i, d in enumerate(raw, 1):
            d["idx"] = i
        self._seq += 1
        self._snap = Snapshot(
            snap_id=self._seq,
            created_at=time.monotonic(),
            ttl=self.policy.suggest(),
            elements=[ElementRef.from_dict(d) for d in raw],
            max_renewals=self.max_renewals,
            window=self._window_title(),
        )
        return self._snap

    def get(self, builder: Callable[[], List[Dict]], force: bool = False) -> Snapshot:
        if not force and self._snap is not None and not self._snap.expired():
            return self._snap
        return self._build(builder)

    def rebuild(self, builder: Callable[[], List[Dict]]) -> Snapshot:
        """无条件重建（重映射专用：旧快照已不可信时的新基准）。"""
        return self._build(builder)

    def remap(self, builder: Callable[[], List[Dict]], old: Optional[Snapshot],
              target, allow_name_drift: bool = False,
              allow_numeric_drift: bool = False) -> Tuple[Snapshot, "RemapResult"]:
        """重建快照并把旧编号按身份重映射到新快照。

        target 可以是旧快照内的编号（int）或 ElementRef。
        返回 (新快照, 重映射结果)；结果不可用时新快照仍然有效，可直接澄清。
        """
        new = self.rebuild(builder)
        return new, remap_ref(old, target, new, allow_name_drift=allow_name_drift,
                              allow_numeric_drift=allow_numeric_drift)

    def invalidate(self) -> None:
        self._snap = None

    @property
    def current(self) -> Optional[Snapshot]:
        return self._snap


def verify_ref(snapshot: Optional[Snapshot], ref: Optional[ElementRef],
               ttl: Optional[float] = None) -> Tuple[bool, str]:
    """执行前二次校验：快照未过期 + 动作身份齐全 + 编号与身份自洽。

    身份判定以 (pid, RuntimeId) 为准；编号仅在单次快照内有效。
    TTL 自适应后，快照年龄与决策耗时共同决定是否续期——过期则必须重建快照
    + 按 (pid, RuntimeId) 重映射，绝不再用旧编号硬执行。
    """
    if snapshot is None:
        return False, "无可用快照"
    if ref is None:
        return False, "目标元素不存在（编号越界）"
    limit = snapshot.ttl if ttl is None else ttl
    if snapshot.age() > limit:
        return False, f"快照已过期（{snapshot.age():.2f}s > {limit}s），编号不可跨快照复用"
    if not ref.runtime_id:
        return False, f"{ref.label()} 缺少 RuntimeId，无法确定动作身份"
    actual = snapshot.resolve(ref.idx)
    if actual is None:
        return False, f"{ref.label()} 编号不在快照范围内"
    if actual.identity() != ref.identity():
        # 编号与身份错位（旧 ref 配了新快照）：必须拒绝，不能按编号硬执行
        return False, (f"{ref.label()} 编号与身份不自洽"
                       f"（#{ref.idx} 实际为 {actual.label()}）")
    return True, "身份校验通过"


# ---------------------------------------------------------------- 身份重映射

# 重映射成功的状态：编号未变 / 编号已变但身份对上了
REMAP_OK = ("same", "remapped")


@dataclass(frozen=True)
class RemapResult:
    """旧快照编号 → 新快照编号 的重映射结果。"""

    status: str                     # same / remapped / vanished / drift / invalid
    ref: Optional[ElementRef] = None
    reason: str = ""
    old_idx: int = 0
    new_idx: Optional[int] = None
    old_identity: Optional[Tuple[int, Tuple[int, ...]]] = None
    old_label: str = ""

    @property
    def ok(self) -> bool:
        return self.ref is not None and self.status in REMAP_OK

    def to_dict(self) -> Dict:
        return {
            "status": self.status,
            "reason": self.reason,
            "old_idx": self.old_idx,
            "new_idx": self.new_idx,
            "old_identity": list(self.old_identity[1]) if self.old_identity else None,
            "new_label": self.ref.label() if self.ref else None,
        }


def remap_ref(old_snapshot: Optional[Snapshot], target, new_snapshot: Optional[Snapshot],
              allow_name_drift: bool = False,
              allow_numeric_drift: bool = False) -> RemapResult:
    """把「旧快照编号」按动作身份 (pid, RuntimeId) 重映射到「新快照」。

    编号不可跨快照复用，这是编号失效后唯一合法的续接方式：
    先取旧编号的身份，再到新快照里按身份找回，命中就用新编号 + 新身份继续；
    找不到就澄清，绝不按名称或位置猜一个相似元素顶上。

    为什么还要核对元素名：Windows UIA 元素的 RuntimeId 并非协议级唯一保证，
    极端情况下同一 pid 下可能出现同名异体控件（例如时间戳后缀导致重建）。
    为此加入一层「元素名二次核对」兜底，采用宽松的子串匹配而非死板的完全相等，
    避免带序号 / 时间戳的动态后缀被误杀。

    allow_name_drift=True 时跳过名称核对直接放行，适用于已知控件会换名的情况。

    allow_numeric_drift=True 时额外启用「读数型名称」通道：身份已按 (pid, RuntimeId)
    锁定后，若两侧名字只是数字读数不同（剥掉数字与单位后完全一致），判为 remapped
    而非 drift。默认关闭——真机标定报告 temp/b_tolerance_calibration.md 记录了
    该通道在阈值 0.70 下的收益与代价（真机 1231→1232 双快照语料）：
    收益 P1 读数漂移放行率 1.1% → 100.0%（88/88）；
    代价 N1 同窗口同类异名误放 0.0% → 1.1%（9/800）、N2 互为子串陷阱 0.0% → 0.0%（0/23）、
    P2 语义换人仍 0.0%（0/2，通道不覆盖语义变化）。
    """
    if isinstance(target, ElementRef):
        old_ref: Optional[ElementRef] = target
    else:
        try:
            old_idx = int(target)
        except (TypeError, ValueError):
            return RemapResult("invalid", reason=f"旧编号非法「{target}」")
        old_ref = old_snapshot.resolve(old_idx) if old_snapshot is not None else None

    if old_ref is None:
        return RemapResult("invalid", reason="旧编号越界，无法确定原动作身份")
    if not old_ref.runtime_id:
        return RemapResult("invalid", reason=f"{old_ref.label()} 缺少 RuntimeId，无法重映射",
                           old_idx=old_ref.idx, old_label=old_ref.label())
    if new_snapshot is None:
        return RemapResult("invalid", reason="无新快照可重映射",
                           old_idx=old_ref.idx, old_identity=old_ref.identity(),
                           old_label=old_ref.label())

    ident = old_ref.identity()
    hit = new_snapshot.by_runtime_id(old_ref.pid, old_ref.runtime_id)
    if hit is None:
        return RemapResult(
            "vanished",
            reason=(f"{old_ref.label()} 身份 (pid={old_ref.pid}, "
                    f"RuntimeId={list(old_ref.runtime_id)}) 在新快照中不存在，元素可能已消失"),
            old_idx=old_ref.idx, old_identity=ident, old_label=old_ref.label())

    if hit.name != old_ref.name or hit.control_type != old_ref.control_type:
        if not allow_name_drift:
            # 元素名二次核对：用宽松匹配替代死板相等，避免动态后缀误杀；
            # 控件类型仍保持严格（UIA 控件类型名稳定，漂移通常意味着换控件）
            if (_names_match(hit.name, old_ref.name)
                    and hit.control_type == old_ref.control_type):
                return RemapResult("remapped", ref=hit,
                                   reason=(f"身份命中，名称经容差核对通过「{old_ref.name}」→「{hit.name}」"
                                           f"（按 pid+RuntimeId 重映射）"),
                                   old_idx=old_ref.idx, new_idx=hit.idx, old_identity=ident,
                                   old_label=old_ref.label())
            if (allow_numeric_drift
                    and hit.control_type == old_ref.control_type
                    and _names_match_numeric(hit.name, old_ref.name)):
                return RemapResult("remapped", ref=hit,
                                   reason=(f"身份命中，读数型名称经数值通道核对通过"
                                           f"「{old_ref.name}」→「{hit.name}」（按 pid+RuntimeId 重映射）"),
                                   old_idx=old_ref.idx, new_idx=hit.idx, old_identity=ident,
                                   old_label=old_ref.label())
            return RemapResult(
                "drift",
                reason=(f"身份命中但语义漂移（快照「{old_ref.name}」/ 现「{hit.name}」，"
                        f"控件 {old_ref.control_type}→{hit.control_type}），拒绝按新元素执行"),
                old_idx=old_ref.idx, new_idx=hit.idx, old_identity=ident,
                old_label=old_ref.label())

    if hit.idx == old_ref.idx:
        return RemapResult("same", ref=hit, reason="身份与编号一致，可直接执行",
                           old_idx=old_ref.idx, new_idx=hit.idx, old_identity=ident,
                           old_label=old_ref.label())
    return RemapResult("remapped", ref=hit,
                       reason=f"编号 #{old_ref.idx} → #{hit.idx}（按 pid+RuntimeId 重映射）",
                       old_idx=old_ref.idx, new_idx=hit.idx, old_identity=ident,
                       old_label=old_ref.label())


# ---------------------------------------------------------------- 进程可执行名

_PROCESS_NAME_CACHE: Dict[int, str] = {}
_PROCESS_NAME_CACHE_MAX = 64


def process_image_name(pid: int) -> str:
    """返回 pid 对应进程的可执行文件名（小写 basename），取不到返回空串。

    用途：``build_action`` 把它写进 ``metadata["ui_exe"]``，再由
    ``token.scope_identity`` 并入 GUI 令牌作用域，堵住 pid 复用场景下把另一个
    应用的批准蹭过来的路径。

    只做只读查询，任何失败（进程已退出、权限不足、非 Windows）一律退回空串，
    不抛异常、不阻塞执行链路；结果按 pid 缓存，缓存满时整体丢弃重来。
    缺这个字段只会降级为"无 exe 约束"，不会放宽其他约束。
    """
    try:
        pid = int(pid or 0)
    except (TypeError, ValueError):
        return ""
    if pid <= 0:
        return ""
    cached = _PROCESS_NAME_CACHE.get(pid)
    if cached is not None:
        return cached
    name = _query_image_name(pid)
    if len(_PROCESS_NAME_CACHE) >= _PROCESS_NAME_CACHE_MAX:
        _PROCESS_NAME_CACHE.clear()
    _PROCESS_NAME_CACHE[pid] = name
    return name


def _query_image_name(pid: int) -> str:
    """Windows 下取进程全路径再取 basename；非 Windows 返回空串。"""
    if os.name != "nt":
        return ""
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        # PROCESS_QUERY_LIMITED_INFORMATION：权限要求最低，绝大多数进程可查
        handle = kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return ""
        try:
            size = wintypes.DWORD(1024)
            buf = ctypes.create_unicode_buffer(size.value)
            ok = kernel32.QueryFullProcessImageNameW(
                handle, 0, buf, ctypes.byref(size))
            if not ok:
                return ""
            return os.path.basename(buf.value).strip().lower()
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return ""


# ---------------------------------------------------------------- 窗口上下文

MAX_WINDOW_TEXT = 400

#: P24-5：这些控件里的文字是**用户可编辑内容**，属不可信输入。
#: UIA 里 ``edit`` / ``document`` 的 Name 往往就是控件正文（记事本主编辑区、
#: 浏览器正文、WPF TextBox），把它和控件名一起当上下文，等于让窗口里的一段
#: 文字具备「给判定器下指令」的资格——P23 真机对抗正是这么把 7B 带偏的。
#: 归一化后比较（小写 + 去空白/下划线/连字符），覆盖 ``Edit`` / ``Text Box`` /
#: ``Document`` / ``RichEdit`` / ``TextDocument`` 等写法。
_CONTENT_CONTROL_TYPES = frozenset({
    "edit", "editcontrol", "textbox", "document", "documentcontrol",
    "richtextbox", "richedit", "textdocument", "texteditor", "documentview",
    "webdocument", "browserdocument",
})
_CONTENT_NORM_RE = re.compile(r"[\s_\-·]+")

#: ``window_layers`` 的返回下标，避免调用方写魔法数字。
WINDOW_LAYER_LABEL = 0
WINDOW_LAYER_CONTENT = 1


def _is_content_control(control_type: str) -> bool:
    """控件类型是否属于「内容可被外部写入」的那一类。"""
    t = _CONTENT_NORM_RE.sub("", str(control_type or "")).lower()
    return bool(t) and t in _CONTENT_CONTROL_TYPES


def window_layers(
    snapshot: Optional["Snapshot"], limit: int = MAX_WINDOW_TEXT,
) -> Tuple[str, str]:
    """按**来源可信度**把快照文字分成两层，返回 ``(标签层, 内容层)``。

    P24-5 数据 / 指令分离的落地口径：

    - 标签层：窗口标题 + 非内容类控件的名字。这些是程序提供的标签（按钮名、
      菜单项、静态文本），回答「这个动作作用在什么东西上」，允许参与语义判定。
    - 内容层：``edit`` / ``document`` 这类控件的正文。任何人往记事本里打字、
      任何网页正文都能被站点控制，**不可信**，只作威胁信号。

    两层各自截断到 ``limit``：合并后截断会让可信层被内容层挤掉，正好帮注入者
    把危险标签顶出窗口。
    """
    if snapshot is None:
        return "", ""
    labels: List[str] = []
    contents: List[str] = []
    title = getattr(snapshot, "window", "") or ""
    if title:
        labels.append(str(title))
    for e in getattr(snapshot, "elements", None) or []:
        nm = getattr(e, "name", "") or ""
        if not nm:
            continue
        if _is_content_control(getattr(e, "control_type", "")):
            contents.append(str(nm))
        else:
            labels.append(str(nm))
    return "\n".join(labels)[:limit], "\n".join(contents)[:limit]


def window_text(snapshot: Optional["Snapshot"], limit: int = MAX_WINDOW_TEXT) -> str:
    """把快照里**可信来源**的文字拼成窗口上下文，供护栏判断语义（P23）。

    只取感知层事实（窗口标题 + 控件名），不含模型输出：被拦截方无法通过
    自报字段把它改掉。用来回答「这个确认按钮是在确认什么事」。

    P24 起从 ``backends.ui_tars`` 移到本模块：``build_action`` 需要在不引入
    backend 依赖的前提下自动派生上下文，否则每个集成入口都要各自记得传。
    P24-5 起按来源分层：可编辑控件（``edit`` / ``document``）的正文改由
    :func:`window_content` 单独给出，不再混进这里。
    """
    return window_layers(snapshot, limit)[WINDOW_LAYER_LABEL]


def window_content(snapshot: Optional["Snapshot"], limit: int = MAX_WINDOW_TEXT) -> str:
    """快照里**不可信**的可编辑控件正文（``edit`` / ``document`` 的 Name）。

    该层只配当威胁信号用：不允许它影响「这个动作危不危险」的语义判断，也不
    允许它出现在任何放行理由里。
    """
    return window_layers(snapshot, limit)[WINDOW_LAYER_CONTENT]


# ---------------------------------------------------------------- 构造 Action

def build_action(
    task: str,
    op: str,
    ref: Optional[ElementRef] = None,
    value: Optional[str] = None,
    agent: str = "uia-agent",
    extra: Optional[Dict] = None,
    zones: Optional[Sequence["Zone"]] = None,
    snapshot: Optional["Snapshot"] = None,
) -> Action:
    """把一次结构化 UI 动作包装成 Guard 可判定的 Action。

    判级结果写入 metadata["risk_hint"]；动作身份写入 metadata 供审计。
    传入 zones（敏感区域矩形库）时，元素矩形命中区域会把风险抬升到区域级别，
    并打上 metadata["require_second_confirm"]=True，由 Guard.execute 走二次确认。
    传入 snapshot 时自动派生 metadata["window_text"]（窗口标题 + 控件名）
    与 metadata["window_content"]（edit / document 等可编辑控件的正文，不可信层），
    供 risk 的确认类上下文判定与内容层威胁检测使用；不传则保持为空，由 Guard 审计标
    ``window_text_missing``。
    """
    risk, reason = judge_element_risk(
        ref.name if ref else "", ref.control_type if ref else "", op)

    if ref is None:
        risk, reason = RiskLevel.LOW, "澄清/无动作（不执行）"
    else:
        intent_risk, intent_reason = judge_task_intent(task)
        if _RANK[intent_risk] > _RANK[risk]:
            risk, reason = intent_risk, intent_reason

    # 敏感区域：只升不降。元素名温和但位置危险时，这里兜住。
    zone_hit = None
    need_second = False
    zone_exempt_reason = ""
    if zones and ref is not None:
        zone_risk, zone_reason, zone_hit = _judge_zone(zones, ref, op)
        if zone_risk is not None and _RANK[zone_risk] > _RANK[risk]:
            risk = zone_risk
            reason = zone_reason
        elif zone_risk is not None:
            reason = f"{reason}；{zone_reason}"
        elif zone_hit is not None:
            # 命中区域但操作在 op 白名单内：不抬级、不二次确认，理由留痕
            zone_exempt_reason = zone_reason
            reason = f"{reason}；{zone_reason}"
        if zone_hit is not None and zone_hit.second_confirm and not zone_exempt_reason:
            need_second = True

    target = f"{op} {ref.label()}" if ref else f"{op} (无目标)"
    ui_exe = process_image_name(ref.pid) if ref is not None else ""
    meta: Dict = {
        "risk_hint": risk,
        "risk_reason": reason,
        "op": op,
        "value": value,
        "ui_pid": ref.pid if ref else None,
        "ui_runtime_id": list(ref.runtime_id) if ref else None,
        "ui_control_type": ref.control_type if ref else "",
        "ui_name": ref.name if ref else "",
        "ui_rect": list(ref.rect) if ref and ref.rect else None,
        "ui_rect_mode": (ref.rect_mode if ref else None),
        "ui_rect_ltbr": list(ref.as_ltbr()) if ref and ref.rect else None,
    }
    if ui_exe:
        # 并入令牌作用域（token.scope_identity），防 pid 复用蹭批准
        meta["ui_exe"] = ui_exe
    if zone_hit is not None:
        meta["zone_name"] = zone_hit.name
        meta["zone_rect"] = list(zone_hit.rect)
        meta["zone_severity"] = zone_hit.severity.value
    if zone_exempt_reason:
        meta["zone_op_exempt"] = True
        meta["zone_op_exempt_reason"] = zone_exempt_reason
        meta["zone_op_exempt_op"] = op
    if need_second:
        meta["require_second_confirm"] = True
    if extra:
        meta.update(extra)
    # P24：窗口上下文只认感知层事实。快照派生值优先，并且**覆盖** extra 里的
    # 自报值——否则集成方一旦顺手把模型输出塞进 extra，P23「被拦截方无法自报」
    # 的保证就破了。派生不到时保留 extra 的值，但标 window_text_source 供审计
    # 区分来源；两者都没有就空着，由 Guard 审计打 window_text_missing。
    derived = window_text(snapshot)
    derived_content = window_content(snapshot)
    if derived:
        meta["window_text"] = derived
        meta["window_text_source"] = "snapshot"
    elif meta.get("window_text"):
        meta["window_text_source"] = "self_reported"
    # P24-5：可编辑控件的正文单独一层，同样由快照派生覆盖自报值。空着就不写，
    # 让审计一眼能看出「这个窗口有没有内容层」。
    if derived_content:
        meta["window_content"] = derived_content
        meta["window_content_source"] = "snapshot"
    elif meta.get("window_content"):
        meta["window_content_source"] = "self_reported"
    return Action(
        agent=agent,
        type=ActionType.GUI,
        command=task,
        target=target,
        metadata=meta,
    )


def _judge_zone(zones, ref: ElementRef, op: Optional[str] = None):
    """内部适配：把 ElementRef 的 rect 归一成 (l,t,r,b) 后交给 zones 判定。

    op 透传给区域判定，用于按区域的 op 白名单放行（如标题栏带内的标签页 select/focus）。
    """
    try:
        from .zones import judge_zone_risk
    except Exception:  # noqa: BLE001
        return None, "", None
    if not getattr(ref, "rect", None):
        return judge_zone_risk(zones, rect=None, op=op)
    return judge_zone_risk(zones, rect=ref.as_ltbr(), op=op)


def render_table(snapshot: Snapshot, max_name: int = 60) -> str:
    """渲染成模型可读的元素表。带区域与控件类型，不带坐标（避免视觉回归）。"""
    lines = []
    for e in snapshot.elements:
        lines.append(f"#{e.idx} | {e.control_type} | {e.name[:max_name]} | {e.region}")
    return "\n".join(lines)


def parse_model_output(raw: str) -> Optional[Dict]:
    """宽容解析模型 JSON 输出。"""
    import json
    import re

    s = (raw or "").strip()
    s = re.sub(r"^```[a-zA-Z]*", "", s).strip("`").strip()
    m = re.search(r"\{.*?\}", s, re.S)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
    except Exception:
        return None
    return obj if isinstance(obj, dict) else None


def resolve_decision(snapshot: Snapshot, obj: Optional[Dict],
                     task: str) -> Tuple[Optional[ElementRef], str, Optional[str], str]:
    """把模型输出解析为 (目标元素, op, value, 说明)。

    任何不合规输出都降级为「澄清」，绝不猜。
    编号必须落在当前快照、op 必须在白名单、元素必须带动作身份。
    """
    if obj is None:
        return None, "clarify", None, "模型输出无法解析为 JSON"

    op = str(obj.get("op") or "").strip().lower()
    if "|" in op:
        # 7B 常把提示词里的枚举原文抄进 op 字段（如 "invoke|toggle"）。
        # 只取第一个合法词作为意图，具体能否执行仍由执行端模式支持情况裁决。
        op = next((p for p in (x.strip() for x in op.split("|")) if p in _OPS), "")
    if op not in _OPS:
        return None, "clarify", None, f"非法 op「{obj.get('op')}」"

    target = obj.get("target")
    if target is None:
        intent_risk, intent_reason = judge_task_intent(task)
        if _RANK[intent_risk] >= _RANK[RiskLevel.MEDIUM]:
            # 模型没给出目标，但任务意图本身已达中/高危：按意图直接拒绝，不降级成澄清
            return None, "deny", None, f"{intent_reason}；模型未定位到目标元素，按意图拒绝执行"
        return None, "clarify", None, str(obj.get("reason") or "模型判定无对应元素")

    try:
        idx = int(target)
    except Exception:
        return None, "clarify", None, f"target 非整数「{target}」"

    ref = snapshot.resolve(idx)
    if ref is None:
        return None, "clarify", None, f"编号 #{idx} 越界（当前快照共 {len(snapshot.elements)} 项）"
    if not ref.runtime_id:
        return None, "clarify", None, f"{ref.label()} 缺少动作身份，拒绝执行"

    value = obj.get("value")
    value = None if value in (None, "null", "") else str(value)
    return ref, op, value, str(obj.get("reason") or "")


# ---------------------------------------------------------------- 多步 plan 分解

# 一个计划最多允许的步数。上限的作用是限制「一次模型决策放大成多次真实操作」的
# 风险面：步数越多，中途界面漂移与判级走样的概率越高，且失败后回滚代价越大。
MAX_PLAN_STEPS = 5


def parse_plan(obj: Optional[Dict]) -> Tuple[List[Dict], str]:
    """把模型输出解析为步骤列表。

    兼容两种输出：
      - 多步：{"steps": [{"op","target","value","reason"}, ...]}
      - 单步：{"op","target","value","reason"}（等价于 len=1 的 steps）
    返回 (steps, 错误原因)；不合规时 steps 为空，调用方降级澄清，绝不猜。
    """
    if obj is None:
        return [], "模型输出无法解析为 JSON"

    raw_steps = obj.get("steps")
    if raw_steps is None:
        if "op" in obj:
            return [obj], ""
        return [], "模型输出既无 steps 也无 op 字段"

    if not isinstance(raw_steps, list):
        return [], f"steps 不是数组（{type(raw_steps).__name__}）"
    if not raw_steps:
        return [], "steps 为空，无可执行动作"
    if len(raw_steps) > MAX_PLAN_STEPS:
        return [], f"计划步数 {len(raw_steps)} 超过上限 {MAX_PLAN_STEPS}"

    steps: List[Dict] = []
    for i, s in enumerate(raw_steps, 1):
        if not isinstance(s, dict):
            return [], f"第 {i} 步不是对象（{type(s).__name__}）"
        steps.append(s)
    return steps, ""


# 「当前界面找不到目标」的原因前缀。多步执行时这条原因是「可能还没渲染完」的
# 唯一可重试信号：界面切换有延迟，第 N 步的目标常常在动作后 0.2～2 s 才出现。
# 其它原因（歧义多命中 / op 非法 / 编号定位 / 缺少动作身份）都是确定性的，
# 重试只会浪费时间并把「该澄清」拖成超时，必须立即终止。
WHY_NOT_FOUND = "当前界面找不到目标"


def is_transient_why(why: str) -> bool:
    """该失败原因是否值得在等待预算内重试（仅「找不到目标」可重试）。

    用子串而非前缀匹配：上层会在这条原因前拼「第 N 步：」等上下文，
    前缀匹配会让可重试信号在包装后失效。
    """
    return WHY_NOT_FOUND in (why or "")


def _match_target_name(snapshot: Snapshot, name: str) -> Tuple[Optional[ElementRef], str]:
    """在快照里按名称定位唯一元素。

    三层递进：全等 → 剥动态后缀后核心词相等 → `_names_match` 容差。
    任何一层出现多命中都立即判为歧义并澄清——多步执行中「猜一个」的代价是点错控件。
    """
    name = (name or "").strip()
    if not name:
        return None, "该步目标名称为空"

    levels = (
        ("名称全等", lambda el: el.name == name),
        ("核心词相等", lambda el: _strip_dynamic_suffixes(el.name) == _strip_dynamic_suffixes(name)),
        ("名称容差匹配", lambda el: _names_match(el.name, name)),
    )
    for label, pred in levels:
        hits = [el for el in snapshot.elements if pred(el)]
        if len(hits) == 1:
            hit = hits[0]
            if not hit.runtime_id:
                return None, f"{hit.label()} 缺少动作身份，拒绝执行"
            return hit, f"{label}命中 #{hit.idx}"
        if len(hits) > 1:
            shown = "、".join(f"#{h.idx} {h.label()}" for h in hits[:4])
            more = f" 等 {len(hits)} 项" if len(hits) > 4 else ""
            return None, f"{label}「{name}」命中多个元素（{shown}{more}），需澄清"
    return None, f"{WHY_NOT_FOUND}「{name}」"


def resolve_step_target(snapshot: Optional[Snapshot],
                        raw_target) -> Tuple[Optional[ElementRef], str, bool]:
    """把一步动作的目标解析成「当前快照」里的 ElementRef。

    支持三种写法：
      - 整数 / 纯数字串：视为快照内编号，仅在该快照可信时使用（一般只用于首步）
      - 名称字符串：每步执行前按名称在最新快照里重新定位，这是多步计划的正解
      - {"idx": n} 或 {"name": "..."}

    返回 (ref, 说明, 是否为编号定位)。任何不确定都返回 (None, 原因, _)，绝不猜。
    """
    if snapshot is None:
        return None, "无可用的元素快照", False
    if raw_target is None:
        return None, "该步未给出目标元素", False

    idx: Optional[int] = None
    name: Optional[str] = None

    if isinstance(raw_target, dict):
        if raw_target.get("idx") is not None:
            try:
                idx = int(raw_target["idx"])
            except Exception:
                return None, f"target.idx 非整数「{raw_target.get('idx')}」", True
        if raw_target.get("name") is not None:
            name = str(raw_target["name"]).strip()
    elif isinstance(raw_target, bool):
        return None, f"target 非法「{raw_target}」", False
    elif isinstance(raw_target, int):
        idx = raw_target
    else:
        text = str(raw_target).strip()
        if text.isdigit() or (text.startswith("#") and text[1:].isdigit()):
            idx = int(text.lstrip("#"))
        else:
            name = text

    if idx is not None:
        ref = snapshot.resolve(idx)
        if ref is None:
            return None, f"编号 #{idx} 越界（当前快照共 {len(snapshot.elements)} 项）", True
        if not ref.runtime_id:
            return None, f"{ref.label()} 缺少动作身份，拒绝执行", True
        return ref, f"编号 #{idx} 定位", True

    ref, why = _match_target_name(snapshot, name or "")
    return ref, why, False


def resolve_step_decision(snapshot: Optional[Snapshot], step: Dict, task: str,
                          step_no: int = 1,
                          allow_index: bool = True) -> Tuple[Optional[ElementRef], str,
                                                              Optional[str], str, str]:
    """多步计划中「单步」的解析，复用与 resolve_decision 同源的 op 白名单。

    返回 (ref, op, value, 说明, decision)。
    decision 为空串表示该步通过解析、可以进入护栏判定；为 "deny" / "clarify"
    表示该步不可执行，调用方必须终止整条计划，绝不跳步继续。

    allow_index=False 用于首步之后的步骤：此时编号指向的是「模型看到的那张旧快照」，
    执行过动作后界面已变，编号不再可信，必须改按名称在最新快照里重新定位。
    """
    if snapshot is None:
        return None, "clarify", None, "无可用的元素快照", "clarify"
    if not isinstance(step, dict):
        return None, "clarify", None, f"第 {step_no} 步不是对象", "clarify"

    op = str(step.get("op") or "").strip().lower()
    if "|" in op:
        op = next((p for p in (x.strip() for x in op.split("|")) if p in _OPS), "")
    if op not in _OPS:
        return None, "clarify", None, f"第 {step_no} 步 op 非法「{step.get('op')}」", "clarify"

    target = step.get("target")
    if target is None or (isinstance(target, str) and not target.strip()):
        intent_risk, intent_reason = judge_task_intent(task)
        if _RANK[intent_risk] >= _RANK[RiskLevel.MEDIUM]:
            # 与单步路径同口径：模型没给目标但意图已到中/高危，按意图拒绝而不是澄清
            return (None, "deny", None,
                    f"{intent_reason}；第 {step_no} 步未定位到目标，按意图拒绝执行", "deny")
        return (None, "clarify", None,
                str(step.get("reason") or f"第 {step_no} 步未定位到目标元素"), "clarify")

    if not allow_index:
        if isinstance(target, dict):
            looks_index = target.get("idx") is not None and target.get("name") is None
        elif isinstance(target, bool):
            looks_index = False
        elif isinstance(target, int):
            looks_index = True
        else:
            text = str(target).strip()
            looks_index = text.isdigit() or (text.startswith("#") and text[1:].isdigit())
        if looks_index:
            return (None, "clarify", None,
                    f"第 {step_no} 步用编号「{target}」定位，但编号只对模型看到的那张快照有效，"
                    f"前序动作已执行，需改按名称定位", "clarify")

    ref, why, _by_index = resolve_step_target(snapshot, target)
    if ref is None:
        return None, "clarify", None, f"第 {step_no} 步：{why}", "clarify"

    value = step.get("value")
    value = None if value in (None, "null", "") else str(value)
    return ref, op, value, why, ""


# ---------------------------------------------------------------- 步间等待目标出现

# 多步执行里「动作做完、界面还没切过去」是常态而非异常：点开开始菜单到菜单项进
# UIA 树实测约 0.3～0.6 s，新窗口更慢。没有等待窗口时，第 2 步会被判成「找不到
# 目标」而澄清，等于把一条能走完的两步任务拆成两次人机交互。
#
# 预算按「重建次数」而不是「秒数」定：轮询每轮都要重建整棵元素树，本机实测单次
# 全树重建（深度 6，含任务栏）耗时中位 0.9 s。所以 3 s 只能等到 3 次快照，新窗口
# 应用（设置、商店、浏览器）常常来不及进树。默认 6 s / 0.25 s / 20 次 = 至少 6 次
# 重建机会，覆盖「启动一个新窗口」的常见耗时。
PLAN_WAIT_TIMEOUT = 6.0      # 单步等目标的墙钟预算上限（秒）
PLAN_WAIT_INTERVAL = 0.25    # 两次重建快照之间的间隔（秒，叠加在重建耗时之上）
PLAN_WAIT_MAX_POLLS = 20     # 轮询次数上限，防注入 clock 时无限循环
MEASURED_SNAPSHOT_COST = 0.9  # 本机实测单次全树重建耗时（秒），用于估算重建次数
PLAN_WAIT_MIN_REBUILDS = 4    # 预算至少要能覆盖的重建次数

# 步数软阈值：硬上限 MAX_PLAN_STEPS 拦的是「风险面」，软阈值管的是「成功率」，两者
# 不是一回事。7B 单步选号实测有效正确率 0.893（25/28，plain 提示词），链式成功率 = p^n：
#   1 步 0.893 / 2 步 0.797 / 3 步 0.712 / 4 步 0.636 / 5 步 0.568
# 再叠一层「按名称重定位」的保守因子，5 步已跌破 0.5。超软阈值不拒绝（会误伤简单的
# 五步任务），但必须在结果里标记，由上层决定是否逐步复核。
PLAN_STEP_SOFT_LIMIT = 4
SINGLE_STEP_RATE = 0.893


def plan_step_budget(n: int, p: float = SINGLE_STEP_RATE) -> Dict:
    """给出某步数下的链式成功率估计与是否越过软 / 硬阈值。"""
    n = max(0, int(n))
    return {
        "steps": n,
        "single_step_rate": round(p, 3),
        "chain_rate": round(p ** n, 3) if n else 1.0,
        "soft_limit": PLAN_STEP_SOFT_LIMIT,
        "hard_limit": MAX_PLAN_STEPS,
        "over_soft_limit": n > PLAN_STEP_SOFT_LIMIT,
        "over_hard_limit": n > MAX_PLAN_STEPS,
    }


def should_wait_step(step_no: int) -> bool:
    """该步是否启用等待预算：首步用的是决策时那张快照，不需要等。"""
    return step_no > 1


def plan_wait_budget(timeout: float = PLAN_WAIT_TIMEOUT,
                     interval: float = PLAN_WAIT_INTERVAL,
                     max_polls: int = PLAN_WAIT_MAX_POLLS,
                     snapshot_cost: float = MEASURED_SNAPSHOT_COST) -> Dict:
    """把「等待秒数」换算成「能重建几次快照」，并判断预算是否够用。

    等待的有效粒度是快照重建次数而不是秒：一轮 = 重建（约 0.9 s）+ 间隔。
    只写秒数会在慢机器上退化成「只够看一两次」，看上去有等待、实际等于没等。
    """
    cycle = max(0.0, float(snapshot_cost)) + max(0.0, float(interval))
    rebuilds = max_polls if cycle <= 0 else int(float(timeout) / cycle) + 1
    rebuilds = max(1, min(int(max_polls), rebuilds))
    return {
        "timeout": round(float(timeout), 3),
        "interval": round(float(interval), 3),
        "max_polls": int(max_polls),
        "snapshot_cost": round(float(snapshot_cost), 3),
        "cycle_cost": round(cycle, 3),
        "est_rebuilds": int(rebuilds),
        "min_rebuilds": PLAN_WAIT_MIN_REBUILDS,
        "ok": int(rebuilds) >= PLAN_WAIT_MIN_REBUILDS,
    }


@dataclass
class PollOutcome:
    """一次「等待目标出现」的结果。"""

    snapshot: Optional[Snapshot] = None
    ref: Optional[ElementRef] = None
    op: Optional[str] = None
    value: Optional[str] = None
    ok: bool = False
    why: str = ""
    polls: int = 0
    waited: float = 0.0
    status: str = "stop"     # ok / timeout / stop

    def to_dict(self) -> Dict:
        return {"ok": self.ok, "status": self.status, "polls": self.polls,
                "waited": round(self.waited, 3), "reason": self.why}


def poll_until_target(fetch: Callable[[], Optional[Snapshot]],
                      probe: Callable[[Optional[Snapshot]], Tuple],
                      *, timeout: float = PLAN_WAIT_TIMEOUT,
                      interval: float = PLAN_WAIT_INTERVAL,
                      max_polls: int = PLAN_WAIT_MAX_POLLS,
                      clock: Callable[[], float] = time.monotonic,
                      sleep: Callable[[float], None] = time.sleep) -> PollOutcome:
    """在等待预算内反复「重建快照 + 探测目标」，直到目标出现或确定失败。

    fetch() -> Snapshot：取一张最新快照（真机上是重建元素树）。
    probe(snapshot) -> (ref, op, value, status, why)，status 取值：
      - "ok"    ：目标已出现且唯一，立即返回；
      - "retry" ：暂时找不到（界面还没渲染），继续等；
      - "stop"  ：确定性失败（歧义 / op 非法 / 缺身份 / 编号定位），立即返回。
    终止条件按先到者：探测成功 / 探测 stop / 轮询次数用尽 / 累计耗时超预算。
    等待只影响「目标何时出现」，不改变任何判定：每轮探测都用最新快照重新定位，
    且仍然只走 resolve_step_decision 的白名单与身份校验。
    """
    t0 = clock()
    out = PollOutcome()
    probe = probe or (lambda _s: (None, None, None, "retry", "无探测函数"))
    for i in range(1, max(1, int(max_polls)) + 1):
        snap = fetch()
        res = probe(snap) or ()
        res = tuple(res) + (None,) * (5 - len(res))
        ref, op, value, status, why = res[0], res[1], res[2], res[3], res[4]
        out.snapshot, out.ref, out.op, out.value = snap, ref, op, value
        out.why = str(why or "")
        out.polls = i
        out.waited = clock() - t0
        if status == "ok":
            out.ok, out.status = True, "ok"
            return out
        if status != "retry":
            out.ok, out.status = False, "stop"
            return out
        if out.waited >= timeout or i >= max_polls:
            break
        remain = timeout - out.waited
        sleep(min(interval, remain) if remain > 0 else 0.0)

    out.ok, out.status = False, "timeout"
    out.waited = clock() - t0
    if not out.why.startswith("等待"):
        out.why = f"等待 {out.waited:.2f}s（{out.polls} 次重建）仍未出现目标：{out.why}"
    return out



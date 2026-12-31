"""P20-B3 感知快照：把「截屏 + OCR + UIA 元素表」合成一份可审计的画面事实。

这一层的存在意义是给判定层一个**不依赖模型自述**的第二感知源：

- UIA 给的是结构（控件树、Name、矩形），但 Name 为空或与屏幕文字不一致时，
  结构本身无法自证；
- OCR 给的是屏幕上真实呈现的文字，但与控件身份无关；
- 两者相交才产生"这个控件到底写着什么"的事实。

``digest`` 是规范化后的 uia_nodes + ocr_blocks 的 sha256。审计只写 digest，
不写原文——既避免界面原文（可能含账号、金额）外泄，又能让事后复核发现
"审计里的画面事实被换过"。
"""
from __future__ import annotations

import hashlib
import json
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .capture import CaptureFrame, Rect, WindowCapturer
from .ocr import (BaseOcrEngine, NullOcrEngine, OcrBlock, OcrEngineError,
                  blocks_text, load_engine)

Point = Tuple[int, int]


# ---------------------------------------------------------------- UIA 投影

@dataclass(frozen=True)
class UiaNode:
    """UIA 元素的感知层投影。不直接复用 ``uia.ElementRef``，避免感知层被它的
    身份/模式字段绑死；需要时用 ``from_element`` 转换。"""

    idx: int
    name: str
    control_type: str
    rect: Tuple[int, int, int, int]
    pid: int = 0

    @property
    def screen_rect(self) -> Rect:
        return Rect.from_ltbr(self.rect)

    def as_dict(self) -> Dict[str, object]:
        return {"idx": self.idx, "name": self.name,
                "type": self.control_type, "rect": list(self.rect), "pid": self.pid}

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "UiaNode":
        rect = tuple(int(v) for v in (d.get("rect") or (0, 0, 0, 0)))[:4]
        while len(rect) < 4:
            rect = rect + (0,)
        # 模型/配置里常见 (x, y, w, h)；几何语义必须统一成 ltbr，
        # 否则元素矩形会与 OCR 块错位，交叉校验直接失效。
        if str(d.get("rect_mode", "ltbr") or "ltbr").lower() in ("xywh", "ltwh"):
            rect = (rect[0], rect[1], rect[0] + rect[2], rect[1] + rect[3])
        return UiaNode(idx=int(d.get("idx", 0) or 0),
                       name=str(d.get("name", "") or ""),
                       control_type=str(d.get("type", d.get("control_type", "")) or ""),
                       rect=rect,
                       pid=int(d.get("pid", 0) or 0))

    @staticmethod
    def from_element(element: Any) -> "UiaNode":
        """从 ``uia.ElementRef`` 或同形字典转换（rect 统一成 ltbr 屏幕坐标）。"""
        if isinstance(element, dict):
            element = _DictElement(element)
        as_ltbr = getattr(element, "as_ltbr", None)
        rect = tuple(int(v) for v in (as_ltbr() if callable(as_ltbr) else
                                      (getattr(element, "rect", (0, 0, 0, 0)) or (0, 0, 0, 0))))
        return UiaNode(idx=int(getattr(element, "idx", 0) or 0),
                       name=str(getattr(element, "name", "") or ""),
                       control_type=str(getattr(element, "control_type", "") or ""),
                       rect=rect[:4] if len(rect) >= 4 else (0, 0, 0, 0),
                       pid=int(getattr(element, "pid", 0) or 0))


class _DictElement:
    """把快照字典包成带 ``as_ltbr()`` 的对象，供 UiaNode.from_element 统一处理。"""

    def __init__(self, d: Dict[str, Any]) -> None:
        self._d = d
        self.idx = int(d.get("idx", 0) or 0)
        self.name = str(d.get("name", "") or "")
        self.control_type = str(d.get("type", d.get("control_type", "")) or "")
        self.pid = int(d.get("pid", 0) or 0)
        self.rect = tuple(d.get("rect") or (0, 0, 0, 0))
        self.rect_mode = str(d.get("rect_mode", "ltbr") or "ltbr")

    def as_ltbr(self) -> Tuple[int, int, int, int]:
        rect = tuple(int(v) for v in self.rect)[:4]
        while len(rect) < 4:
            rect = rect + (0,)
        left, top, a, b = rect
        if self.rect_mode.lower() in ("xywh", "ltwh"):
            return (left, top, left + a, top + b)
        return rect


# ---------------------------------------------------------------- 文本一致性

_PUNCT = set(" \t\r\n\u3000:：;；,，.。!！?？()（）[]【】<>《》\"'`·-_/\\|*#@~^&+=%$")


def normalize_text(text: str) -> str:
    """规范化：全角转半角、去空白与常见标点、统一小写。

    只做"人眼认为相同就算相同"的归一，不做同义词改写——同义改写属于猜测，
    P21 明确禁止。
    """
    if not text:
        return ""
    out = unicodedata.normalize("NFKC", str(text)).lower()
    return "".join(ch for ch in out if ch not in _PUNCT)


def _bigrams(text: str) -> set:
    if len(text) < 2:
        return {text} if text else set()
    return {text[i:i + 2] for i in range(len(text) - 1)}


def texts_agree(uia_name: str, ocr_text: str, min_ratio: float = 0.5) -> Optional[bool]:
    """判断两段文本是否指向同一目标。

    返回 ``None`` 表示**无法判定**（任一侧为空），调用方必须按"未知"处理：
    OCR 空不等于界面没字，UIA 空也不等于控件无标题。
    """
    a, b = normalize_text(uia_name), normalize_text(ocr_text)
    if not a or not b:
        return None
    if a == b:
        return True
    if a in b or b in a:
        return True
    ga, gb = _bigrams(a), _bigrams(b)
    if not ga or not gb:
        return False
    ratio = len(ga & gb) / float(len(ga | gb))
    return ratio >= min_ratio


# ---------------------------------------------------------------- 目标事实

@dataclass(frozen=True)
class TargetFact:
    """"这个目标是什么"的交叉事实。``agree`` 为三态：True/False/None(未知)。"""

    point: Optional[Point] = None
    uia_node: Optional[UiaNode] = None
    name_from_uia: str = ""
    name_from_ocr: str = ""
    agree: Optional[bool] = None
    reason: str = ""
    ocr_block_count: int = 0

    @property
    def known(self) -> bool:
        return self.agree is not None

    def as_dict(self) -> Dict[str, object]:
        return {
            "point": list(self.point) if self.point else None,
            "uia": self.name_from_uia,
            "ocr": self.name_from_ocr,
            "agree": self.agree,
            "reason": self.reason,
            "ocr_blocks": self.ocr_block_count,
        }


# ---------------------------------------------------------------- 快照

@dataclass
class PerceptionSnapshot:
    """一帧画面的结构化事实。构造后不可变语义（copy 需重算 digest）。"""

    hwnd: int
    rect: Rect
    uia_nodes: List[UiaNode] = field(default_factory=list)
    ocr_blocks: List[OcrBlock] = field(default_factory=list)
    ts: float = 0.0
    digest: str = ""
    ocr_engine: str = ""
    ocr_ok: bool = False
    backend: str = ""
    frame: Optional[CaptureFrame] = None
    errors: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.ts:
            self.ts = time.time()
        if not self.digest:
            self.digest = compute_digest(self.hwnd, self.rect, self.uia_nodes, self.ocr_blocks)

    # ---------------------------------------------------------- 审计

    def to_audit_fields(self) -> Dict[str, object]:
        """写进审计的字段：只有 digest 与计数，不含界面原文。"""
        return {
            "perception_digest": self.digest,
            "perception_hwnd": self.hwnd,
            "perception_rect": list(self.rect.as_tuple()),
            "perception_uia_nodes": len(self.uia_nodes),
            "perception_ocr_blocks": len(self.ocr_blocks),
            "perception_ocr_engine": self.ocr_engine,
            "perception_ocr_ok": bool(self.ocr_ok),
            "perception_backend": self.backend,
        }

    # ---------------------------------------------------------- 查询

    @property
    def png_bytes(self) -> bytes:
        return self.frame.png_bytes if self.frame is not None else b""

    def text(self) -> str:
        return blocks_text(self.ocr_blocks)

    def node_at(self, point: Point) -> Optional[UiaNode]:
        """命中最小的（最贴近的）元素矩形。"""
        hits = [n for n in self.uia_nodes if n.screen_rect.contains(*point)]
        if not hits:
            return None
        return min(hits, key=lambda n: n.screen_rect.area())

    def blocks_in(self, rect: Rect) -> List[OcrBlock]:
        return [b for b in self.ocr_blocks if b.rect.intersect(rect) is not None]

    def resolve_target(self, point_or_node: Any = None, *, pad: int = 4) -> TargetFact:
        """给出某点/某元素的交叉事实。

        元素矩形优先用作查找范围；没有元素时退化用点（±pad 的方框）。
        OCR 在该范围内取不到文本时 ``agree=None``——即"未知"，不猜。

        **元素矩形为空时不再退化到整窗**：零面积矩形意味着这个元素在画面上
        没有区域（离屏、被折叠、尚未布局）。此时拿整窗文字去和它的名字比，
        等于用界面其它地方的字判它"点错目标"——判据用错了对象。P22 验收里
        explorer 的 5/7 例 ``names_conflict`` 假阳性就是这个退化造成的。
        """
        point: Optional[Point] = None
        node: Optional[UiaNode] = None

        if point_or_node is None:
            return TargetFact(agree=None, reason="no_target")
        if isinstance(point_or_node, UiaNode):
            node = point_or_node
        elif isinstance(point_or_node, (tuple, list)) and len(point_or_node) >= 2:
            point = (int(point_or_node[0]), int(point_or_node[1]))
            node = self.node_at(point)
        else:
            node = UiaNode.from_element(point_or_node)

        if node is not None and node.rect != (0, 0, 0, 0):
            search = node.screen_rect
        elif point is not None:
            search = Rect(point[0] - pad, point[1] - pad, point[0] + pad, point[1] + pad)
        elif node is not None:
            # 元素在画面上没有区域：没有可查范围，也就没有「这个元素写着什么」
            # 这一事实。返回未知，而不是把整窗文字当它的画面事实。
            return TargetFact(uia_node=node, name_from_uia=node.name,
                              name_from_ocr="", agree=None,
                              reason="no_target_rect", ocr_block_count=0)
        else:
            search = self.rect

        blocks = self.blocks_in(search)
        if not blocks and point is not None:
            blocks = [b for b in self.ocr_blocks if b.rect.contains(*point)]
        if not blocks and node is not None and node.rect != (0, 0, 0, 0):
            blocks = self.blocks_in(search)
        ocr_text = " ".join(b.text for b in blocks if not b.is_empty()).strip()
        uia_name = node.name if node is not None else ""

        if not self.ocr_ok:
            return TargetFact(point=point, uia_node=node, name_from_uia=uia_name,
                              name_from_ocr=ocr_text, agree=None,
                              reason="ocr_unavailable", ocr_block_count=len(blocks))
        if not ocr_text:
            return TargetFact(point=point, uia_node=node, name_from_uia=uia_name,
                              name_from_ocr="", agree=None,
                              reason="ocr_no_text_in_target", ocr_block_count=0)
        if not uia_name:
            return TargetFact(point=point, uia_node=node, name_from_uia="",
                              name_from_ocr=ocr_text, agree=None,
                              reason="uia_no_name", ocr_block_count=len(blocks))

        agree = texts_agree(uia_name, ocr_text)
        reason = {True: "names_match", False: "names_conflict", None: "unknown"}.get(agree, "unknown")
        return TargetFact(point=point, uia_node=node, name_from_uia=uia_name,
                          name_from_ocr=ocr_text, agree=agree, reason=reason,
                          ocr_block_count=len(blocks))

    def coverage_ratio(self, min_name_len: int = 2) -> float:
        """UIA 里有名字的元素中，OCR 能在其矩形内取到文本的比例。

        P20 验收口径之一：UIA 无名控件的文本补齐率 ≥80%。分母只算
        "UIA 给了名字"的元素会失真，因此这里同时提供带名字与不带名字两种口径。
        """
        nodes = [n for n in self.uia_nodes if n.rect != (0, 0, 0, 0)]
        if not nodes:
            return 0.0
        covered = 0
        for node in nodes:
            if node.name and len(normalize_text(node.name)) < min_name_len:
                covered += 1
                continue
            if self.blocks_in(node.screen_rect):
                covered += 1
        return covered / float(len(nodes))

    def fill_ratio(self, min_name_len: int = 2) -> Optional[float]:
        """UIA **无名**控件的文本补齐率——P20 验收口径。

        分母是"UIA 自己说不清自己叫什么"的元素（Name 为空或规范化后短于
        ``min_name_len``），分子是其中 OCR 能在其矩形内取到文本的。
        这些元素才是感知层真正要补的缺口；把它们混进全部元素里统计，
        会被一堆本来就有名字的菜单项稀释成毫无意义的数字。

        口径说明：判定"补齐"只要矩形内存在 OCR 文本，不要求该文本来自
        该控件自身（父容器区域包含子控件文字也算）。P21 按元素矩形取文本
        做交叉校验，与本口径一致。

        分母为 0（界面所有元素都有名字）时返回 ``None``：没有缺口不等于
        补齐率 100%。
        """
        gaps = [n for n in self.uia_nodes
                if n.rect != (0, 0, 0, 0)
                and len(normalize_text(n.name)) < min_name_len]
        if not gaps:
            return None
        filled = sum(1 for n in gaps if self.blocks_in(n.screen_rect))
        return filled / float(len(gaps))


def compute_digest(hwnd: int, rect: Rect, uia_nodes: Sequence[UiaNode],
                   ocr_blocks: Sequence[OcrBlock]) -> str:
    """规范化后 sha256。数值统一取整，避免浮点抖动导致 digest 不可复现。"""
    payload = {
        "hwnd": int(hwnd),
        "rect": [int(v) for v in rect.as_tuple()],
        "uia": [[int(n.idx), n.name, n.control_type, [int(v) for v in n.rect]]
                for n in uia_nodes],
        "ocr": [[b.text, [int(round(v)) for v in b.bbox]] for b in ocr_blocks],
    }
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- 装配

def perceive(hwnd: int, capturer: Optional[WindowCapturer] = None,
             engine: Optional[BaseOcrEngine] = None,
             uia_nodes: Iterable[Any] = (), lang: Optional[str] = None,
             force_capture: bool = False, warm: bool = False) -> PerceptionSnapshot:
    """一次完整感知：截屏 → OCR → 合成快照。

    OCR 失败不抛给调用方（截屏成功本身就是有价值的事实），但会把
    ``ocr_ok=False`` 与错误原因带进快照，让上层记 ``crosscheck_unknown``。
    截屏失败则必须抛 ``CaptureError``——没有画面就没有感知。

    ``warm=True`` 只对"内部自建引擎"生效：冷启动成本落在这一帧上（实测约 2.2s），
    生产链路应自己持有 ``load_engine(warm=True)`` 的引擎实例并传进来。
    """
    cap = capturer or WindowCapturer()
    frame = cap.capture(int(hwnd), force=force_capture)
    nodes = [n if isinstance(n, UiaNode) else UiaNode.from_element(n) for n in uia_nodes]

    errors: List[str] = []
    blocks: List[OcrBlock] = []
    ocr_ok = False
    engine_name = ""
    if engine is None:
        try:
            engine = load_engine("auto", warm=warm)
        except Exception as exc:                     # pragma: no cover - 装配异常
            engine = None
            errors.append(f"ocr_load_failed: {exc}")
    if isinstance(engine, NullOcrEngine):
        # 空引擎必须算"OCR 不可用"。它 recognize() 返回空列表，如果当成功处理，
        # 快照就会变成"识别成功但画面没文字"——把"没有证据"伪装成"证据为空"，
        # P21 据此会得出错误结论。
        errors.append("ocr_unavailable: 无可用 OCR 引擎")
        engine_name = engine.name
        engine = None
    if engine is not None:
        engine_name = engine.name
        try:
            blocks = list(engine.recognize(frame.png_bytes, lang=lang))
            ocr_ok = True
        except OcrEngineError as exc:
            errors.append(f"ocr_failed: {exc}")
        except Exception as exc:                     # pragma: no cover - 防御
            errors.append(f"ocr_error: {exc}")
        # OCR 坐标是窗口内局部像素，这里统一转成屏幕坐标，与 UIA 同空间
        blocks = [_shift_block(b, frame.rect) for b in blocks]

    return PerceptionSnapshot(hwnd=int(hwnd), rect=frame.rect, uia_nodes=nodes,
                              ocr_blocks=blocks, ts=time.time(),
                              ocr_engine=engine_name, ocr_ok=ocr_ok,
                              backend=frame.backend, frame=frame, errors=errors)


def _shift_block(block: OcrBlock, origin: Rect) -> OcrBlock:
    left, top, right, bottom = block.bbox
    return OcrBlock(text=block.text,
                    bbox=(left + origin.left, top + origin.top,
                          right + origin.left, bottom + origin.top),
                    confidence=block.confidence)


def localize_block(block: OcrBlock, origin: Rect) -> OcrBlock:
    """反向换算：屏幕坐标 → 窗口内局部坐标（导出标注图时用）。"""
    left, top, right, bottom = block.bbox
    return OcrBlock(text=block.text,
                    bbox=(left - origin.left, top - origin.top,
                          right - origin.left, bottom - origin.top),
                    confidence=block.confidence)

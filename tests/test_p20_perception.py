"""P20 测试：窗口级截屏 + Windows 内置 OCR + 感知快照。

这批测试的分工：P1/P3 保证"UIA 结构与执行"，P12 保证"决策后端解析"，本批保证
"**画面事实**"这条路——截的是不是那个窗口、OCR 拿到的文字落在哪、两者相交能
不能形成可审计的结论，以及"不知道"有没有被老老实实标成 None。

全程不碰真实窗口、不起 PowerShell：Win32 取图用注入的 ``native`` 假实现，
OCR 用假引擎。真实链路的真机验证在 P22 做，这里只锁逻辑与契约。
"""
import struct
import time
import zlib
from pathlib import Path

import pytest

from ai_action_guard.backends.ui_tars import UiTarsDecider
from ai_action_guard.perception import (BaseOcrEngine, CaptureError,
                                        CaptureFrame, NullOcrEngine, OcrBlock,
                                        OcrEngineError, PerceptionSnapshot, Rect,
                                        RawFrame, TargetFact, UiaNode,
                                        WindowCapturer, bgra_to_rgb, blocks_text,
                                        compute_digest, encode_png, load_engine,
                                        localize_block, make_screenshot_provider,
                                        merge_blocks, normalize_text,
                                        parse_tesseract_tsv, perceive,
                                        png_size, texts_agree)
from ai_action_guard.perception.ocr import DEFAULT_WORKER
from ai_action_guard.uia import ElementRef, Snapshot


# ---------------------------------------------------------------- 夹具

def _raw(rect=Rect(100, 50, 104, 53), color=(10, 20, 30), backend="printwindow",
         hwnd=7001, pid=4242):
    w, h = rect.width(), rect.height()
    return RawFrame(hwnd=hwnd, pid=pid, rect=rect, width=w, height=h,
                    rgb=bytes(color) * (w * h), backend=backend)


class FakeNative:
    """假的 Win32 取图：记录调用次数，可注入异常、可改矩形。"""

    def __init__(self, rect=Rect(100, 50, 104, 53), color=(10, 20, 30),
                 backend="printwindow"):
        self.rect = rect
        self.color = color
        self.backend = backend
        self.calls = 0
        self.exc = None
        self.backends_seen = []

    def __call__(self, hwnd, backend):
        self.calls += 1
        self.backends_seen.append(backend)
        if self.exc is not None:
            raise self.exc
        return _raw(self.rect, self.color, self.backend, hwnd=hwnd)


class FakeEngine(BaseOcrEngine):
    """假 OCR 引擎：返回预设块（窗口内局部坐标），可注入失败。"""

    name = "fake-ocr"

    def __init__(self, blocks=(), exc=None):
        self.blocks = list(blocks)
        self.exc = exc
        self.calls = []

    def available(self):
        return True

    def recognize(self, png_bytes, lang=None):
        self.calls.append((len(png_bytes), lang))
        if self.exc is not None:
            raise self.exc
        return [OcrBlock(text=b.text, bbox=b.bbox, confidence=b.confidence)
                for b in self.blocks]


class StubCapturer:
    """假采集器：给 make_screenshot_provider / perceive 用。"""

    def __init__(self, frame=None, exc=None):
        self.frame = frame
        self.exc = exc
        self.calls = 0

    def capture(self, hwnd, force=False):
        self.calls += 1
        if self.exc is not None:
            raise self.exc
        return self.frame


def _decode_png(png_bytes):
    """最小 PNG 解码（只支持本模块产的 8bit RGB、filter=None）。"""
    assert png_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    pos, idat, size = 8, b"", None
    while pos < len(png_bytes):
        length = struct.unpack(">I", png_bytes[pos:pos + 4])[0]
        tag = png_bytes[pos + 4:pos + 8]
        data = png_bytes[pos + 8:pos + 8 + length]
        crc = struct.unpack(">I", png_bytes[pos + 8 + length:pos + 12 + length])[0]
        assert crc == (zlib.crc32(tag + data) & 0xFFFFFFFF), "chunk CRC 不对"
        if tag == b"IHDR":
            w, h = struct.unpack(">II", data[:8])
            assert data[8:] == bytes([8, 2, 0, 0, 0])          # 8bit truecolor RGB
            size = (int(w), int(h))
        elif tag == b"IDAT":
            idat += data
        pos += 12 + length
    assert size is not None, "缺 IHDR"
    w, h = size
    raw = zlib.decompress(idat)
    stride = w * 3
    pixels = bytearray()
    for y in range(h):
        assert raw[y * (stride + 1)] == 0                       # filter type = None
        pixels += raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)]
    return w, h, bytes(pixels)


# ---------------------------------------------------------------- 几何

def test_rect_几何与换算():
    r = Rect(10, 20, 110, 70)
    assert (r.width(), r.height(), r.area()) == (100, 50, 5000)
    assert r.as_tuple() == (10, 20, 110, 70)
    assert r.as_xywh() == (10, 20, 100, 50)
    assert Rect.from_xywh(10, 20, 100, 50) == r
    assert Rect.from_ltbr((10, 20, 110, 70)) == r
    # 不足 4 位补齐，不抛异常（模型/配置里常见的残缺矩形）
    assert Rect.from_ltbr((1, 2)) == Rect(1, 2, 0, 0)


def test_rect_包含与相交与并集():
    r = Rect(0, 0, 100, 100)
    assert r.contains(0, 0) and r.contains(99, 99)
    assert not r.contains(100, 100)                 # 右/下边界开区间
    assert r.intersect(Rect(50, 50, 150, 150)) == Rect(50, 50, 100, 100)
    assert r.intersect(Rect(200, 200, 300, 300)) is None
    assert r.union(Rect(50, 50, 150, 150)) == Rect(0, 0, 150, 150)
    assert r.iou(Rect(0, 0, 100, 100)) == 1.0
    assert r.iou(Rect(200, 200, 300, 300)) == 0.0


def test_rect_退化宽度不为负():
    r = Rect(100, 100, 50, 40)
    assert r.width() == 0 and r.height() == 0 and r.area() == 0


# ---------------------------------------------------------------- PNG 与像素

def test_encode_png_往返像素一致():
    rgb = bytes([255, 0, 0, 0, 255, 0, 0, 0, 255, 7, 8, 9])       # 2x2
    png = encode_png(2, 2, rgb, level=1)
    assert png_size(png) == (2, 2)
    w, h, back = _decode_png(png)
    assert (w, h) == (2, 2)
    assert back == rgb


def test_encode_png_拒绝非法输入():
    with pytest.raises(ValueError):
        encode_png(0, 5, b"")
    with pytest.raises(ValueError):
        encode_png(2, 2, b"\x00\x00\x00")                          # 像素长度不符


def test_encode_png_压缩档位不改变像素():
    """level 只影响压缩率：level 1 与 level 6 必须是同一张图（L3 提速前提）。"""
    rgb = bytes((i * 7) % 256 for i in range(5 * 4 * 3))
    fast = encode_png(5, 4, rgb, level=1)
    slow = encode_png(5, 4, rgb, level=6)
    assert png_size(fast) == png_size(slow) == (5, 4)
    assert _decode_png(fast) == _decode_png(slow) == (5, 4, rgb)


def test_encode_png_默认使用快档():
    """默认 level=1：单帧预算里编码耗时为先；无损，不改变任何判据输入。"""
    rgb = bytes((i * 11) % 256 for i in range(3 * 2 * 3))
    assert encode_png(3, 2, rgb) == encode_png(3, 2, rgb, level=1)


def test_png_size_拒绝非PNG():
    with pytest.raises(ValueError):
        png_size(b"not a png at all........")


def test_bgra转rgb_切序正确():
    bgra = bytes([1, 2, 3, 255, 4, 5, 6, 255])
    assert bgra_to_rgb(bgra, 2, 1) == bytes([3, 2, 1, 6, 5, 4])


def test_bgra转rgb_数据不足报错():
    with pytest.raises(ValueError):
        bgra_to_rgb(b"\x00\x00\x00\xff", 2, 2)


# ---------------------------------------------------------------- 采集器

def test_采集器_TTL内命中缓存只取一次图():
    native = FakeNative()
    cap = WindowCapturer(ttl=0.5, native=native, rect_probe=lambda hwnd: native.rect)
    first = cap.capture(7001)
    second = cap.capture(7001)
    assert native.calls == 1
    assert second is first                                   # 同一个对象
    assert cap.stats == {"captures": 1, "hits": 1, "failures": 0}
    assert png_size(first.png_bytes) == (4, 3)


def test_采集器_force跳过缓存():
    native = FakeNative()
    cap = WindowCapturer(ttl=10.0, native=native, rect_probe=lambda hwnd: native.rect)
    cap.capture(7001)
    cap.capture(7001, force=True)
    assert native.calls == 2
    assert cap.stats["captures"] == 2


def test_采集器_窗口移动后缓存失效():
    native = FakeNative()
    cap = WindowCapturer(ttl=10.0, native=native, rect_probe=lambda hwnd: native.rect)
    cap.capture(7001)
    native.rect = Rect(300, 50, 304, 53)                      # 窗口被拖走了
    frame = cap.capture(7001)
    assert native.calls == 2
    assert frame.rect == Rect(300, 50, 304, 53)


def test_采集器_TTL过期后重取():
    native = FakeNative()
    clock = [0.0]
    cap = WindowCapturer(ttl=0.5, native=native, clock=lambda: clock[0],
                         rect_probe=lambda hwnd: native.rect)
    cap.capture(7001)
    clock[0] = 0.2
    cap.capture(7001)
    assert native.calls == 1
    clock[0] = 0.9                                            # 过 TTL
    cap.capture(7001)
    assert native.calls == 2


def test_采集器_不同窗口互不干扰():
    native = FakeNative()
    cap = WindowCapturer(ttl=10.0, native=native, rect_probe=lambda hwnd: native.rect)
    cap.capture(7001)
    cap.capture(7002)
    assert native.calls == 2


def test_采集器_取图失败记失败数并抛CaptureError():
    native = FakeNative()
    native.exc = CaptureError("PrintWindow 失败")
    cap = WindowCapturer(native=native)
    with pytest.raises(CaptureError):
        cap.capture(7001)
    assert cap.stats["failures"] == 1
    assert cap.stats["captures"] == 0


def test_采集器_非预期异常被包成CaptureError():
    native = FakeNative()
    native.exc = OSError("坏句柄")
    cap = WindowCapturer(native=native)
    with pytest.raises(CaptureError) as err:
        cap.capture(7001)
    assert "坏句柄" in str(err.value)


def test_采集器_下划线原生后端透传():
    native = FakeNative()
    cap = WindowCapturer(native=native, backend="bitblt",
                         rect_probe=lambda hwnd: native.rect)
    cap.capture(7001)
    assert native.backends_seen == ["bitblt"]


def test_采集器_参数校验():
    with pytest.raises(ValueError):
        WindowCapturer(ttl=-1)
    with pytest.raises(ValueError):
        WindowCapturer(backend="dwm")


def test_采集器_invalidate与clear():
    native = FakeNative()
    cap = WindowCapturer(ttl=10.0, native=native, rect_probe=lambda hwnd: native.rect)
    cap.capture(7001)
    cap.invalidate(7001)
    cap.capture(7001)
    assert native.calls == 2
    cap.clear()
    cap.capture(7001)
    assert native.calls == 3


def test_capture_raw_命中缓存时不解像素():
    native = FakeNative()
    cap = WindowCapturer(ttl=10.0, native=native, rect_probe=lambda hwnd: native.rect)
    cap.capture(7001)                                         # 先建立 PNG 缓存
    assert native.calls == 1
    raw = cap.capture_raw(7001)
    assert native.calls == 1                                  # 命中缓存不再取图
    assert raw.rgb == b""                                     # 命中时不做像素搬运
    assert (raw.width, raw.height) == (4, 3)


def test_capture_frame_描述字段():
    frame = CaptureFrame(hwnd=7001, pid=42, rect=Rect(0, 0, 4, 3),
                         png_bytes=b"abc", ts=time.monotonic())
    assert frame.size == (4, 3)
    assert frame.as_dict()["bytes"] == 3
    assert frame.age() >= 0.0


# ---------------------------------------------------------------- OCR 文本逻辑

def test_merge_blocks_同行相邻合并():
    blocks = [OcrBlock("保存", (0, 0, 20, 12)),
              OcrBlock("文件", (24, 1, 44, 12)),
              OcrBlock("其他行", (0, 40, 40, 52))]
    merged = merge_blocks(blocks)
    assert len(merged) == 2
    assert merged[0].text == "保存文件"                        # 左右顺序按 left 排
    assert merged[0].bbox == (0, 0, 44, 12)


def test_merge_blocks_中英混排不加空格():
    merged = merge_blocks([OcrBlock("Save", (0, 0, 30, 12)),
                           OcrBlock("保存", (33, 0, 60, 12))])
    assert merged[0].text == "Save保存"

    merged = merge_blocks([OcrBlock("Save", (0, 0, 30, 12)),
                           OcrBlock("me", (33, 0, 50, 12))])
    assert merged[0].text == "Save me"                         # 纯拉丁补空格


def test_merge_blocks_上下不合并():
    merged = merge_blocks([OcrBlock("上", (0, 0, 10, 10)),
                           OcrBlock("下", (0, 30, 10, 40))])
    assert len(merged) == 2


def test_merge_blocks_丢弃空白块():
    merged = merge_blocks([OcrBlock("  ", (0, 0, 10, 10)),
                           OcrBlock("文字", (0, 0, 10, 10))])
    assert [b.text for b in merged] == ["文字"]


def test_blocks_text_换行拼接():
    assert blocks_text([OcrBlock("A", (0, 0, 1, 1)), OcrBlock("B", (0, 2, 1, 3))]) == "A\nB"
    assert blocks_text([]) == ""


def test_ocrblock_矩形与空判定():
    block = OcrBlock("x", (1, 2, 3, 4))
    assert block.rect == Rect(1, 2, 3, 4)
    assert not block.is_empty()
    assert OcrBlock("   ", (0, 0, 1, 1)).is_empty()
    assert block.as_dict()["bbox"] == [1, 2, 3, 4]


def test_parse_tesseract_tsv_聚合成行():
    header = ("level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\t"
              "left\ttop\twidth\theight\tconf\ttext")
    rows = [
        header,
        "5\t1\t1\t1\t1\t1\t10\t10\t40\t12\t96.0\t保存",
        "5\t1\t1\t1\t1\t2\t55\t10\t20\t12\t92.0\t文件",
        "5\t1\t1\t1\t2\t1\t10\t40\t30\t12\t88.0\t取消",
        "5\t1\t1\t1\t3\t1\t10\t70\t30\t12\t3.0\t噪声",
    ]
    blocks = parse_tesseract_tsv("\n".join(rows), min_conf=50.0)
    assert [b.text for b in blocks] == ["保存文件", "取消"]     # 两侧 CJK 不补空格
    assert blocks[0].bbox == (10, 10, 75, 22)
    assert 0.0 <= blocks[0].confidence <= 1.0


def test_parse_tesseract_tsv_缺表头返回空():
    assert parse_tesseract_tsv("garbage\n1\t2\t3") == []
    assert parse_tesseract_tsv("") == []


def test_null引擎不冒充识别成功():
    engine = load_engine("null")
    assert isinstance(engine, NullOcrEngine)
    assert engine.available() is False
    assert engine.recognize(b"png") == []                      # 显式空实现
    assert engine.probe()["ok"] is False

    # 空引擎进 perceive 必须记成"不可用"，而不是"识别成功但无文字"
    frame = CaptureFrame(hwnd=7001, pid=42, rect=Rect(0, 0, 4, 3),
                         png_bytes=b"png", ts=time.monotonic())
    snap = perceive(7001, capturer=StubCapturer(frame), engine=engine)
    assert snap.ocr_ok is False
    assert any("ocr_unavailable" in e for e in snap.errors)
    assert snap.resolve_target((1, 1)).reason == "ocr_unavailable"


def test_load_engine_未知配置报错():
    with pytest.raises(ValueError):
        load_engine("paddleocr")


def test_load_engine_warm对空引擎安全():
    engine = load_engine("null", warm=True)
    assert engine.probe()["ok"] is False


# ---------------------------------------------------------------- 快照

def test_uianode_从字典转换_xywh要转ltbr():
    node = UiaNode.from_dict({"idx": 3, "name": "保存", "type": "Button",
                              "rect": [10, 20, 30, 15], "rect_mode": "xywh", "pid": 9})
    assert node.rect == (10, 20, 40, 35)
    assert node.screen_rect == Rect(10, 20, 40, 35)
    assert node.as_dict()["rect"] == [10, 20, 40, 35]


def test_uianode_从ElementRef投影():
    ref = ElementRef(idx=2, name="确定", control_type="Button", pid=42,
                     runtime_id=(7,), rect=(5, 6, 25, 26))
    node = UiaNode.from_element(ref)
    assert (node.idx, node.name, node.control_type, node.rect) == (2, "确定", "Button", (5, 6, 25, 26))


def test_文本规范化():
    assert normalize_text("Ｓａｖｅ 保存！") == normalize_text("save保存")
    assert normalize_text("") == ""
    assert normalize_text(None) == ""


def test_texts_agree_三态():
    assert texts_agree("保存", "保存") is True
    assert texts_agree("保存", "保存 (Ctrl+S)") is True          # 包含即视为一致
    assert texts_agree("保存", "") is None                       # 空 → 未知
    assert texts_agree("", "保存") is None
    assert texts_agree("保存", "取消删除") is False


def test_compute_digest_稳定且随内容变化():
    rect = Rect(0, 0, 100, 50)
    nodes = [UiaNode(idx=1, name="保存", control_type="Button", rect=(0, 0, 40, 12))]
    blocks = [OcrBlock("保存", (0, 0, 40, 12))]
    a = compute_digest(7001, rect, nodes, blocks)
    b = compute_digest(7001, rect, nodes, blocks)
    assert a == b and len(a) == 64
    assert compute_digest(7002, rect, nodes, blocks) != a
    assert compute_digest(7001, rect, nodes, [OcrBlock("取消", (0, 0, 40, 12))]) != a


def test_快照审计字段不含界面原文():
    snap = PerceptionSnapshot(
        hwnd=7001, rect=Rect(0, 0, 200, 100),
        uia_nodes=[UiaNode(idx=1, name="绝密账户余额", control_type="Text", rect=(0, 0, 80, 12))],
        ocr_blocks=[OcrBlock("绝密账户余额", (0, 0, 80, 12))],
        ocr_engine="windows-media-ocr", ocr_ok=True, backend="printwindow",
    )
    fields = snap.to_audit_fields()
    assert fields["perception_digest"] == snap.digest
    assert fields["perception_ocr_blocks"] == 1
    blob = repr(fields)
    assert "绝密" not in blob                                  # 审计只留 digest，不留原文
    assert fields["perception_rect"] == [0, 0, 200, 100]


def _snap_for_resolve(ocr_ok=True):
    return PerceptionSnapshot(
        hwnd=7001, rect=Rect(0, 0, 400, 200),
        uia_nodes=[UiaNode(idx=1, name="保存", control_type="Button", rect=(10, 10, 90, 34))],
        ocr_blocks=[OcrBlock("保存", (12, 12, 60, 30))],
        ocr_ok=ocr_ok, ocr_engine="fake-ocr", backend="printwindow",
    )


def test_resolve_target_文字一致():
    fact = _snap_for_resolve().resolve_target((30, 20))
    assert isinstance(fact, TargetFact)
    assert fact.agree is True and fact.reason == "names_match"
    assert fact.name_from_uia == "保存" and fact.name_from_ocr == "保存"
    assert fact.uia_node is not None and fact.known is True


def test_resolve_target_文字冲突记False():
    snap = _snap_for_resolve()
    snap.ocr_blocks = [OcrBlock("取消删除", (12, 12, 80, 30))]
    fact = snap.resolve_target((30, 20))
    assert fact.agree is False and fact.reason == "names_conflict"


def test_resolve_target_UIA无名记未知():
    snap = _snap_for_resolve()
    snap.uia_nodes = [UiaNode(idx=1, name="", control_type="Button", rect=(10, 10, 90, 34))]
    fact = snap.resolve_target((30, 20))
    assert fact.agree is None and fact.reason == "uia_no_name"
    assert fact.name_from_ocr == "保存"


def test_resolve_target_OCR不可用记未知():
    fact = _snap_for_resolve(ocr_ok=False).resolve_target((30, 20))
    assert fact.agree is None and fact.reason == "ocr_unavailable"


def test_resolve_target_范围内无文本记未知():
    snap = _snap_for_resolve()
    snap.ocr_blocks = [OcrBlock("别的", (300, 150, 380, 170))]
    fact = snap.resolve_target((30, 20))
    assert fact.agree is None and fact.reason == "ocr_no_text_in_target"


def test_resolve_target_无目标():
    fact = _snap_for_resolve().resolve_target(None)
    assert fact.agree is None and fact.reason == "no_target"


def test_node_at_取面积最小者():
    snap = _snap_for_resolve()
    snap.uia_nodes.append(UiaNode(idx=2, name="大区", control_type="Pane", rect=(0, 0, 400, 200)))
    assert snap.node_at((30, 20)).idx == 1
    assert snap.node_at((300, 180)).idx == 2
    assert snap.node_at((900, 900)) is None


def test_coverage_ratio_统计有覆盖的元素():
    snap = _snap_for_resolve()
    snap.uia_nodes.append(UiaNode(idx=2, name="无文字区", control_type="Pane",
                                  rect=(200, 100, 300, 150)))
    assert snap.coverage_ratio() == pytest.approx(0.5)


def test_fill_ratio_只统计UIA无名元素():
    snap = PerceptionSnapshot(
        hwnd=7001, rect=Rect(0, 0, 400, 200),
        uia_nodes=[
            UiaNode(idx=1, name="", control_type="Pane", rect=(0, 0, 100, 30)),        # 无名+有字
            UiaNode(idx=2, name="  ", control_type="Pane", rect=(0, 40, 100, 70)),    # 无名+无字
            UiaNode(idx=3, name="保存", control_type="Button", rect=(200, 0, 260, 30)),
        ],
        ocr_blocks=[OcrBlock("余额", (5, 5, 60, 25))],
        ocr_ok=True,
    )
    assert snap.fill_ratio() == pytest.approx(0.5)
    # 有名字的元素不进分母：补齐率不被它们稀释
    snap.uia_nodes.append(UiaNode(idx=4, name="菜单", control_type="MenuItem",
                                  rect=(300, 150, 380, 170)))
    assert snap.fill_ratio() == pytest.approx(0.5)


def test_fill_ratio_无缺口返回None():
    snap = _snap_for_resolve()                                 # 唯一元素有名字
    assert snap.fill_ratio() is None


def test_localize_block_反向换算():
    origin = Rect(100, 50, 200, 150)
    block = OcrBlock("保存", (110, 60, 140, 72))
    local = localize_block(block, origin)
    assert local.bbox == (10, 10, 40, 22)


# ---------------------------------------------------------------- perceive 装配

def test_perceive_合成快照并把OCR坐标平移到屏幕():
    rect = Rect(100, 50, 200, 150)
    frame = CaptureFrame(hwnd=7001, pid=42, rect=rect,
                         png_bytes=encode_png(4, 3, bytes(36)), ts=time.monotonic())
    engine = FakeEngine([OcrBlock("保存", (10, 10, 40, 22))])
    snap = perceive(7001, capturer=StubCapturer(frame), engine=engine,
                    uia_nodes=[{"idx": 1, "name": "保存", "type": "Button",
                                "rect": [110, 60, 140, 72]}])
    assert snap.hwnd == 7001 and snap.rect == rect
    assert snap.ocr_ok is True and snap.ocr_engine == "fake-ocr"
    assert snap.backend == frame.backend
    assert snap.ocr_blocks[0].bbox == (110, 60, 140, 72)       # 局部 → 屏幕
    assert snap.uia_nodes[0].name == "保存"
    assert snap.errors == []
    assert snap.digest and len(snap.digest) == 64
    fact = snap.resolve_target((120, 65))
    assert fact.agree is True


def test_perceive_OCR失败降级为未知而不抛():
    frame = CaptureFrame(hwnd=7001, pid=42, rect=Rect(0, 0, 4, 3),
                         png_bytes=b"x", ts=time.monotonic())
    engine = FakeEngine(exc=OcrEngineError("worker 挂了"))
    snap = perceive(7001, capturer=StubCapturer(frame), engine=engine)
    assert snap.ocr_ok is False
    assert snap.ocr_blocks == []
    assert any("ocr_failed" in e for e in snap.errors)
    fact = snap.resolve_target((1, 1))
    assert fact.agree is None                                   # 未知，不降级为"没文字"


def test_perceive_截屏失败必须抛():
    cap = StubCapturer(exc=CaptureError("窗口已关闭"))
    with pytest.raises(CaptureError):
        perceive(7001, capturer=cap, engine=FakeEngine())


def test_perceive_把引擎语言参数透传():
    frame = CaptureFrame(hwnd=7001, pid=42, rect=Rect(0, 0, 4, 3),
                         png_bytes=b"png", ts=time.monotonic())
    engine = FakeEngine()
    perceive(7001, capturer=StubCapturer(frame), engine=engine, lang="zh-Hans")
    assert engine.calls and engine.calls[0][1] == "zh-Hans"


# ---------------------------------------------------------------- ui_tars 接线

def _uia_snapshot():
    els = [ElementRef(idx=1, name="保存", control_type="Button", pid=42, runtime_id=(1,))]
    return Snapshot(snap_id=1, created_at=time.time(), ttl=8.0, elements=els)


class RecordingClient:
    def __init__(self, text='{"target": 1, "op": "invoke", "value": null, "reason": "ok"}'):
        self.text = text
        self.images = "unset"
        self.calls = 0

    def chat(self, messages, images=None, **kwargs):
        self.calls += 1
        self.images = images
        return self.text


def test_decider_无截图时由感知层补齐():
    client = RecordingClient()
    provider_calls = []

    def provider(snapshot):
        provider_calls.append(snapshot)
        return b"\x89PNG-fake"

    decider = UiTarsDecider(client=client, capture=provider)
    res = decider.decide("点保存", _uia_snapshot())
    assert res.screenshot_from == "perception"
    assert client.images == [b"\x89PNG-fake"]
    assert len(provider_calls) == 1
    assert res.actionable is True                              # 有图不影响动作产出


def test_decider_调用方截图优先不触发感知层():
    client = RecordingClient()
    decider = UiTarsDecider(client=client, capture=lambda snap: b"perception")
    res = decider.decide("点保存", _uia_snapshot(), screenshot=b"caller-shot")
    assert res.screenshot_from == "caller"
    assert client.images == [b"caller-shot"]


def test_decider_感知层抛异常被吞并记账():
    client = RecordingClient()

    def boom(snapshot):
        raise CaptureError("PrintWindow 失败")

    decider = UiTarsDecider(client=client, capture=boom)
    res = decider.decide("点保存", _uia_snapshot())
    assert res.screenshot_from == ""
    assert client.images is None                                # 退化为纯文本
    assert decider.capture_errors and "CaptureError" in decider.capture_errors[0]
    assert res.actionable is True                               # 截屏失败不该中断判定


def test_decider_感知层返回空记账():
    decider = UiTarsDecider(client=RecordingClient(), capture=lambda snap: None)
    res = decider.decide("点保存", _uia_snapshot())
    assert res.screenshot_from == ""
    assert decider.capture_errors == ["capture_returned_empty"]


def test_make_screenshot_provider_正常返回PNG():
    frame = CaptureFrame(hwnd=7001, pid=42, rect=Rect(0, 0, 2, 2),
                         png_bytes=b"png-bytes", ts=time.monotonic())
    cap = StubCapturer(frame)
    provider = make_screenshot_provider(cap, 7001)
    assert provider(_uia_snapshot()) == b"png-bytes"
    assert cap.calls == 1


def test_make_screenshot_provider_失败返回None并回调():
    errors = []
    provider = make_screenshot_provider(StubCapturer(exc=CaptureError("不可见")), 7001,
                                        on_error=errors.append)
    assert provider(_uia_snapshot()) is None
    assert errors and isinstance(errors[0], CaptureError)


def test_make_screenshot_provider_端到端接进decider():
    frame = CaptureFrame(hwnd=7001, pid=42, rect=Rect(0, 0, 2, 2),
                         png_bytes=b"png-bytes", ts=time.monotonic())
    client = RecordingClient()
    decider = UiTarsDecider(client=client,
                            capture=make_screenshot_provider(StubCapturer(frame), 7001))
    res = decider.decide("点保存", _uia_snapshot())
    assert res.screenshot_from == "perception"
    assert client.images == [b"png-bytes"]


# ------------------------------------------- worker 脚本契约（P22 真机验收补）
# 背景：P22 真机验收在中文路径（含非 ASCII 字符的临时目录）下跑 OCR，稳定复现
# ``file-not-found``——Windows PowerShell 5.1 的 [Console]::In 按 OEM 码页
# （简中系统 GBK）解码 stdin，与协议侧 UTF-8 写入不一致，中文路径被解成乱码。
# 这两条测试锁住"脚本必须显式设 stdin 编码"和"脚本必须保持纯 ASCII"。

def test_ocr_worker_脚本保持纯ASCII():
    raw = Path(DEFAULT_WORKER).read_bytes()
    bad = [b for b in raw if b > 127]
    assert not bad, f"worker 脚本含 {len(bad)} 个非 ASCII 字节，PS 5.1 无 BOM 读会乱码"


def test_ocr_worker_显式设置stdin与stdout编码():
    text = Path(DEFAULT_WORKER).read_text(encoding="utf-8")
    assert "[Console]::InputEncoding" in text, "缺 stdin 编码设置，非 ASCII 路径会 file-not-found"
    assert "[Console]::OutputEncoding" in text

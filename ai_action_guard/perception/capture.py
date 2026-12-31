"""P20-B1 窗口级截屏：只截目标窗口，不截全屏。

为什么必须窗口级而不是全屏抓取：
    护栏的几何判级（``zones.py``）用的是窗口坐标系，全屏抓取会引入遮挡、
    多屏坐标漂移与 DPI 缩放三重误差——同一张图在不同机器上算出的"点到哪"
    结论不一致，判定层就不再可复现。因此这里固定三种取图方式：

1. ``PrintWindow(hwnd, hdc, PW_RENDERFULLCONTENT=2)``（首选，能拿到被遮挡窗口内容）；
2. ``PrintWindow(hwnd, hdc, 0)``（老系统 / 部分控件只认不带标志的调用）；
3. ``BitBlt``（兜底，只能拿到屏幕上真实可见的像素，被遮挡时会缺画面）。

PNG 编码用标准库 ``zlib`` 手工拼，不引第三方依赖（``pyproject`` 的
"仅依赖标准库" 是硬约束，P20 不破例）。

本模块只负责"取到像素"，不做 OCR、不做判定；像素事实由
``perception.snapshot`` 汇成 ``PerceptionSnapshot``。
"""
from __future__ import annotations

import ctypes
import struct
import sys
import threading
import time
import zlib
from ctypes import wintypes
from dataclasses import dataclass
from typing import Callable, Dict, Optional, Tuple

# PrintWindow 的 PW_RENDERFULLCONTENT：Win8.1+ 可用，兼容 DirectComposition
# 渲染的窗口（浏览器、Electron 应用、WPF）。不带它会拿到整片黑。
PW_RENDERFULLCONTENT = 2
SRCCOPY = 0x00CC0020
DIB_RGB_COLORS = 0
BI_RGB = 0
# DPI 感知的 per-monitor v2 上下文（-4）；失败不致命，只是坐标可能被虚拟化。
DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


class CaptureError(RuntimeError):
    """取图失败。调用方必须按"没有画面事实"处理，不得猜测。"""


# ---------------------------------------------------------------- 几何

@dataclass(frozen=True)
class Rect:
    """窗口矩形，语义固定为 (left, top, right, bottom)。

    与 ``uia.ElementRef.as_ltbr()`` 保持同一语义；``perception`` 内部一律用
    它，不再混入 (x, y, w, h)，避免 P6 期间踩过的两套几何语义错判。
    """

    left: int
    top: int
    right: int
    bottom: int

    def width(self) -> int:
        return max(0, int(self.right) - int(self.left))

    def height(self) -> int:
        return max(0, int(self.bottom) - int(self.top))

    def as_tuple(self) -> Tuple[int, int, int, int]:
        return (int(self.left), int(self.top), int(self.right), int(self.bottom))

    def as_xywh(self) -> Tuple[int, int, int, int]:
        return (int(self.left), int(self.top), self.width(), self.height())

    def contains(self, x: float, y: float) -> bool:
        return self.left <= x < self.right and self.top <= y < self.bottom

    def union(self, other: "Rect") -> "Rect":
        return Rect(min(self.left, other.left), min(self.top, other.top),
                    max(self.right, other.right), max(self.bottom, other.bottom))

    def intersect(self, other: "Rect") -> Optional["Rect"]:
        left = max(self.left, other.left)
        top = max(self.top, other.top)
        right = min(self.right, other.right)
        bottom = min(self.bottom, other.bottom)
        if right <= left or bottom <= top:
            return None
        return Rect(left, top, right, bottom)

    def iou(self, other: "Rect") -> float:
        inter = self.intersect(other)
        if inter is None:
            base = self.area() + other.area()
            return 0.0 if base <= 0 else 0.0
        inter_area = inter.area()
        union = self.area() + other.area() - inter_area
        return 0.0 if union <= 0 else inter_area / float(union)

    def area(self) -> int:
        return self.width() * self.height()

    @staticmethod
    def from_xywh(x: int, y: int, w: int, h: int) -> "Rect":
        return Rect(int(x), int(y), int(x) + int(w), int(y) + int(h))

    @staticmethod
    def from_ltbr(rect) -> "Rect":
        vals = tuple(int(v) for v in (rect or (0, 0, 0, 0)))[:4]
        while len(vals) < 4:
            vals = vals + (0,)
        return Rect(*vals)


# ---------------------------------------------------------------- 帧

@dataclass(frozen=True)
class RawFrame:
    """原生取图结果（未编码）。backend 记录实际生效的取图路径，进审计可追溯。"""

    hwnd: int
    pid: int
    rect: Rect
    width: int
    height: int
    rgb: bytes
    backend: str = "printwindow"


@dataclass(frozen=True)
class CaptureFrame:
    """一帧窗口画面：PNG 字节 + 几何 + 时间戳 + 取图后端。"""

    hwnd: int
    pid: int
    rect: Rect
    png_bytes: bytes
    ts: float
    backend: str = "printwindow"

    @property
    def size(self) -> Tuple[int, int]:
        return (self.rect.width(), self.rect.height())

    def age(self, now: Optional[float] = None) -> float:
        base = time.monotonic() if now is None else now
        return max(0.0, base - self.ts)

    def as_dict(self) -> Dict[str, object]:
        return {
            "hwnd": self.hwnd,
            "pid": self.pid,
            "rect": list(self.rect.as_tuple()),
            "bytes": len(self.png_bytes),
            "backend": self.backend,
        }


# ---------------------------------------------------------------- PNG

def encode_png(width: int, height: int, rgb: bytes, level: int = 1) -> bytes:
    """把紧排 RGB 像素编码成 PNG（标准库 zlib 实现，无第三方依赖）。

    ``level`` 默认 1 而不是 zlib 默认的 6：单帧预算里编码耗时比体积重要。
    PNG 无损，level 只影响压缩率——level 1 与 level 6 解压后的扫描线逐字节
    相同，OCR 结果不受影响；代价是体积约为 level 6 的 1.6 倍，只落在临时
    文件与调试产物上。2582x1550 实测：level 6 = 54.7ms / 124KB，
    level 1 = 28.1ms / 200KB。

    扫描线组装用整块预分配 + 跨步写 filter 字节：逐行 ``raw += slice`` 会
    反复扩容，同一帧上比预分配慢一倍以上（80.6ms → 54.7ms，同 level）。
    """
    width, height = int(width), int(height)
    if width <= 0 or height <= 0:
        raise ValueError(f"非法尺寸 {width}x{height}")
    stride = width * 3
    if len(rgb) != stride * height:
        raise ValueError(f"像素长度不符：期望 {stride * height}，实际 {len(rgb)}")

    step = stride + 1
    raw = bytearray(step * height)
    raw[0::step] = b"\x00" * height              # 每行 filter type = None
    dst = 1
    src = 0
    for _ in range(height):
        raw[dst:dst + stride] = rgb[src:src + stride]
        dst += step
        src += stride

    def chunk(tag: bytes, data: bytes) -> bytes:
        body = tag + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)   # 8bit truecolor RGB
    return (PNG_SIGNATURE
            + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(bytes(raw), level))
            + chunk(b"IEND", b""))


def png_size(png_bytes: bytes) -> Tuple[int, int]:
    """读回 PNG 宽高，用于自检与测试（不做完整解码）。"""
    if not png_bytes.startswith(PNG_SIGNATURE):
        raise ValueError("不是 PNG")
    if len(png_bytes) < 24:
        raise ValueError("PNG 头被截断")
    width, height = struct.unpack(">II", png_bytes[16:24])
    return int(width), int(height)


def bgra_to_rgb(data: bytes, width: int, height: int) -> bytes:
    """GDI 的 32 位 DIB 是 BGRA，转成 PNG 需要的紧排 RGB。

    必须用切片赋值（C 层搬字节）而不是 Python 逐像素循环：1280x745 的窗口
    逐像素要 ~150ms，而切片写法只要 ~10ms——截屏预算几乎全在这里省出来。
    """
    need = width * height * 4
    if len(data) < need:
        raise ValueError(f"DIB 数据不足：需要 {need}，实际 {len(data)}")
    buf = data[:need]
    out = bytearray(width * height * 3)
    out[0::3] = buf[2::4]          # R <- BGRA 的第 3 字节
    out[1::3] = buf[1::4]          # G
    out[2::3] = buf[0::4]          # B
    return bytes(out)


# ---------------------------------------------------------------- Win32

class _BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wintypes.DWORD),
        ("biWidth", wintypes.LONG),
        ("biHeight", wintypes.LONG),
        ("biPlanes", wintypes.WORD),
        ("biBitCount", wintypes.WORD),
        ("biCompression", wintypes.DWORD),
        ("biSizeImage", wintypes.DWORD),
        ("biXPelsPerMeter", wintypes.LONG),
        ("biYPelsPerMeter", wintypes.LONG),
        ("biClrUsed", wintypes.DWORD),
        ("biClrImportant", wintypes.DWORD),
    ]


_win32_cache: Dict[str, object] = {}
_win32_lock = threading.Lock()
_dpi_done = False


def _win32():
    """惰性加载 user32 / gdi32。非 Windows 上直接报不可用，不假装成功。"""
    with _win32_lock:
        if "user32" in _win32_cache:
            return _win32_cache["user32"], _win32_cache["gdi32"]
        if sys.platform != "win32":
            raise CaptureError(f"窗口截屏仅支持 Windows，当前平台 {sys.platform}")
        try:
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
        except OSError as exc:                          # pragma: no cover - 平台相关
            raise CaptureError(f"加载 user32/gdi32 失败：{exc}") from exc

        user32.IsWindow.argtypes = [wintypes.HWND]
        user32.IsWindow.restype = wintypes.BOOL
        user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
        user32.GetWindowRect.restype = wintypes.BOOL
        user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        user32.GetWindowThreadProcessId.restype = wintypes.DWORD
        user32.GetWindowDC.argtypes = [wintypes.HWND]
        user32.GetWindowDC.restype = wintypes.HDC
        user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
        user32.ReleaseDC.restype = ctypes.c_int
        user32.PrintWindow.argtypes = [wintypes.HWND, wintypes.HDC, wintypes.UINT]
        user32.PrintWindow.restype = wintypes.BOOL
        user32.GetDC.argtypes = [wintypes.HWND]
        user32.GetDC.restype = wintypes.HDC
        user32.GetForegroundWindow.restype = wintypes.HWND

        gdi32.CreateCompatibleDC.argtypes = [wintypes.HDC]
        gdi32.CreateCompatibleDC.restype = wintypes.HDC
        gdi32.CreateCompatibleBitmap.argtypes = [wintypes.HDC, ctypes.c_int, ctypes.c_int]
        gdi32.CreateCompatibleBitmap.restype = wintypes.HBITMAP
        gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
        gdi32.SelectObject.restype = wintypes.HGDIOBJ
        gdi32.BitBlt.argtypes = [wintypes.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                 ctypes.c_int, wintypes.HDC, ctypes.c_int, ctypes.c_int,
                                 wintypes.DWORD]
        gdi32.BitBlt.restype = wintypes.BOOL
        gdi32.GetDIBits.argtypes = [wintypes.HDC, wintypes.HBITMAP, wintypes.UINT,
                                    wintypes.UINT, ctypes.c_void_p,
                                    ctypes.POINTER(_BITMAPINFOHEADER), wintypes.UINT]
        gdi32.GetDIBits.restype = ctypes.c_int
        gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
        gdi32.DeleteObject.restype = wintypes.BOOL
        gdi32.DeleteDC.argtypes = [wintypes.HDC]
        gdi32.DeleteDC.restype = wintypes.BOOL

        _win32_cache["user32"] = user32
        _win32_cache["gdi32"] = gdi32
        return user32, gdi32


def enable_dpi_awareness() -> bool:
    """尽力把进程设为 per-monitor DPI aware。

    不这么做时，GetWindowRect 拿到的是被 DPI 虚拟化过的逻辑坐标，
    与 OCR 输出的物理像素不一致，交叉校验会整体错位。失败不抛异常：
    老系统没有 SetProcessDpiAwarenessContext，退化为"坐标可能虚拟化"。
    """
    global _dpi_done
    if _dpi_done:
        return True
    _dpi_done = True
    if sys.platform != "win32":
        return False
    try:                                                # pragma: no cover - 平台相关
        user32, _ = _win32()
        setter = getattr(user32, "SetProcessDpiAwarenessContext", None)
        if setter is not None:
            setter.argtypes = [ctypes.c_void_p]
            setter.restype = wintypes.BOOL
            if setter(ctypes.c_void_p(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)):
                return True
        shcore = ctypes.WinDLL("shcore", use_last_error=True)
        return bool(shcore.SetProcessDpiAwareness(2) == 0)
    except Exception:
        return False


def is_window(hwnd: int) -> bool:
    try:
        user32, _ = _win32()
        return bool(user32.IsWindow(wintypes.HWND(int(hwnd))))
    except Exception:
        return False


def foreground_window() -> int:
    """当前前台窗口句柄；拿不到返回 0（调用方不得假设存在）。"""
    try:
        user32, _ = _win32()
        return int(user32.GetForegroundWindow() or 0)
    except Exception:
        return 0


def get_window_rect(hwnd: int) -> Rect:
    user32, _ = _win32()
    rc = wintypes.RECT()
    if not user32.GetWindowRect(wintypes.HWND(int(hwnd)), ctypes.byref(rc)):
        raise CaptureError(f"GetWindowRect 失败 hwnd={hwnd} err={ctypes.get_last_error()}")
    return Rect(int(rc.left), int(rc.top), int(rc.right), int(rc.bottom))


def window_pid(hwnd: int) -> int:
    user32, _ = _win32()
    pid = wintypes.DWORD(0)
    user32.GetWindowThreadProcessId(wintypes.HWND(int(hwnd)), ctypes.byref(pid))
    return int(pid.value)


def _native_capture(hwnd: int, backend: str = "auto") -> RawFrame:
    """真实取图：PrintWindow(2) → PrintWindow(0) → BitBlt。"""
    user32, gdi32 = _win32()
    hwnd = int(hwnd)
    if not user32.IsWindow(wintypes.HWND(hwnd)):
        raise CaptureError(f"窗口不存在或已销毁 hwnd={hwnd}")
    rect = get_window_rect(hwnd)
    width, height = rect.width(), rect.height()
    if width <= 0 or height <= 0:
        raise CaptureError(f"窗口尺寸非法 {width}x{height} hwnd={hwnd}")

    src_dc = user32.GetWindowDC(wintypes.HWND(hwnd))
    if not src_dc:
        raise CaptureError(f"GetWindowDC 失败 hwnd={hwnd}")
    mem_dc = None
    bmp = None
    old_obj = None
    try:
        mem_dc = gdi32.CreateCompatibleDC(src_dc)
        if not mem_dc:
            raise CaptureError("CreateCompatibleDC 失败")
        bmp = gdi32.CreateCompatibleBitmap(src_dc, width, height)
        if not bmp:
            raise CaptureError("CreateCompatibleBitmap 失败")
        old_obj = gdi32.SelectObject(mem_dc, bmp)

        used = "printwindow"
        ok = 0
        if backend in ("auto", "printwindow"):
            ok = user32.PrintWindow(wintypes.HWND(hwnd), mem_dc, PW_RENDERFULLCONTENT)
            if not ok:
                ok = user32.PrintWindow(wintypes.HWND(hwnd), mem_dc, 0)
        if not ok:
            if backend == "printwindow":
                raise CaptureError(f"PrintWindow 两次均失败 hwnd={hwnd}")
            used = "bitblt"
            ok = gdi32.BitBlt(mem_dc, 0, 0, width, height, src_dc, 0, 0, SRCCOPY)
            if not ok:
                raise CaptureError(f"BitBlt 失败 hwnd={hwnd} err={ctypes.get_last_error()}")

        header = _BITMAPINFOHEADER()
        header.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
        header.biWidth = width
        header.biHeight = -height            # 负高度 = top-down 行序，省一次翻转
        header.biPlanes = 1
        header.biBitCount = 32
        header.biCompression = BI_RGB
        buf = ctypes.create_string_buffer(width * height * 4)
        lines = gdi32.GetDIBits(mem_dc, bmp, 0, height, buf,
                                ctypes.byref(header), DIB_RGB_COLORS)
        if not lines:
            raise CaptureError(f"GetDIBits 失败 hwnd={hwnd}")
        rgb = bgra_to_rgb(buf.raw, width, height)
        return RawFrame(hwnd=hwnd, pid=window_pid(hwnd), rect=rect,
                        width=width, height=height, rgb=rgb, backend=used)
    finally:
        if mem_dc and old_obj:
            gdi32.SelectObject(mem_dc, old_obj)
        if bmp:
            gdi32.DeleteObject(bmp)
        if mem_dc:
            gdi32.DeleteDC(mem_dc)
        user32.ReleaseDC(wintypes.HWND(hwnd), src_dc)


# ---------------------------------------------------------------- 采集器

NativeCapture = Callable[[int, str], RawFrame]


class WindowCapturer:
    """带 TTL 缓存的窗口采集器。

    缓存 key 按设计为 ``(hwnd, rect)``：同一窗口在 TTL 内只抓一次，窗口一旦
    移动/缩放（rect 变化）立刻失效重抓。``rect_probe`` 可为 None（只用 TTL），
    生产环境默认用 ``get_window_rect`` 做一次极廉价的窗口移动检测。
    """

    def __init__(self, ttl: float = 0.5, backend: str = "auto",
                 clock: Callable[[], float] = time.monotonic,
                 native: Optional[NativeCapture] = None,
                 rect_probe: Optional[Callable[[int], Optional[Rect]]] = None,
                 max_entries: int = 16) -> None:
        if ttl < 0:
            raise ValueError("ttl 不能为负")
        if backend not in ("auto", "printwindow", "bitblt"):
            raise ValueError(f"未知后端 {backend}")
        self.ttl = float(ttl)
        self.backend = backend
        self.clock = clock
        self._native: NativeCapture = native or _native_capture
        self._rect_probe = rect_probe if rect_probe is not None else _probe_rect
        self.max_entries = max(1, int(max_entries))
        self._cache: Dict[Tuple[int, Tuple[int, int, int, int]], CaptureFrame] = {}
        self.stats = {"captures": 0, "hits": 0, "failures": 0}

    # ---------------------------------------------------------- 探查

    def _probe(self, hwnd: int) -> Optional[Rect]:
        if self._rect_probe is None:
            return None
        try:
            return self._rect_probe(hwnd)
        except Exception:
            return None

    def _lookup(self, hwnd: int, now: float, current: Optional[Rect]) -> Optional[CaptureFrame]:
        for key, frame in list(self._cache.items()):
            if key[0] != hwnd:
                continue
            if now - frame.ts > self.ttl:
                continue
            if current is not None and tuple(frame.rect.as_tuple()) != tuple(current.as_tuple()):
                continue
            return frame
        return None

    def _store(self, frame: CaptureFrame) -> None:
        key = (frame.hwnd, tuple(frame.rect.as_tuple()))
        self._cache[key] = frame
        # 顺手清掉同窗口的旧几何条目，缓存不做无限增长
        for k in [k for k in self._cache if k[0] == frame.hwnd and k != key]:
            del self._cache[k]
        if len(self._cache) > self.max_entries:
            oldest = min(self._cache.items(), key=lambda kv: kv[1].ts)
            del self._cache[oldest[0]]

    # ---------------------------------------------------------- 取图

    def capture_raw(self, hwnd: int, force: bool = False) -> RawFrame:
        hwnd = int(hwnd)
        now = self.clock()
        if not force:
            hit = self._lookup(hwnd, now, self._probe(hwnd))
            if hit is not None:
                self.stats["hits"] += 1
                return RawFrame(hwnd=hit.hwnd, pid=hit.pid, rect=hit.rect,
                                width=hit.rect.width(), height=hit.rect.height(),
                                rgb=b"", backend=hit.backend)
        try:
            raw = self._native(hwnd, self.backend)
        except CaptureError:
            self.stats["failures"] += 1
            raise
        except Exception as exc:
            self.stats["failures"] += 1
            raise CaptureError(f"取图失败 hwnd={hwnd}：{exc}") from exc
        return raw

    def capture(self, hwnd: int, force: bool = False) -> CaptureFrame:
        """取一帧 PNG。TTL 内同几何直接命中缓存。"""
        hwnd = int(hwnd)
        now = self.clock()
        if not force:
            hit = self._lookup(hwnd, now, self._probe(hwnd))
            if hit is not None:
                self.stats["hits"] += 1
                return hit
        try:
            raw = self._native(hwnd, self.backend)
        except CaptureError:
            self.stats["failures"] += 1
            raise
        except Exception as exc:
            self.stats["failures"] += 1
            raise CaptureError(f"取图失败 hwnd={hwnd}：{exc}") from exc

        png = encode_png(raw.width, raw.height, raw.rgb)
        frame = CaptureFrame(hwnd=raw.hwnd, pid=raw.pid, rect=raw.rect,
                             png_bytes=png, ts=self.clock(), backend=raw.backend)
        self.stats["captures"] += 1
        self._store(frame)
        return frame

    def invalidate(self, hwnd: Optional[int] = None) -> None:
        if hwnd is None:
            self._cache.clear()
            return
        for k in [k for k in self._cache if k[0] == int(hwnd)]:
            del self._cache[k]

    def clear(self) -> None:
        self._cache.clear()


def _probe_rect(hwnd: int) -> Optional[Rect]:
    try:
        return get_window_rect(hwnd)
    except Exception:
        return None

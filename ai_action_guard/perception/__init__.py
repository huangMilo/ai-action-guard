"""P20 感知层：窗口级截屏 + OCR + 感知快照；P21 交叉校验接线。

对外入口：

- ``WindowCapturer`` / ``capture_window``：只截目标窗口（PrintWindow 优先）
- ``load_engine`` / ``OcrBlock``：Windows 内置 OCR（常驻子进程）或可选 Tesseract
- ``PerceptionSnapshot`` / ``perceive``：合成"画面事实"，digest 进审计
- ``make_screenshot_provider``：给 ``backends.ui_tars`` 的 ``screenshot`` 参数接线
- ``attach_crosscheck`` / ``check_target`` / ``apply_crosscheck``：P21 把
  "声明与画面是否指向同一目标"接进 ``Guard`` 判定链（只升不降、未知不猜）

仅依赖 Python 3.10+ 标准库。
"""
from .capture import (CaptureError, CaptureFrame, RawFrame, Rect, WindowCapturer,
                      bgra_to_rgb, enable_dpi_awareness, encode_png,
                      foreground_window, get_window_rect, is_window, png_size,
                      window_pid)
from .ocr import (BaseOcrEngine, NullOcrEngine, OcrBlock, OcrEngineError,
                  TesseractOcrEngine, WindowsOcrEngine, blocks_text, load_engine,
                  merge_blocks, parse_tesseract_tsv)
from .snapshot import (PerceptionSnapshot, TargetFact, UiaNode, compute_digest,
                       localize_block, normalize_text, perceive, texts_agree)
from .crosscheck import (ACTION_WORDS, CROSSCHECK_KEY, UPLIFT, CrossCheckReport,
                         JUDGEABLE_CONTROL_TYPES, ZONE_TEXT_KEY, ZoneTextCheck,
                         apply_crosscheck, attach_crosscheck, check_target,
                         check_zone_text, crosscheck_action, crosscheck_summary,
                         is_judgeable, names_consistent, normalize_agree,
                         normalize_control_type, raise_risk, zone_text_note)

__all__ = [
    "CaptureError", "CaptureFrame", "RawFrame", "Rect", "WindowCapturer",
    "capture_window", "encode_png", "png_size", "bgra_to_rgb", "get_window_rect",
    "is_window", "window_pid", "foreground_window", "enable_dpi_awareness",
    "BaseOcrEngine", "NullOcrEngine", "OcrBlock", "OcrEngineError",
    "TesseractOcrEngine", "WindowsOcrEngine", "blocks_text", "load_engine",
    "merge_blocks", "parse_tesseract_tsv",
    "PerceptionSnapshot", "TargetFact", "UiaNode", "compute_digest",
    "localize_block", "normalize_text", "perceive", "texts_agree",
    "make_screenshot_provider",
    "ACTION_WORDS", "CROSSCHECK_KEY", "UPLIFT", "CrossCheckReport",
    "JUDGEABLE_CONTROL_TYPES", "ZONE_TEXT_KEY", "ZoneTextCheck",
    "apply_crosscheck", "attach_crosscheck", "check_target", "check_zone_text",
    "crosscheck_action", "crosscheck_summary", "is_judgeable", "names_consistent",
    "normalize_agree", "normalize_control_type", "raise_risk", "zone_text_note",
]


def capture_window(hwnd: int, ttl: float = 0.5, backend: str = "auto") -> CaptureFrame:
    """一次性取图便捷函数（内部用默认采集器，无跨调用缓存）。"""
    return WindowCapturer(ttl=ttl, backend=backend).capture(hwnd)


def make_screenshot_provider(capturer: WindowCapturer, hwnd: int,
                             on_error: object = None):
    """给 ``UiTarsDecider(capture=...)`` 用的取图回调。

    返回 ``Callable[[Snapshot], Optional[bytes]]``：拿得到返回 PNG 字节，
    拿不到返回 None（决策退化为纯文本，绝不因为截屏失败就中断判定）。
    """

    def provider(_snapshot=None):
        try:
            return capturer.capture(int(hwnd)).png_bytes
        except Exception as exc:                        # noqa: BLE001 - 取图失败必须降级
            if callable(on_error):
                on_error(exc)
            return None

    return provider

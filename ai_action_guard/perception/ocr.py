"""P20-B2 OCR：首选 Windows 内置 OCR，零第三方依赖；Tesseract 为可选项。

设计取舍：

1. **Windows.Media.Ocr 走 PowerShell 常驻子进程，不每帧起一次**。
   起进程本身 200~400ms，一次性调用足以吃掉整帧预算；常驻后单帧 OCR 通常
   在几十毫秒量级，``PerceptionSnapshot`` 才能守住 ≤400ms 的验收线。
   协议是"一行一条 JSON"，stdin 进、stdout 出，不依赖任何 socket 端口。
2. **不做手写识别、不做复杂排版还原**（路线图 §6 已明确不做）。
3. **拿不到文本就是拿不到**：``recognize`` 失败一律抛 ``OcrEngineError``，
   由上层记 ``crosscheck_unknown``，绝不用空结果冒充"画面里没有字"。

坐标系约定：``OcrBlock.bbox`` 是**窗口内局部坐标**（PNG 像素 0 原点），
换算成屏幕坐标由 ``perception.snapshot`` 统一处理，本模块不掺窗口偏移。
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .capture import Rect, encode_png


class OcrEngineError(RuntimeError):
    """OCR 不可用或识别失败。调用方必须按"未知"处理，不得降级为"无文本"。"""


@dataclass(frozen=True)
class OcrBlock:
    """一段识别文本及其窗口内包围盒（left, top, right, bottom）。"""

    text: str
    bbox: Tuple[int, int, int, int]
    confidence: float = 1.0

    @property
    def rect(self) -> Rect:
        return Rect.from_ltbr(self.bbox)

    def is_empty(self) -> bool:
        return not (self.text or "").strip()

    def as_dict(self) -> Dict[str, object]:
        return {"text": self.text, "bbox": list(self.bbox), "confidence": round(float(self.confidence), 3)}

    @staticmethod
    def from_dict(d: Dict) -> "OcrBlock":
        bbox = tuple(int(round(float(v))) for v in (d.get("bbox") or (0, 0, 0, 0)))[:4]
        while len(bbox) < 4:
            bbox = bbox + (0,)
        return OcrBlock(text=str(d.get("text", "") or ""),
                        bbox=bbox,
                        confidence=float(d.get("confidence", 1.0) or 0.0))


# ---------------------------------------------------------------- 文本处理

_CJK_RANGES = (
    (0x3000, 0x303F), (0x3400, 0x4DBF), (0x4E00, 0x9FFF),
    (0xF900, 0xFAFF), (0xFF00, 0xFF60), (0xFFE0, 0xFFE6),
)


def _is_cjk(ch: str) -> bool:
    if not ch:
        return False
    code = ord(ch)
    return any(lo <= code <= hi for lo, hi in _CJK_RANGES)


def _join_text(left: str, right: str) -> str:
    """中英混排拼接：两侧有 CJK 就不加空格，否则补一个空格。"""
    if not left:
        return right
    if not right:
        return left
    if _is_cjk(left[-1]) or _is_cjk(right[0]):
        return left + right
    return left + " " + right


def _vertically_aligned(a: Rect, b: Rect, y_tol: int = 4) -> bool:
    overlap = min(a.bottom, b.bottom) - max(a.top, b.top)
    if overlap <= 0:
        return False
    shorter = max(1, min(a.height(), b.height()))
    return overlap >= shorter * 0.5 or abs(a.top - b.top) <= y_tol


def merge_blocks(blocks: Sequence[OcrBlock], y_tol: int = 4, x_gap: int = 12) -> List[OcrBlock]:
    """把同一行相邻的块合并成一行。

    Windows OCR 返回的是 line 粒度，本身已合过；这条逻辑主要给
    Tesseract（word 粒度）和"被窗口边框切开的行"用。
    """
    items = [b for b in blocks if not b.is_empty()]
    if len(items) <= 1:
        return list(items)
    items = sorted(items, key=lambda b: (b.bbox[1], b.bbox[0]))
    merged: List[OcrBlock] = []
    for block in items:
        placed = False
        for i, cur in enumerate(merged):
            cur_rect, blk_rect = cur.rect, block.rect
            if not _vertically_aligned(cur_rect, blk_rect, y_tol):
                continue
            gap = max(blk_rect.left - cur_rect.right, cur_rect.left - blk_rect.right)
            if gap > x_gap:
                continue
            union = cur_rect.union(blk_rect)
            text = (_join_text(cur.text, block.text) if cur_rect.right <= blk_rect.left
                    else _join_text(block.text, cur.text))
            merged[i] = OcrBlock(text=text, bbox=union.as_tuple(),
                                 confidence=min(cur.confidence, block.confidence))
            placed = True
            break
        if not placed:
            merged.append(block)
    return sorted(merged, key=lambda b: (b.bbox[1], b.bbox[0]))


def blocks_text(blocks: Iterable[OcrBlock]) -> str:
    return "\n".join(b.text for b in blocks if not b.is_empty())


# ---------------------------------------------------------------- 引擎基类

class BaseOcrEngine:
    name = "null"

    def available(self) -> bool:
        return False

    def recognize(self, png_bytes: bytes, lang: Optional[str] = None) -> List[OcrBlock]:
        raise NotImplementedError

    def probe(self) -> Dict[str, object]:
        return {"ok": False, "engine": self.name}

    def warmup(self, deep: bool = True) -> Dict[str, object]:
        """默认实现：探活即视为预热；子进程型引擎覆写此方法。"""
        return self.probe()

    def close(self) -> None:
        return None

    def __enter__(self) -> "BaseOcrEngine":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()


class NullOcrEngine(BaseOcrEngine):
    """没有可用引擎时的显式空实现：返回空列表并且标识自己不可用。

    它**不**表示"画面里没有文本"；调用方必须靠 ``available()`` 区分。
    """

    name = "null"

    def available(self) -> bool:
        return False

    def recognize(self, png_bytes: bytes, lang: Optional[str] = None) -> List[OcrBlock]:
        return []

    def probe(self) -> Dict[str, object]:
        return {"ok": False, "engine": self.name, "reason": "no-ocr-engine"}


# ---------------------------------------------------------------- Windows OCR

DEFAULT_WORKER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "windows_ocr_worker.ps1")


class WindowsOcrEngine(BaseOcrEngine):
    """通过常驻 PowerShell 子进程调用 ``Windows.Media.Ocr``。"""

    name = "windows-media-ocr"

    def __init__(self, powershell: Optional[str] = None, script: Optional[str] = None,
                 timeout: float = 20.0, spawn: Optional[Callable[[List[str]], object]] = None,
                 temp_dir: Optional[str] = None) -> None:
        self.powershell = powershell or _find_powershell()
        self.script = script or DEFAULT_WORKER
        self.timeout = float(timeout)
        self._spawn = spawn
        self._temp_dir = temp_dir
        self._proc = None
        self._lock = threading.Lock()
        self._tmp: Optional[tempfile.TemporaryDirectory] = None
        self._seq = 0
        self.stats = {"frames": 0, "restarts": 0, "failures": 0}

    # ---------------------------------------------------------- 生命周期

    def available(self) -> bool:
        if not self.powershell:
            return False
        if not os.path.isfile(self.script):
            return False
        return sys.platform == "win32"

    def _command(self) -> List[str]:
        return [self.powershell, "-NoProfile", "-NonInteractive", "-Sta",
                "-ExecutionPolicy", "Bypass", "-File", self.script]

    def _ensure_proc(self):
        if self._proc is not None and getattr(self._proc, "poll", lambda: 0)() is None:
            return self._proc
        cmd = self._command()
        if self._spawn is not None:
            self._proc = self._spawn(cmd)
            return self._proc
        creationflags = 0
        if sys.platform == "win32":                      # pragma: no cover - 平台相关
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self._proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace", bufsize=1,
            creationflags=creationflags,
        )
        return self._proc

    def _workdir(self) -> str:
        if self._tmp is None:
            self._tmp = tempfile.TemporaryDirectory(prefix="aag_ocr_", dir=self._temp_dir)
        return self._tmp.name

    # ---------------------------------------------------------- 协议

    def _request(self, payload: Dict[str, object], retry: bool = True) -> Dict[str, object]:
        proc = self._ensure_proc()
        line = json.dumps(payload, ensure_ascii=False)
        try:
            proc.stdin.write(line + "\n")
            proc.stdin.flush()
            raw = _read_line(proc, self.timeout)
        except Exception as exc:
            self._reset()
            if retry:
                self.stats["restarts"] += 1
                try:
                    return self._request(payload, retry=False)
                except Exception:
                    pass
            raise OcrEngineError(f"OCR 子进程通信失败：{exc}") from exc
        if not raw:
            self._reset()
            raise OcrEngineError("OCR 子进程无输出（可能已退出）")
        try:
            resp = json.loads(raw)
        except ValueError as exc:
            self._reset()
            raise OcrEngineError(f"OCR 返回值不是 JSON：{raw[:200]!r}") from exc
        if not isinstance(resp, dict):
            raise OcrEngineError(f"OCR 返回值类型异常：{type(resp).__name__}")
        return resp

    def _reset(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        for stream in ("stdin", "stdout", "stderr"):
            handle = getattr(proc, stream, None)
            try:
                if handle is not None:
                    handle.close()
            except Exception:
                pass
        try:
            kill = getattr(proc, "kill", None)
            if callable(kill):
                kill()
        except Exception:
            pass

    # ---------------------------------------------------------- 识别

    def warmup(self, deep: bool = True) -> Dict[str, object]:
        """预热子进程与 WinRT 解码路径。

        实测：冷启动（spawn PowerShell + 装载 WinRT 类型）约 2.2s，而稳态单帧
        只需 ~50ms。所以**首次调用必须在启动阶段做**，不能落在某一帧的预算里
        （P20 验收线是单帧 ≤400ms）。``deep`` 会额外跑一张 2x2 图，把
        BitmapDecoder 那条路径也预热掉。
        """
        if not self.available():
            return {"ok": False, "engine": self.name, "reason": "unavailable"}
        info = self.probe()
        if not info.get("ok") or not deep:
            return info
        try:
            self.recognize(encode_png(2, 2, bytes(12)))
            info["warmed"] = True
            self.stats["frames"] -= 1                 # 预热帧不计入真实帧数
        except OcrEngineError as exc:
            info["warmed"] = False
            info["warm_error"] = str(exc)
        return info

    @property
    def warmed(self) -> bool:
        return self._proc is not None and getattr(self._proc, "poll", lambda: 0)() is None

    def probe(self) -> Dict[str, object]:
        if not self.available():
            return {"ok": False, "engine": self.name, "reason": "powershell-or-script-missing"}
        try:
            resp = self._request({"cmd": "ping"})
        except OcrEngineError as exc:
            return {"ok": False, "engine": self.name, "reason": str(exc)}
        if not resp.get("ok"):
            return {"ok": False, "engine": self.name, "reason": resp.get("error") or resp.get("fatal"),
                    "detail": resp.get("detail")}
        return {"ok": True, "engine": resp.get("engine", self.name), "langs": resp.get("langs") or []}

    def recognize(self, png_bytes: bytes, lang: Optional[str] = None) -> List[OcrBlock]:
        if not png_bytes:
            raise OcrEngineError("空图像，无法 OCR")
        if not self.available():
            raise OcrEngineError("Windows OCR 不可用（缺 PowerShell 或 worker 脚本）")
        self._seq += 1
        path = os.path.join(self._workdir(), f"frame_{self._seq:06d}.png")
        with open(path, "wb") as fh:
            fh.write(png_bytes)
        try:
            payload: Dict[str, object] = {"cmd": "ocr", "path": path}
            if lang:
                payload["lang"] = lang
            resp = self._request(payload)
            if not resp.get("ok"):
                self.stats["failures"] += 1
                raise OcrEngineError(f"OCR 失败：{resp.get('error')} {resp.get('detail') or ''}".strip())
            blocks = [OcrBlock.from_dict(b) for b in (resp.get("blocks") or []) if isinstance(b, dict)]
            self.stats["frames"] += 1
            return merge_blocks(blocks)
        finally:
            try:
                os.remove(path)          # 项目纪律：删除统一 os.remove，不用 Path.unlink
            except OSError:
                pass

    def close(self) -> None:
        proc = self._proc
        if proc is not None:
            try:
                proc.stdin.write(json.dumps({"cmd": "quit"}) + "\n")
                proc.stdin.flush()
                _read_line(proc, 1.0)
            except Exception:
                pass
        self._reset()
        if self._tmp is not None:
            try:
                self._tmp.cleanup()
            except Exception:
                pass
            self._tmp = None


def _read_line(proc, timeout: float) -> str:
    """带超时的单行读取（stdout 是文本流，用线程兜住，避免 Windows 上无 select）。"""
    result: Dict[str, object] = {}

    def _reader():
        try:
            result["line"] = proc.stdout.readline()
        except Exception as exc:                    # pragma: no cover - 异常分支
            result["error"] = exc

    worker = threading.Thread(target=_reader, daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise OcrEngineError(f"OCR 超时（>{timeout}s）")
    if "error" in result:
        raise OcrEngineError(str(result["error"]))
    return str(result.get("line") or "").strip()


# ---------------------------------------------------------------- Tesseract（可选）

class TesseractOcrEngine(BaseOcrEngine):
    """可选后端：``AAG_TESSERACT`` 指向 tesseract.exe 时才启用，不强依赖。"""

    name = "tesseract"

    def __init__(self, exe: Optional[str] = None, langs: str = "chi_sim+eng",
                 timeout: float = 20.0, runner: Optional[Callable[[List[str]], str]] = None,
                 temp_dir: Optional[str] = None) -> None:
        self.exe = exe or os.environ.get("AAG_TESSERACT") or ""
        self.langs = langs
        self.timeout = float(timeout)
        self._runner = runner
        self._temp_dir = temp_dir
        self._seq = 0
        self._tmp: Optional[tempfile.TemporaryDirectory] = None

    def available(self) -> bool:
        if not self.exe:
            return False
        if self._runner is not None:
            return True
        return os.path.isfile(self.exe) or shutil.which(self.exe) is not None

    def _workdir(self) -> str:
        if self._tmp is None:
            self._tmp = tempfile.TemporaryDirectory(prefix="aag_tess_", dir=self._temp_dir)
        return self._tmp.name

    def _run(self, cmd: List[str]) -> str:
        if self._runner is not None:
            return self._runner(cmd)
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=self.timeout)
        if proc.returncode != 0:
            raise OcrEngineError(f"tesseract 退出码 {proc.returncode}：{(proc.stderr or '')[:200]}")
        return proc.stdout

    def recognize(self, png_bytes: bytes, lang: Optional[str] = None) -> List[OcrBlock]:
        if not self.available():
            raise OcrEngineError("Tesseract 未配置（设置 AAG_TESSERACT 指向 tesseract.exe）")
        self._seq += 1
        path = os.path.join(self._workdir(), f"frame_{self._seq:06d}.png")
        with open(path, "wb") as fh:
            fh.write(png_bytes)
        try:
            cmd = [self.exe or "tesseract", path, "stdout", "-l", lang or self.langs, "tsv"]
            return merge_blocks(parse_tesseract_tsv(self._run(cmd)))
        except subprocess.TimeoutExpired as exc:
            raise OcrEngineError(f"tesseract 超时（>{self.timeout}s）") from exc
        finally:
            try:
                os.remove(path)
            except OSError:
                pass

    def close(self) -> None:
        if self._tmp is not None:
            try:
                self._tmp.cleanup()
            except Exception:
                pass
            self._tmp = None


def parse_tesseract_tsv(tsv: str, min_conf: float = 0.0) -> List[OcrBlock]:
    """把 tesseract 的 TSV（word 粒度）聚合成行块。"""
    rows = [line.split("\t") for line in (tsv or "").splitlines() if line.strip()]
    if not rows:
        return []
    header = rows[0]
    try:
        idx = {name: header.index(name) for name in
               ("block_num", "par_num", "line_num", "left", "top", "width", "height", "conf", "text")}
    except ValueError:
        return []
    lines: Dict[Tuple[str, str, str], List[Tuple[Rect, str, float]]] = {}
    for row in rows[1:]:
        if len(row) <= max(idx.values()):
            continue
        text = row[idx["text"]].strip()
        if not text:
            continue
        try:
            conf = float(row[idx["conf"]])
        except ValueError:
            conf = -1.0
        if conf < min_conf:
            continue
        rect = Rect.from_xywh(int(row[idx["left"]]), int(row[idx["top"]]),
                              int(row[idx["width"]]), int(row[idx["height"]]))
        key = (row[idx["block_num"]], row[idx["par_num"]], row[idx["line_num"]])
        lines.setdefault(key, []).append((rect, text, conf))

    out: List[OcrBlock] = []
    for key in sorted(lines, key=lambda k: (int(k[0]), int(k[1]), int(k[2]))):
        words = sorted(lines[key], key=lambda w: w[0].left)
        union = words[0][0]
        text = words[0][1]
        for rect, word, _conf in words[1:]:
            text = _join_text(text, word)
            union = union.union(rect)
        confs = [max(0.0, min(1.0, c / 100.0)) for _r, _t, c in words if c >= 0]
        out.append(OcrBlock(text=text, bbox=union.as_tuple(),
                            confidence=(sum(confs) / len(confs)) if confs else 1.0))
    return out


# ---------------------------------------------------------------- 装配

def load_engine(spec: str = "auto", warm: bool = False, **kwargs) -> BaseOcrEngine:
    """按配置挑引擎：auto → Windows OCR → Tesseract → Null。

    ``warm=True`` 会在返回前预热（子进程型引擎冷启动约 2.2s）。生产链路应在
    启动阶段传 True，把冷启动成本从首帧预算里挪走。
    """
    spec = (spec or "auto").strip().lower()
    engine: BaseOcrEngine
    if spec == "windows":
        engine = WindowsOcrEngine(**kwargs)
    elif spec == "tesseract":
        engine = TesseractOcrEngine(**kwargs)
    elif spec == "null":
        return NullOcrEngine()
    elif spec == "auto":
        candidate = WindowsOcrEngine(**kwargs)
        if candidate.available():
            engine = candidate
        else:
            tess = TesseractOcrEngine()
            engine = tess if tess.available() else NullOcrEngine()
    else:
        raise ValueError(f"未知 OCR 引擎配置：{spec}")
    if warm:
        engine.warmup()
    return engine


def _find_powershell() -> str:
    if sys.platform != "win32":
        return ""
    for name in ("powershell.exe", "powershell"):
        found = shutil.which(name)
        if found:
            return found
    fallback = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                            "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    return fallback if os.path.isfile(fallback) else ""

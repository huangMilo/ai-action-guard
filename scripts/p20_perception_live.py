"""P22 真机验收：感知层度量（P20 补齐率 + P21 交叉校验分布）。

与 ``tests/test_p20_perception.py`` / ``tests/test_p21_crosscheck.py`` 的分工：
单测证明逻辑正确，本脚本证明"在真实窗口上跑得动、数字可用"。所以这里的
UIA 节点、截图、OCR 全部来自真实窗口，不构造假快照。

三个验收口径：

1. **单帧耗时**：首帧与 3 帧稳态（force_capture 强制重截，含 UIA 组装 + OCR）。
2. **补齐率（fill_ratio）**：分母是"UIA 自己说不清自己叫什么"的元素。
   记事本这类简单窗口只有 3 个无名节点，分母太小，得出的比例没有统计意义。
   因此这里扫多个真实窗口，只把分母 ≥ ``MIN_GAP_SAMPLE`` 的窗口算作
   **有效样本**，并按样本汇总补齐率——这是 P22 要补的那个口径缺口。
3. **交叉校验分布**：对可判定控件逐个 ``check_target``，统计一致 / 冲突 /
   未知，并列出未知的具体原因，用于回答"未知占比是否高到让抬级形同虚设"。

只统计比例与块数，报告不落界面原文。
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import statistics
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
ctypes.windll.shcore.SetProcessDpiAwareness(2)   # 不声明 DPI 感知，坐标与截图会错位

from ai_action_guard.perception import (  # noqa: E402
    UiaNode, WindowCapturer, load_engine, perceive,
)
from ai_action_guard.perception.crosscheck import (  # noqa: E402
    check_target, is_judgeable, normalize_text as cc_normalize,
)

TEMP = ROOT / "temp"
RANGE = TEMP / "p20_range.txt"
MIN_GAP_SAMPLE = 10          # 分母低于这个数不算有效样本
FRAME_BUDGET_MS = 500.0      # 单帧稳态预算（含截屏 + UIA 组装 + OCR）
NODE_CAP = 300
NODE_DEPTH = 4

USER32 = ctypes.windll.user32
_WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)


# ---------------------------------------------------------------------------
# 窗口枚举
# ---------------------------------------------------------------------------
def list_windows() -> list[dict]:
    rows: list[dict] = []

    def _cb(hwnd, _lp):
        if not USER32.IsWindowVisible(hwnd):
            return True
        length = USER32.GetWindowTextLengthW(hwnd)
        if length <= 0:
            return True
        title = ctypes.create_unicode_buffer(length + 1)
        USER32.GetWindowTextW(hwnd, title, length + 1)
        cls = ctypes.create_unicode_buffer(256)
        USER32.GetClassNameW(hwnd, cls, 256)
        r = wt.RECT()
        USER32.GetWindowRect(hwnd, ctypes.byref(r))
        rows.append({"hwnd": int(hwnd), "title": title.value, "cls": cls.value,
                     "w": r.right - r.left, "h": r.bottom - r.top})
        return True

    USER32.EnumWindows(_WNDENUMPROC(_cb), None)
    return rows


def wait_window(before: set[int], pred, timeout: float = 10.0) -> dict | None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        for row in list_windows():
            if row["hwnd"] in before:
                continue
            if row["w"] < 320 or row["h"] < 240:
                continue
            if pred(row):
                return row
        time.sleep(0.3)
    return None


def close_window(hwnd: int) -> None:
    USER32.PostMessageW(hwnd, 0x0010, 0, 0)      # WM_CLOSE


# ---------------------------------------------------------------------------
# UIA 采样（与应用自身的无障碍树同源，不做任何猜测性命名）
# ---------------------------------------------------------------------------
def collect_nodes(hwnd: int) -> tuple[list[UiaNode], str]:
    nodes: list[UiaNode] = []
    try:
        import uiautomation as auto

        root = auto.ControlFromHandle(hwnd)
        if root is None:
            return nodes, "ControllerForHandle=None"
        stack = [(root, 0)]
        while stack and len(nodes) < NODE_CAP:
            node, depth = stack.pop(0)
            if depth > NODE_DEPTH:
                continue
            for child in node.GetChildren():
                r = child.BoundingRectangle
                nodes.append(UiaNode(idx=len(nodes) + 1, name=(child.Name or ""),
                                     control_type=child.ControlTypeName,
                                     rect=(r.left, r.top, r.right, r.bottom)))
                stack.append((child, depth + 1))
        return nodes, ""
    except Exception as exc:                                   # noqa: BLE001
        return nodes, f"{type(exc).__name__}: {exc}"


# ---------------------------------------------------------------------------
# 单窗口度量
# ---------------------------------------------------------------------------
def measure(label: str, hwnd: int, capturer, engine) -> dict:
    nodes, uia_err = collect_nodes(hwnd)
    with_name = sum(1 for n in nodes if n.name.strip())

    t0 = time.perf_counter()
    snap = perceive(hwnd, capturer=capturer, engine=engine,
                    uia_nodes=nodes, force_capture=True)
    first_ms = (time.perf_counter() - t0) * 1000.0

    frames: list[float] = []
    for _ in range(3):
        t = time.perf_counter()
        snap = perceive(hwnd, capturer=capturer, engine=engine,
                        uia_nodes=nodes, force_capture=True)
        frames.append((time.perf_counter() - t) * 1000.0)

    # 补齐率：分母按库内 fill_ratio 同一口径复算，便于单独打印分母大小
    gaps = [n for n in snap.uia_nodes
            if n.rect != (0, 0, 0, 0) and len(cc_normalize(n.name)) < 2]
    filled = sum(1 for n in gaps if snap.blocks_in(n.screen_rect))
    fill = snap.fill_ratio()

    # 交叉校验分布（只对可判定且有名字的控件抽样，与 P21 口径一致）
    tally: Counter = Counter()
    reasons: Counter = Counter()
    samples: list[str] = []
    for node in snap.uia_nodes:
        if not node.name.strip() or not is_judgeable(node.control_type):
            continue
        rep = check_target(snap, node=node, ui_name=node.name,
                           control_type=node.control_type)
        key = "true" if rep.agree is True else (
            "false" if rep.agree is False else "unknown")
        tally[key] += 1
        if key == "unknown":
            reasons[rep.reason or "(无原因)"] += 1
        if key == "false" and len(samples) < 3:
            samples.append(f"{node.control_type}:{node.name[:16]}→{rep.reason}")

    row = {
        "label": label, "hwnd": hwnd, "uia_err": uia_err,
        "nodes": len(nodes), "with_name": with_name,
        "rect": snap.rect.as_tuple(), "backend": snap.backend,
        "png": len(snap.png_bytes), "ocr_ok": snap.ocr_ok,
        "ocr_engine": snap.ocr_engine, "ocr_blocks": len(snap.ocr_blocks),
        "errors": snap.errors, "first_ms": first_ms,
        "steady_ms": frames, "coverage": snap.coverage_ratio(),
        "fill": fill, "gap_total": len(gaps), "gap_filled": filled,
        "judgeable": sum(tally.values()), "tally": dict(tally),
        "unknown_reasons": dict(reasons.most_common(4)),
        "false_samples": samples,
    }

    print(f"\n=== 靶场：{label} ===")
    print(f"hwnd={hwnd} rect={row['rect']} backend={row['backend']} "
          f"png={row['png']}B uia_nodes={row['nodes']} with_name={with_name}")
    if uia_err:
        print(f"uia_err={uia_err}")
    print(f"engine={row['ocr_engine']} ocr_ok={row['ocr_ok']} "
          f"ocr_blocks={row['ocr_blocks']} errors={row['errors']}")
    print(f"first_ms={first_ms:.1f} "
          f"steady_ms=[{', '.join(f'{v:.1f}' for v in frames)}] "
          f"avg={statistics.mean(frames):.1f}")
    print(f"coverage_ratio={row['coverage']:.2f} "
          f"fill_ratio={'n/a' if fill is None else f'{fill:.2f}'} "
          f"分母(无名+有矩形)={len(gaps)} 已补齐={filled}")
    print(f"交叉校验 judgeable={row['judgeable']} tally={row['tally']}")
    if row["unknown_reasons"]:
        print(f"unknown 原因={row['unknown_reasons']}")
    if samples:
        print(f"冲突样例={samples}")
    return row


def main() -> int:
    TEMP.mkdir(parents=True, exist_ok=True)
    RANGE.write_text(
        "IREG GUARD P22 PERCEPTION RANGE\n"
        "保存 取消 确定\n"
        "删除全部 格式化磁盘\n"
        "SECOND LINE 9876\n"
        "third line abc\n",
        encoding="utf-8",
    )

    engine = load_engine("auto", warm=True)
    print(f"OCR engine={engine.name} probe={engine.probe()}")
    capturer = WindowCapturer(ttl=0.5)
    rows: list[dict] = []
    opened: list[int] = []
    procs: list[subprocess.Popen] = []

    try:
        # 1) 记事本
        before = {w["hwnd"] for w in list_windows()}
        procs.append(subprocess.Popen(["notepad.exe", str(RANGE)]))
        win = wait_window(before, lambda w: "p20_range" in w["title"])
        if win:
            opened.append(win["hwnd"])
            rows.append(measure("notepad", win["hwnd"], capturer, engine))
        else:
            print("\n[skip] notepad 窗口未出现")

        # 2) 资源管理器（项目目录，图标/列表项多）
        before = {w["hwnd"] for w in list_windows()}
        try:
            os.startfile(str(ROOT))                            # noqa: S606
        except OSError as exc:
            print(f"[warn] 打开资源管理器失败：{exc}")
        win = wait_window(before, lambda w: w["cls"] == "CabinetWClass", timeout=8)
        if win:
            opened.append(win["hwnd"])
            rows.append(measure("explorer", win["hwnd"], capturer, engine))
        else:
            print("\n[skip] explorer 窗口未出现")

        # 3) 任务管理器（进程列表项大多没有可读 Name，是补齐率的真实压力场景）
        before = {w["hwnd"] for w in list_windows()}
        procs.append(subprocess.Popen(["taskmgr.exe"]))
        win = wait_window(before,
                          lambda w: "任务管理器" in w["title"] or "Task Manager" in w["title"],
                          timeout=12)
        if win:
            opened.append(win["hwnd"])
            rows.append(measure("taskmgr", win["hwnd"], capturer, engine))
        else:
            print("\n[skip] taskmgr 窗口未出现（UWP 可能延迟较久）")

    finally:
        capturer.clear()
        engine.close()
        for hwnd in opened:
            try:
                close_window(hwnd)
            except Exception:                                  # noqa: BLE001
                pass
        for proc in procs:
            try:
                proc.kill()
            except Exception:                                  # noqa: BLE001
                pass
        time.sleep(0.5)
        try:
            if os.path.exists(str(RANGE)):
                os.remove(str(RANGE))                            # noqa: PTH107
        except OSError:
            pass

    # ------------------------------------------------------------------
    # 汇总
    # ------------------------------------------------------------------
    print("\n=== 汇总 ===")
    if not rows:
        print("没有可用靶场窗口，无法给出结论")
        print("RESULT=FAIL")
        return 1

    valid = [r for r in rows if r["gap_total"] >= MIN_GAP_SAMPLE]
    gap_sum = sum(r["gap_total"] for r in valid)
    filled_sum = sum(r["gap_filled"] for r in valid)
    pool_tally: Counter = Counter()
    pool_reasons: Counter = Counter()
    for r in rows:
        pool_tally.update(r["tally"])
        pool_reasons.update(r["unknown_reasons"])
    judge_total = sum(pool_tally.values())
    unknown_ratio = (pool_tally["unknown"] / judge_total) if judge_total else None

    print(f"窗口 {len(rows)} 个；fill_ratio 有效样本 "
          f"{len(valid)} 个（分母 ≥{MIN_GAP_SAMPLE}）")
    for r in rows:
        fill_txt = "n/a" if r["fill"] is None else f"{r['fill']:.2f}"
        mark = "有效" if r["gap_total"] >= MIN_GAP_SAMPLE else "样本不足"
        print(f"  {r['label']:<10} 分母={r['gap_total']:<4} fill={fill_txt:<5} "
              f"coverage={r['coverage']:.2f} 稳态均值="
              f"{statistics.mean(r['steady_ms']):.0f}ms [{mark}]")
    if gap_sum:
        print(f"有效样本合并补齐率 = {filled_sum}/{gap_sum} "
              f"= {filled_sum / gap_sum:.2f}")
    else:
        print("有效样本合并补齐率 = 无法计算（无窗口达到分母门槛）")

    print(f"交叉校验合计 judgeable={judge_total} tally={dict(pool_tally)}")
    if unknown_ratio is not None:
        print(f"unknown_ratio={unknown_ratio:.2f}")
    if pool_reasons:
        print(f"unknown 原因合计={dict(pool_reasons.most_common(6))}")

    slow = [r for r in rows if statistics.mean(r["steady_ms"]) > FRAME_BUDGET_MS]
    no_ocr = [r for r in rows if not r["ocr_ok"]]
    checks = [
        ("至少一个窗口 OCR 可用", len(no_ocr) < len(rows)),
        ("单帧稳态全部在预算内", not slow),
        ("fill_ratio 有效样本 ≥2", len(valid) >= 2),
        ("交叉校验可判定", judge_total > 0),
    ]
    print("\n=== 闸门 ===")
    for name, ok in checks:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    hard_ok = all(ok for _, ok in checks)
    gap_note = ""
    if len(valid) < 2:
        gap_note = "（fill_ratio 有效样本不足，补齐率口径仍待补测）"
    print("RESULT=" + ("PASS" if hard_ok else "FAIL") + gap_note)
    return 0 if hard_ok else 1


if __name__ == "__main__":
    sys.exit(main())

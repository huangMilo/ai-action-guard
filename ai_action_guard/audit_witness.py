"""独立见证：把关键审计哈希写到审计文件之外的第二个位置。

`audit_chain` 只能检出"文件内部不一致"。攻击者如果把整个审计文件重写成一条
**自洽的新链**，链校验会通过——因为链只跟自己比。见证解决的就是这件事：每 N 条
（或每条高风险动作）往另一个位置追加一行 ``(seq, hash)``。事后拿见证对账，被
整体替换/截断的审计就会露出马脚。

落地顺序（重要）：**先写审计、再写见证**。见证条目一旦存在，就说明审计那时已经
落盘；反过来先写见证会造出"见证有、审计无"的假警报。

存放位置：
- 默认退化为独立文件 ``<audit_log>.witness``（独立于审计 JSONL，只追加）；
- 传 ``EventLogWitnessSink`` 可改走 Windows 事件日志（需要可用权限，失败自动
  退化回文件），这一步是可选增强，不启用不影响校验能力。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional

from .audit_chain import GENESIS_HASH, has_chain_fields

#: 默认每 20 条留一个见证点
DEFAULT_EVERY = 20


def _now_ts() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime())


class WitnessSink:
    """见证落点接口。"""

    def append(self, entry: Dict[str, Any]) -> bool:  # pragma: no cover - 接口
        raise NotImplementedError

    def read_all(self) -> List[Dict[str, Any]]:  # pragma: no cover - 接口
        raise NotImplementedError


class FileWitnessSink(WitnessSink):
    """独立只追加文件（默认落点）。"""

    def __init__(self, path: str) -> None:
        self.path = path

    def append(self, entry: Dict[str, Any]) -> bool:
        parent = os.path.dirname(os.path.abspath(self.path))
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        line = json.dumps(entry, ensure_ascii=False, sort_keys=True)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
            f.flush()
            os.fsync(f.fileno())
        return True

    def read_all(self) -> List[Dict[str, Any]]:
        if not self.path or not os.path.exists(self.path):
            return []
        out: List[Dict[str, Any]] = []
        with open(self.path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(rec, dict) and "seq" in rec and "hash" in rec:
                    out.append(rec)
        return out


class EventLogWitnessSink(WitnessSink):
    """Windows 事件日志落点（可选增强）。

    用 ``powershell Write-EventLog`` 写自定义源。要求管理员权限且源已注册，
    不可用时 ``append`` 返回 False，由 ``AuditWitness`` 退化到文件落点。
    非 Windows 平台直接恒 False。
    """

    SOURCE = "ai-action-guard"
    LOG_NAME = "Application"

    def __init__(self, fallback: Optional[WitnessSink] = None) -> None:
        self.fallback = fallback
        self.available = sys.platform.startswith("win")

    def append(self, entry: Dict[str, Any]) -> bool:
        ok = False
        if self.available:
            payload = json.dumps(entry, ensure_ascii=False, sort_keys=True)
            # 事件日志单条消息长度有限，截断只影响可读性，哈希仍在
            if len(payload) > 30000:
                payload = payload[:30000]
            cmd = (
                "if (-not [System.Diagnostics.EventLog]::SourceExists('%s')) {"
                " New-EventLog -LogName %s -Source '%s' };"
                " Write-EventLog -LogName %s -Source '%s' -EntryType Information"
                " -EventId 9101 -Message '%s'"
                % (self.SOURCE, self.LOG_NAME, self.SOURCE,
                   self.LOG_NAME, self.SOURCE, payload.replace("'", "''"))
            )
            try:
                proc = subprocess.run(
                    ["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
                    capture_output=True, timeout=15,
                )
                ok = proc.returncode == 0
            except Exception:  # noqa: BLE001 - 见证失败不得影响主流程
                ok = False
            if not ok:
                self.available = False  # 失败一次就不再重试，避免每条都卡 15 秒
        if not ok and self.fallback is not None:
            try:
                return self.fallback.append(entry)
            except Exception:  # noqa: BLE001
                return False
        return ok

    def read_all(self) -> List[Dict[str, Any]]:
        """事件日志侧不做回读（读取需要管理员权限且格式不稳定）。

        启用事件日志时仍应同时保留文件落点，回读以文件为准。
        """
        if self.fallback is not None:
            return self.fallback.read_all()
        return []


@dataclass
class WitnessReport:
    """见证对账结论。"""

    ok: bool = True
    entries: int = 0            # 见证条目数
    checked: int = 0            # 成功对上账的条目数
    missing: int = 0            # 见证有、审计里找不到的条目数
    mismatched: int = 0         # 同 seq 但 hash 不一致的条目数
    head_seq: int = 0           # 审计链的最大 seq
    max_witness_seq: int = 0    # 见证里的最大 seq
    reason: str = ""
    details: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "entries": self.entries,
            "checked": self.checked,
            "missing": self.missing,
            "mismatched": self.mismatched,
            "head_seq": self.head_seq,
            "max_witness_seq": self.max_witness_seq,
            "reason": self.reason,
            "details": list(self.details),
        }


class AuditWitness:
    """见证写入器 + 对账器。"""

    def __init__(self, sink: Optional[WitnessSink] = None,
                 every: int = DEFAULT_EVERY,
                 high_risk: Iterable[str] = ("high",),
                 clock: Optional[Callable[[], str]] = None) -> None:
        self.sink = sink if sink is not None else FileWitnessSink("audit.witness")
        self.every = max(1, int(every))
        self.high_risk = {str(r).lower() for r in high_risk}
        self.clock = clock or _now_ts
        self._lock = threading.Lock()
        self._written = 0

    # ------------------------------------------------------------------ 写入
    def should_record(self, seq: int, risk: str = "") -> bool:
        """每 ``every`` 条一次；高风险动作每条都记。"""
        if str(risk).lower() in self.high_risk:
            return True
        return seq % self.every == 0

    def record(self, seq: int, rec_hash: str, risk: str = "") -> bool:
        """写一条见证（不抛异常，失败只返回 False）。"""
        if not seq or not rec_hash or rec_hash == GENESIS_HASH:
            return False
        entry = {"seq": int(seq), "hash": str(rec_hash), "ts": self.clock()}
        try:
            with self._lock:
                ok = bool(self.sink.append(entry))
                if ok:
                    self._written += 1
                return ok
        except Exception:  # noqa: BLE001 - 见证明失败不得打断主流程
            return False

    def maybe_record(self, seq: int, rec_hash: str, risk: str = "") -> bool:
        """按策略决定是否记录。"""
        if not self.should_record(seq, risk):
            return False
        return self.record(seq, rec_hash, risk)

    # ------------------------------------------------------------------ 对账
    def read_all(self) -> List[Dict[str, Any]]:
        try:
            return list(self.sink.read_all())
        except Exception:  # noqa: BLE001
            return []

    def verify(self, records: Iterable[Dict[str, Any]]) -> WitnessReport:
        """用见证核对审计记录。

        判失败的两类：
        - ``missing``：见证说过某 seq 已落盘，审计里却找不到 → 审计被删/被截断；
        - ``mismatched``：同 seq 的 hash 不同 → 审计被重写成了另一条自洽链。
        """
        report = WitnessReport()
        entries = self.read_all()
        report.entries = len(entries)
        if not entries:
            report.reason = "无见证条目（未启用或尚未到首个见证点）"
            return report

        by_seq: Dict[int, str] = {}
        for rec in records:
            if not has_chain_fields(rec):
                continue
            try:
                by_seq[int(rec.get("seq"))] = str(rec.get("hash") or "")
            except (TypeError, ValueError):
                continue

        report.head_seq = max(by_seq) if by_seq else 0
        report.max_witness_seq = max(
            (int(e.get("seq") or 0) for e in entries), default=0)

        for e in entries:
            try:
                seq = int(e.get("seq"))
            except (TypeError, ValueError):
                continue
            want = str(e.get("hash") or "")
            got = by_seq.get(seq)
            if got is None:
                report.missing += 1
                if report.ok:
                    report.ok = False
                    report.reason = f"见证条目 seq={seq} 在审计中不存在（疑似删除/截断）"
                report.details.append(f"seq={seq}: 见证有、审计无")
                continue
            if got != want:
                report.mismatched += 1
                if report.ok:
                    report.ok = False
                    report.reason = f"见证条目 seq={seq} 的 hash 与审计不一致（疑似整文件重写）"
                report.details.append(f"seq={seq}: 见证 {want[:12]}… ≠ 审计 {got[:12]}…")
                continue
            report.checked += 1

        return report

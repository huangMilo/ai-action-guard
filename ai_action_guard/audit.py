"""审计日志：每条动作记录时间、来源 agent、动作类型、目标、风险级、
决策、执行结果，JSON 追加落盘（JSONL）。

P19 起支持两种加固（默认关闭，保持向后兼容）：

- ``chain=True``：每条记录补 ``seq`` / ``prev_hash`` / ``hash``，事后可用
  :func:`ai_action_guard.audit_chain.verify_chain` 校验是否被改动；
- ``witness=AuditWitness(...)``：按策略把 ``(seq, hash)`` 写到审计文件之外，
  用于发现"整个文件被重写成另一条自洽链"这种情况。

仅依赖标准库。
"""
from __future__ import annotations

import json
import os
import threading
import time
from typing import Any, Dict, List, Optional

from .audit_chain import GENESIS_HASH, chain_record, tail_of


class AuditLogger:
    """追加式 JSONL 审计日志。

    ``chain`` 打开后，``log()`` 返回的记录会多出 ``seq`` / ``prev_hash`` /
    ``hash`` 三个字段；写入顺序固定为**先审计、后见证**，避免造出"见证有、
    审计无"的假警报。
    """

    def __init__(self, log_path: str, chain: bool = False,
                 witness: Optional[Any] = None,
                 clock: Optional[Any] = None):
        self.log_path = log_path
        parent = os.path.dirname(os.path.abspath(log_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self.chain = bool(chain)
        self.witness = witness
        self.clock = clock
        self._lock = threading.Lock()
        self._seq = 0
        self._last_hash = GENESIS_HASH
        self._legacy_tail = False
        if self.chain:
            self._restore_chain_tail()

    # ------------------------------------------------------------------ 内部
    def _restore_chain_tail(self) -> None:
        """进程重启后从文件末尾接着写链，避免 seq 从 1 重新开始造成断裂。"""
        try:
            seq, last_hash, legacy = tail_of(self.log_path)
        except OSError:
            seq, last_hash, legacy = 0, GENESIS_HASH, False
        self._seq = int(seq)
        self._last_hash = last_hash or GENESIS_HASH
        self._legacy_tail = bool(legacy)

    @staticmethod
    def _now() -> str:
        t = time.localtime()
        return f"{t.tm_year:04d}-{t.tm_mon:02d}-{t.tm_mday:02d} {t.tm_hour:02d}:{t.tm_min:02d}:{t.tm_sec:02d}"

    def _write_line(self, rec: Dict[str, Any]) -> None:
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")

    # ------------------------------------------------------------------ 写入
    def log(self, record: Dict[str, Any]) -> Dict[str, Any]:
        """写一条审计记录，返回落盘后的记录（含链字段）。"""
        rec = dict(record)
        if "ts" not in rec:
            rec["ts"] = self._now()
        if not self.chain:
            with self._lock:
                self._write_line(rec)
            return rec

        with self._lock:
            seq = self._seq + 1
            rec = chain_record(rec, seq, self._last_hash)
            self._write_line(rec)
            self._seq = seq
            self._last_hash = rec["hash"]
        if self.witness is not None:
            # 见证失败不得反过来打断留痕与主流程
            try:
                self.witness.maybe_record(seq, rec["hash"], str(rec.get("risk") or ""))
            except Exception:  # noqa: BLE001
                pass
        return rec

    # ------------------------------------------------------------------ 读取
    def read_all(self) -> List[Dict[str, Any]]:
        """读取全部审计记录（测试/复核用）。"""
        if not os.path.exists(self.log_path):
            return []
        out: List[Dict[str, Any]] = []
        with open(self.log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out

    def read_all_lenient(self) -> tuple:
        """宽松读取：返回 ``(记录列表, 坏行行号列表)``。

        审计被手工破坏时（例如写进半行 JSON），``read_all`` 会直接抛异常，
        校验脚本就报不出"哪一行坏了"。这里保留坏行位置供报告使用。
        """
        records: List[Dict[str, Any]] = []
        bad: List[int] = []
        if not os.path.exists(self.log_path):
            return records, bad
        with open(self.log_path, "r", encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    bad.append(i)
                    continue
                if isinstance(obj, dict):
                    records.append(obj)
                else:
                    bad.append(i)
        return records, bad
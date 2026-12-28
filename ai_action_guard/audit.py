"""审计日志：每条动作记录时间、来源 agent、动作类型、目标、风险级、
决策、执行结果，JSON 追加落盘（JSONL）。

仅依赖标准库。
"""
from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, List


class AuditLogger:
    """追加式 JSONL 审计日志。"""

    def __init__(self, log_path: str):
        self.log_path = log_path
        parent = os.path.dirname(os.path.abspath(log_path))
        if parent:
            os.makedirs(parent, exist_ok=True)

    @staticmethod
    def _now() -> str:
        t = time.localtime()
        return f"{t.tm_year:04d}-{t.tm_mon:02d}-{t.tm_mday:02d} {t.tm_hour:02d}:{t.tm_min:02d}:{t.tm_sec:02d}"

    def log(self, record: Dict[str, Any]) -> Dict[str, Any]:
        """写一条审计记录，返回补全时间戳后的记录。"""
        rec = dict(record)
        if "ts" not in rec:
            rec["ts"] = self._now()
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
        return rec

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

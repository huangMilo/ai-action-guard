"""审计哈希链：让「审计被改过」这件事可被检出。

设计约束（与项目既有风格一致）：

1. **只依赖标准库**，不引第三方依赖。
2. **不改变动作语义**：本模块只负责给记录补 ``seq`` / ``prev_hash`` / ``hash``
   三个字段，并把校验结论交给 ``verify_chain``。判定与执行流程不感知这里。
3. **向后兼容**：历史审计文件（无链字段）仍可读、仍可统计。链校验把这类记录
   计为 ``legacy``，只在报告里明示，不当成篡改。

链的构造::

    GENESIS ──► rec1 ──► rec2 ──► rec3
                  │        │        │
                  seq=1    seq=2    seq=3
                  prev_hash = 上一条的 hash

哈希口径：``sha256(f"{seq}\\n{prev_hash}\\n{canonical_json(去掉 seq/prev_hash/hash 后的记录)}")``。

为什么去掉这三个字段再算：``seq`` 与 ``prev_hash`` 已作为前缀参与哈希，再进正文
就成了自指；``hash`` 本身更不能进正文。

为什么用 ``canonical_json``（键序排序 + 紧凑分隔符）：同一条记录在不同 Python
版本 / 不同进程里 ``json.dumps`` 的键顺序受 dict 插入顺序影响，顺序一变哈希就变，
校验会误报。排序后口径唯一。

**本模块不阻止篡改**——它只让篡改"可发现"。真正防止整文件替换要靠
``audit_witness`` 的独立见证。
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional

#: 链起点：``prev_hash`` 的初值是 64 个 0
GENESIS_HASH = "0" * 64

#: 不参与正文哈希的字段（seq / prev_hash 已在前缀里，hash 是结果本身）
_HASH_EXCLUDED = frozenset({"seq", "prev_hash", "hash"})

#: 判定"这条记录带链字段"
_REQUIRED = ("seq", "prev_hash", "hash")


def canonical_json(record: Dict[str, Any]) -> str:
    """把记录规范化为可复现的字符串（键序排序、紧凑分隔、非 ASCII 不转义）。"""
    body = {k: v for k, v in record.items() if k not in _HASH_EXCLUDED}
    return json.dumps(body, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), default=str)


def compute_hash(seq: int, prev_hash: str, record: Dict[str, Any]) -> str:
    """计算一条记录的链哈希。"""
    payload = f"{seq}\n{prev_hash}\n{canonical_json(record)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def has_chain_fields(record: Dict[str, Any]) -> bool:
    """这条记录是否带完整链字段。"""
    return all(k in record for k in _REQUIRED)


def chain_record(record: Dict[str, Any], seq: int, prev_hash: str) -> Dict[str, Any]:
    """返回补好链字段的新记录（不修改入参）。"""
    rec = dict(record)
    rec.pop("hash", None)
    rec["seq"] = int(seq)
    rec["prev_hash"] = prev_hash
    rec["hash"] = compute_hash(rec["seq"], prev_hash, rec)
    return rec


@dataclass
class ChainReport:
    """链校验结论。"""

    ok: bool = True
    count: int = 0                 # 总记录数
    chained_count: int = 0         # 带链字段的记录数
    legacy_count: int = 0          # 链开始前的历史记录（无链字段）
    first_bad_seq: int = -1        # 首个出问题的 seq（-1 表示无）
    reason: str = ""
    head_hash: str = ""            # 末条链哈希（供见证比对）
    details: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "count": self.count,
            "chained_count": self.chained_count,
            "legacy_count": self.legacy_count,
            "first_bad_seq": self.first_bad_seq,
            "reason": self.reason,
            "head_hash": self.head_hash,
            "details": list(self.details),
        }


def _fail(report: ChainReport, seq: int, reason: str) -> ChainReport:
    if report.ok:
        report.ok = False
        report.first_bad_seq = seq
        report.reason = reason
    report.details.append(f"seq={seq}: {reason}")
    return report


def verify_chain(records: Iterable[Dict[str, Any]]) -> ChainReport:
    """校验记录序列的链完整性。

    能检出：单行内容被改、中间行被删、行被重排、seq 跳号、prev_hash 断链。
    不能检出：整文件被一起重写且同时重算全链——那需要 ``AuditWitness`` 的独立
    见证来对账。
    """
    report = ChainReport()
    prev_hash = GENESIS_HASH
    expected_seq = 1
    seen_chain = False

    for rec in records:
        report.count += 1
        if not has_chain_fields(rec):
            # 链开始前的历史记录：允许，但要计数
            if seen_chain:
                # 链中间夹一条无链记录：这是被插入或被替换
                _fail(report, expected_seq, "链中间出现无链字段记录（疑似插入/替换）")
            else:
                report.legacy_count += 1
            continue

        seen_chain = True
        report.chained_count += 1
        try:
            seq = int(rec.get("seq"))
        except (TypeError, ValueError):
            _fail(report, expected_seq, "seq 不是整数")
            continue

        if seq != expected_seq:
            _fail(report, seq, f"seq 断裂：期望 {expected_seq}，实际 {seq}（疑似删除行）")
            # 继续按实际 seq 往后推，尽量报出更多信息，但链已不可信
            expected_seq = seq

        if rec.get("prev_hash") != prev_hash:
            _fail(report, seq, "prev_hash 不匹配（疑似重排或替换）")

        actual = compute_hash(seq, str(rec.get("prev_hash") or ""), rec)
        if rec.get("hash") != actual:
            _fail(report, seq, "hash 不匹配（内容被改动）")

        prev_hash = str(rec.get("hash") or "")
        expected_seq = seq + 1 if seq >= expected_seq else expected_seq + 1

    report.head_hash = "" if prev_hash == GENESIS_HASH else prev_hash
    return report


def tail_of(path: str) -> tuple:
    """从审计文件尾部恢复 ``(seq, last_hash, legacy_tail)``。

    供 ``AuditLogger`` 在重启后接着写链用。文件不存在或为空返回
    ``(0, GENESIS_HASH, False)``；末行带链字段则直接取其 seq/hash；末行是历史
    记录（无链字段）则返回 ``(0, GENESIS_HASH, True)``——新链从 1 开始，并在
    报告中体现 ``legacy`` 段。
    """
    import os

    if not path or not os.path.exists(path):
        return 0, GENESIS_HASH, False
    last = ""
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line:
                last = line
    if not last:
        return 0, GENESIS_HASH, False
    try:
        rec = json.loads(last)
    except json.JSONDecodeError:
        # 末行损坏：不从它续链（否则新记录会接在坏尾巴上），按历史段处理
        return 0, GENESIS_HASH, True
    if not has_chain_fields(rec):
        return 0, GENESIS_HASH, True
    try:
        return int(rec.get("seq")), str(rec.get("hash") or ""), False
    except (TypeError, ValueError):
        return 0, GENESIS_HASH, True

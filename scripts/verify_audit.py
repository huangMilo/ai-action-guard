"""P19 审计校验：链完整性 + 见证对账 + 事实回填一致性。

与 ``p1_audit_stat.py`` 的分工：那个看"记录内容分布"，这个看"记录本身可不可信"。

用法::

    python scripts/verify_audit.py temp\\p2_deferred_audit.jsonl
    python scripts/verify_audit.py temp\\p19_chain.jsonl --witness temp\\p19_chain.witness

退出码：0=全部通过；1=校验不通过（链断/见证不符/坏行）；2=文件不存在。

判读口径：

- ``链`` 失败说明审计文件内部自相矛盾（改过、删过、插过、重排过）；
- ``见证`` 失败说明审计文件被整体替换或被截断（内部可能仍然自洽）；
- ``intent_mismatch`` 是执行结果与现场事实矛盾的动作数（假成功信号）；
- ``legacy`` 是加固前的老记录，无链字段，属正常，不计为失败。
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _live_env  # noqa: E402  （同目录助手模块，需先补 sys.path）

ROOT = _live_env.ensure_repo_on_path()
_live_env.init_stdout()

from ai_action_guard.audit_chain import verify_chain  # noqa: E402
from ai_action_guard.audit_witness import AuditWitness, FileWitnessSink  # noqa: E402


def read_lenient(path: str):
    """宽松读取：坏行只记行号，不中断校验（否则报不出"哪一行坏了"）。"""
    records, bad = [], []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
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


def main(argv: list) -> int:
    if len(argv) < 2:
        print("用法: python scripts/verify_audit.py <audit.jsonl> [--witness <path>]")
        return 2
    audit = argv[1]
    witness_path = ""
    if "--witness" in argv:
        i = argv.index("--witness")
        if i + 1 < len(argv):
            witness_path = argv[i + 1]
    if not os.path.exists(audit):
        print(f"[env] 审计文件不存在：{audit}")
        return 2
    if not witness_path:
        witness_path = audit + ".witness"

    records, bad_lines = read_lenient(audit)
    with open(audit, "rb") as fh:
        text = fh.read().decode("utf-8", errors="replace")

    print(f"审计文件 {audit}")
    print(f"文件 {os.path.getsize(audit)} 字节，"
          f"U+FFFD 计数 = {text.count(chr(0xFFFD))}，记录 {len(records)} 条")

    chain = verify_chain(records)
    print(f"[链] {'PASS' if chain.ok else 'FAIL'}："
          f"带链 {chain.chained_count} 条 / 遗留 {chain.legacy_count} 条 / "
          f"head={(chain.head_hash or '-')[:12]}")
    if not chain.ok:
        print(f"     首个问题 seq={chain.first_bad_seq}：{chain.reason}")
        for d in chain.details[:10]:
            print(f"     - {d}")

    witness = AuditWitness(FileWitnessSink(witness_path))
    wrep = witness.verify(records)
    if wrep.entries == 0:
        print(f"[见证] SKIP：{witness_path} 无见证条目（未启用或未到首个见证点）")
    else:
        print(f"[见证] {'PASS' if wrep.ok else 'FAIL'}："
              f"条目 {wrep.entries}，对上 {wrep.checked}，"
              f"缺失 {wrep.missing}，不一致 {wrep.mismatched}")
        if not wrep.ok:
            print(f"     {wrep.reason}")
            for d in wrep.details[:10]:
                print(f"     - {d}")

    mismatch_rows = [r for r in records if r.get("mismatch")]
    print(f"[事实回填] intent_mismatch = {len(mismatch_rows)} 条"
          f"（带 observed 的 {sum(1 for r in records if r.get('observed'))} 条）")
    for r in mismatch_rows[:10]:
        print(f"     - seq={r.get('seq', '-')} {r.get('action_type')} "
              f"{r.get('target')}：{r.get('mismatch')}")

    if bad_lines:
        print(f"[坏行] {len(bad_lines)} 行无法解析：{bad_lines[:10]}")

    failed = (not chain.ok) or (wrep.entries > 0 and not wrep.ok) or bool(bad_lines)
    print("结论：" + ("不通过（见上）" if failed else "通过"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
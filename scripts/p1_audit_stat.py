"""P1 审计日志统计：验证 UTF-8 合法性与 decision/risk/result 分布。

实盘跑完用它核对报告里的数字：24 行、U+FFFD=0、allow 14 / deny 10、
low 12 / medium 4 / high 8、ok 14 / blocked 10（以实际输出为准）。

用法::

    python scripts/p1_audit_stat.py                    # 自动取 temp 下最新一份实盘审计
    python scripts/p1_audit_stat.py temp\\p1_live_audit_1798471882.jsonl
"""
from __future__ import annotations

import collections
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _live_env  # noqa: E402  （同目录助手模块，需先补 sys.path）

ROOT = _live_env.ensure_repo_on_path()
_live_env.init_stdout()


def latest_audit() -> str:
    """temp/ 下最新的 p1_live_audit_*.jsonl。"""
    temp = ROOT / "temp"
    cands = sorted(temp.glob("p1_live_audit_*.jsonl"), key=lambda p: p.stat().st_mtime)
    return str(cands[-1]) if cands else ""


def main(argv: list) -> int:
    audit = argv[1] if len(argv) > 1 else latest_audit()
    if not audit or not os.path.exists(audit):
        print("[env] 未找到审计文件：先跑 scripts/p1_mcp_live.py，或显式传路径。")
        return 2

    with open(audit, "rb") as fh:
        raw = fh.read()
    text = raw.decode("utf-8")
    print(f"审计文件 {audit}")
    print(f"文件 {len(raw)} 字节，U+FFFD 计数 = {text.count(chr(0xFFFD))}")
    lines = [ln for ln in text.splitlines() if ln.strip()]
    all_rows = [json.loads(ln) for ln in lines]
    # P17 起审计流里会混入令牌事件（token_issued/consumed/revoked），它们没有
    # 动作语义，混进来会在 decision/risk/result 里堆出 None 桶并把 blocked_ratio
    # 算小。本报表只看动作，按 event 标记剔除；令牌事件另由 P19 报表统计。
    rows = [r for r in all_rows if not r.get("event")]
    token_rows = [r for r in all_rows if r.get("event")]
    print(f"记录 {len(rows)} 条（令牌事件 {len(token_rows)} 条已排除）")

    def dist(key: str) -> dict:
        return dict(collections.Counter(str(r.get(key)) for r in rows))

    print("decision:", dist("decision"))
    print("risk    :", dist("risk"))
    print("result  :", dist("result"))

    # 放行来源分布与令牌免问率。审计里"批准过"的动作一律记 allow，人工批准与
    # 令牌复用只有 confirm_source 能分开；缺该字段说明是 P17 之前的旧日志。
    sources = collections.Counter(
        str(r.get("confirm_source") or "-") for r in rows if r.get("decision") == "allow")
    print("放行来源:", dict(sources))
    human = sources.get("human", 0)
    token = sources.get("token", 0)
    if human + token:
        print(f"token_hit_ratio = {token}/{human + token} = {token / (human + token):.2%}"
              f"（需要人工判定的动作里靠令牌复用免问的比例）")
    else:
        print("token_hit_ratio = 无人工/令牌样本（旧日志或缺字段）")

    # 待确认队列水位：deferred 模式下动作排队而非阻塞，积压量是"无人值守会不会
    # 卡死"的直接指标。事件口径见 pending_*；未启用 deferred 时恒为 0。
    pending_kinds = collections.Counter(str(r.get("event")) for r in token_rows)
    enq = pending_kinds.get("pending_enqueued", 0)
    done = sum(pending_kinds.get(k, 0) for k in
               ("pending_approved", "pending_rejected", "pending_expired",
                "pending_dropped"))
    print(f"pending_backlog = {enq} - {done} = {enq - done}"
          f"（排队 {enq} / 已清 {done}）")
    print("\n阻塞项原因：")
    for r in rows:
        if r.get("result") == "blocked":
            print(f"  [{r['risk']}] {r['action_type']:<14} "
                  f"{r['target'][:48]:<48} {r['reason'][:34]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
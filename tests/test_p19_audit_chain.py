"""P19 测试：审计哈希链 + 独立见证 + 事实回填。

与 P16/P17/P18 的分工：那三批保证"决策与留痕正确"，这批保证"留痕本身改不动、
以及在说谎时能被看出来"。

覆盖三条：

1. **链**：改一行 / 删中间行 / 重排 / 跳号都能检出；老文件（无链字段）不误判；
   进程重启后能接着写而不产生假断裂。
2. **见证**：审计被整体重写成另一条自洽链、或被截断时，链校验会放过，见证拦住。
3. **事实回填**：执行器报成功但现场没变（假成功）会被记为 ``mismatch``，且不计
   成功数；无法观测的动作类型不硬造结论。
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from ai_action_guard.audit import AuditLogger
from ai_action_guard.audit_chain import (
    GENESIS_HASH,
    canonical_json,
    chain_record,
    compute_hash,
    tail_of,
    verify_chain,
)
from ai_action_guard.audit_witness import (
    AuditWitness,
    FileWitnessSink,
    WitnessSink,
)
from ai_action_guard.confirm import CallbackConfirmHandler, ConfirmGate
from ai_action_guard.guard import Guard
from ai_action_guard.models import Action, ActionType, RiskLevel

ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------- 夹具

class MemorySink(WitnessSink):
    """内存落点：用于断言见证策略，不碰文件系统。"""

    def __init__(self):
        self.entries = []
        self.fail = False

    def append(self, entry):
        if self.fail:
            raise OSError("sink down")
        self.entries.append(entry)
        return True

    def read_all(self):
        return list(self.entries)


def auto_gate(approve: bool = True):
    return ConfirmGate(CallbackConfirmHandler(lambda desc, strict=False: approve))


def write_lines(path, n: int, chain: bool = True, tag: str = "", **kw):
    log = AuditLogger(str(path), chain=chain, **kw)
    for i in range(n):
        log.log({"agent": "t", "action_type": "read", "target": f"f{i}{tag}",
                 "risk": "low", "decision": "allow", "result": "ok"})
    return log


def load(path):
    return [json.loads(ln) for ln in Path(path).read_text(encoding="utf-8").splitlines()
            if ln.strip()]


# ---------------------------------------------------------------- 链：基础

def test_canonical_json_is_key_order_independent():
    a = {"b": 1, "a": 2, "paths": ["x"]}
    b = {"a": 2, "paths": ["x"], "b": 1}
    assert canonical_json(a) == canonical_json(b)
    # 链字段不参与正文哈希，否则会自指
    assert canonical_json({"a": 1, "seq": 7, "prev_hash": "p", "hash": "h"}) == \
        canonical_json({"a": 1})


def test_first_record_links_to_genesis(tmp_path):
    path = tmp_path / "a.jsonl"
    write_lines(path, 1)
    rec = load(path)[0]
    assert rec["seq"] == 1
    assert rec["prev_hash"] == GENESIS_HASH
    assert rec["hash"] == compute_hash(1, GENESIS_HASH, rec)
    assert len(rec["hash"]) == 64


def test_clean_chain_verifies(tmp_path):
    path = tmp_path / "a.jsonl"
    write_lines(path, 5)
    rep = verify_chain(load(path))
    assert rep.ok and rep.chained_count == 5 and rep.legacy_count == 0
    assert rep.first_bad_seq == -1
    assert rep.head_hash == load(path)[-1]["hash"]


def test_tamper_one_line_detected(tmp_path):
    path = tmp_path / "a.jsonl"
    write_lines(path, 4)
    rows = load(path)
    rows[1]["target"] = "改过的目标"  # hash 不再匹配
    Path(path).write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n",
                          encoding="utf-8")
    rep = verify_chain(load(path))
    assert not rep.ok
    assert rep.first_bad_seq == 2
    assert "hash 不匹配" in rep.reason


def test_delete_middle_line_detected(tmp_path):
    path = tmp_path / "a.jsonl"
    write_lines(path, 5)
    rows = load(path)
    del rows[2]
    Path(path).write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    rep = verify_chain(load(path))
    assert not rep.ok
    assert rep.first_bad_seq == 4  # 删了 seq=3，4 出现时期望 3
    assert "seq 断裂" in rep.reason


def test_reorder_lines_detected(tmp_path):
    path = tmp_path / "a.jsonl"
    write_lines(path, 4)
    rows = load(path)
    rows[1], rows[2] = rows[2], rows[1]
    Path(path).write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    rep = verify_chain(load(path))
    assert not rep.ok


def test_legacy_records_are_not_violations(tmp_path):
    path = tmp_path / "a.jsonl"
    write_lines(path, 2, chain=False)          # 加固前的老记录
    write_lines(path, 3, chain=True)           # 之后开始建链
    rows = load(path)
    assert "seq" not in rows[0]
    rep = verify_chain(rows)
    assert rep.ok
    assert rep.legacy_count == 2 and rep.chained_count == 3


def test_inserted_chainless_line_inside_chain_detected(tmp_path):
    path = tmp_path / "a.jsonl"
    write_lines(path, 3)
    rows = load(path)
    rows.insert(1, {"agent": "t", "target": "夹带的一条"})
    Path(path).write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    rep = verify_chain(load(path))
    assert not rep.ok
    assert "无链字段" in rep.reason


def test_restart_continues_chain(tmp_path):
    path = tmp_path / "a.jsonl"
    write_lines(path, 3)
    log2 = AuditLogger(str(path), chain=True)   # 等价于进程重启
    log2.log({"agent": "t", "action_type": "read", "target": "after-restart"})
    rows = load(path)
    assert [r["seq"] for r in rows] == [1, 2, 3, 4]
    assert verify_chain(rows).ok


def test_tail_of_on_missing_and_empty(tmp_path):
    assert tail_of(str(tmp_path / "nope.jsonl")) == (0, GENESIS_HASH, False)
    empty = tmp_path / "e.jsonl"
    empty.write_text("", encoding="utf-8")
    assert tail_of(str(empty)) == (0, GENESIS_HASH, False)


def test_tail_of_flags_corrupt_tail(tmp_path):
    path = tmp_path / "a.jsonl"
    path.write_text('{"agent":"t"}\n{broken\n', encoding="utf-8")
    seq, h, legacy = tail_of(str(path))
    assert (seq, h, legacy) == (0, GENESIS_HASH, True)


def test_chain_record_does_not_mutate_input():
    rec = {"a": 1}
    out = chain_record(rec, 1, GENESIS_HASH)
    assert "hash" not in rec and out["seq"] == 1


# ---------------------------------------------------------------- 见证

def test_witness_every_n(tmp_path):
    sink = MemorySink()
    path = tmp_path / "a.jsonl"
    write_lines(path, 6, witness=AuditWitness(sink, every=2))
    assert [e["seq"] for e in sink.entries] == [2, 4, 6]
    assert AuditWitness(sink).verify(load(path)).ok


def test_witness_high_risk_every_record(tmp_path):
    sink = MemorySink()
    log = AuditLogger(str(tmp_path / "a.jsonl"), chain=True,
                      witness=AuditWitness(sink, every=100))
    log.log({"risk": "high", "target": "h1"})
    log.log({"risk": "low", "target": "l1"})
    log.log({"risk": "high", "target": "h2"})
    assert [e["seq"] for e in sink.entries] == [1, 3]


def test_witness_detects_full_file_rewrite(tmp_path):
    """整文件被替换成另一条自洽链：链校验会放过，见证必须拦住。"""
    path = tmp_path / "a.jsonl"
    wpath = tmp_path / "a.witness"
    write_lines(path, 4, witness=AuditWitness(FileWitnessSink(str(wpath)), every=2))

    # 攻击者删掉整个文件，重写一条同样长度、内部自洽的新链
    Path(path).write_text("", encoding="utf-8")
    write_lines(path, 4, tag="-rewritten")

    rows = load(path)
    assert verify_chain(rows).ok                       # 内部自洽，链看不出来
    rep = AuditWitness(FileWitnessSink(str(wpath))).verify(rows)
    assert not rep.ok
    assert rep.mismatched == 2
    assert "整文件重写" in rep.reason


def test_witness_detects_truncation(tmp_path):
    path = tmp_path / "a.jsonl"
    wpath = tmp_path / "a.witness"
    write_lines(path, 6, witness=AuditWitness(FileWitnessSink(str(wpath)), every=2))
    rows = load(path)
    Path(path).write_text("\n".join(json.dumps(r) for r in rows[:4]) + "\n",
                          encoding="utf-8")
    rep = AuditWitness(FileWitnessSink(str(wpath))).verify(load(path))
    assert not rep.ok
    assert rep.missing == 1        # seq=6 的见证条目找不到
    assert rep.max_witness_seq == 6 and rep.head_seq == 4


def test_witness_empty_is_skip_not_fail(tmp_path):
    path = tmp_path / "a.jsonl"
    write_lines(path, 3)
    rep = AuditWitness(FileWitnessSink(str(tmp_path / "none.witness"))).verify(load(path))
    assert rep.ok and rep.entries == 0


def test_witness_failure_never_breaks_logging(tmp_path):
    sink = MemorySink()
    sink.fail = True
    log = AuditLogger(str(tmp_path / "a.jsonl"), chain=True,
                      witness=AuditWitness(sink, every=1))
    rec = log.log({"target": "x"})       # 见证抛异常也不得影响审计落盘
    assert rec["seq"] == 1
    assert len(load(tmp_path / "a.jsonl")) == 1


# ---------------------------------------------------------------- 事实回填

def make_guard(tmp_path, audit=None, approve=True, **kw):
    return Guard(agent="t", confirm_gate=auto_gate(approve), audit_log=audit,
                 **kw)


def delete_action(tmp_path, name="d.txt"):
    p = tmp_path / name
    p.write_text("x", encoding="utf-8")
    return Action(agent="t", type=ActionType.FILE_DELETE, paths=[str(p)],
                  metadata={"risk_hint": RiskLevel.MEDIUM})


def test_fake_delete_is_flagged_as_mismatch(tmp_path):
    """执行器说成功、文件其实还在：记 mismatch，且不计入熔断成功数。"""
    audit = str(tmp_path / "audit.jsonl")
    g = make_guard(tmp_path, audit=audit, verify_delete=False, audit_chain=True)
    res = g.execute(delete_action(tmp_path), executor=lambda a: None)

    assert res.executed
    rec = load(audit)[-1]
    assert rec["result"] == "ok"
    assert rec["intent"]["path_count"] == 1
    assert rec["observed"]["paths_present"] == 1
    assert "仍存在" in rec["mismatch"]
    assert "事实回填不一致" in res.reason


def test_real_delete_has_no_mismatch(tmp_path):
    audit = str(tmp_path / "audit.jsonl")
    g = make_guard(tmp_path, audit=audit, audit_chain=True)
    act = delete_action(tmp_path)

    def _do(a):
        # 本机 pathlib.Path.unlink 被环境层删除 hook 拦下（返回成功但文件仍在），
        # 与既有 P13 用例一致改用 os.remove
        os.remove(a.paths[0])
        return None

    res = g.execute(act, executor=_do)
    assert res.executed
    rec = load(audit)[-1]
    assert rec["result"] == "ok"
    assert rec["observed"]["paths_present"] == 0
    assert "mismatch" not in rec


def test_fake_create_is_flagged(tmp_path):
    audit = str(tmp_path / "audit.jsonl")
    g = make_guard(tmp_path, audit=audit)
    target = tmp_path / "new.txt"
    act = Action(agent="t", type=ActionType.CREATE, paths=[str(target)],
                 metadata={"risk_hint": RiskLevel.LOW})
    g.execute(act, executor=lambda a: None)   # 什么都没创建
    rec = load(audit)[-1]
    assert "全部不存在" in rec.get("mismatch", "")


def test_unobservable_type_gets_no_intent(tmp_path):
    audit = str(tmp_path / "audit.jsonl")
    g = make_guard(tmp_path, audit=audit)
    act = Action(agent="t", type=ActionType.SHELL, command="echo hi",
                 metadata={"risk_hint": RiskLevel.LOW})
    g.execute(act, executor=lambda a: "hi")
    rec = load(audit)[-1]
    assert "intent" not in rec and "observed" not in rec and "mismatch" not in rec


def test_remote_path_space_is_not_probed(tmp_path):
    audit = str(tmp_path / "audit.jsonl")
    g = make_guard(tmp_path, audit=audit)
    act = delete_action(tmp_path)
    act.metadata["path_space"] = "remote"
    g.execute(act, executor=lambda a: None)
    rec = load(audit)[-1]
    assert "observed" not in rec


def test_wildcard_path_is_not_probed(tmp_path):
    audit = str(tmp_path / "audit.jsonl")
    g = make_guard(tmp_path, audit=audit)
    act = Action(agent="t", type=ActionType.FILE_DELETE,
                 paths=[str(tmp_path / "*.txt")],
                 metadata={"risk_hint": RiskLevel.LOW})
    g.execute(act, executor=lambda a: None)
    rec = load(audit)[-1]
    assert "intent" not in rec


def test_default_off_keeps_record_shape(tmp_path):
    """链与见证默认关闭：不加 seq/hash；事实回填仍生效（它是审计证据，不受开关控制）。"""
    audit = str(tmp_path / "audit.jsonl")
    g = make_guard(tmp_path, audit=audit)
    act = delete_action(tmp_path)

    def _do(a):
        os.remove(a.paths[0])

    g.execute(act, executor=_do)
    rec = load(audit)[-1]
    assert "seq" not in rec and "hash" not in rec
    assert rec["observed"]["paths_present"] == 0


def test_guard_chain_and_witness_wiring(tmp_path):
    audit = str(tmp_path / "audit.jsonl")
    g = Guard(agent="t", confirm_gate=auto_gate(), audit_log=audit,
              audit_chain=True, audit_witness=True, witness_every=1)
    for i in range(3):
        g.execute(Action(agent="t", type=ActionType.CREATE,
                         paths=[str(tmp_path / f"c{i}.txt")],
                         metadata={"risk_hint": RiskLevel.LOW}),
                  executor=lambda a: Path(a.paths[0]).write_text("x", encoding="utf-8"))
    rows = load(audit)
    assert [r["seq"] for r in rows] == [1, 2, 3]
    assert verify_chain(rows).ok
    wrep = AuditWitness(FileWitnessSink(audit + ".witness")).verify(rows)
    assert wrep.ok and wrep.entries == 3


# ---------------------------------------------------------------- CLI

def test_cli_passes_on_clean_file(tmp_path):
    path = tmp_path / "a.jsonl"
    write_lines(path, 4, witness=AuditWitness(FileWitnessSink(str(path) + ".witness"),
                                              every=2))
    proc = subprocess.run([sys.executable, "scripts/verify_audit.py", str(path)],
                          cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8",
                          errors="replace")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "[链] PASS" in proc.stdout


def test_cli_fails_on_tampered_file(tmp_path):
    path = tmp_path / "a.jsonl"
    write_lines(path, 4)
    rows = load(path)
    rows[0]["target"] = "tampered"
    Path(path).write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, "scripts/verify_audit.py", str(path)],
                          cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8",
                          errors="replace")
    assert proc.returncode == 1
    assert "[链] FAIL" in proc.stdout


def test_cli_missing_file(tmp_path):
    proc = subprocess.run([sys.executable, "scripts/verify_audit.py",
                           str(tmp_path / "nope.jsonl")],
                          cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8",
                          errors="replace")
    assert proc.returncode == 2
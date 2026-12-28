"""P13：删除链路（FILE_DELETE）补测——回收站副本策略 + 外部工具失败不再被记 ok。

P1 真实 MCP 实盘缺删除工具，``FILE_DELETE`` 链路一直没跑过。补测（自建真实
MCP stdio server，见 ``reports/p1_delete_live.md``）暴露两处接入层缺口：

1. Guard 对删除默认 ``recycle()`` 是 **move**：先把目标移进回收站，随后真正
   承担删除的 MCP ``delete_file`` 拿不到目标、必然返回 isError——真实删除
   工具一次也没跑通，远程/容器路径空间下更只剩执行器真删、行为不一致。
   修法：``delete_strategy="copy_backup"`` 时只留副本，真删归执行器；
   ``mcp_map.action_for()`` 对删除语义默认打上该标记。
2. ``execute()`` 丢掉执行器返回值，MCP 风格的 ``isError`` 一律记 ``ok``，
   真实失败被抹平。修法：dict 且 ``isError`` 为真时按执行失败入审计。

本文件锁这两条，以及删除的既有安全边界（默认 move 语义不变）。
"""
from __future__ import annotations

import json
import os

import pytest

from ai_action_guard.backup import BackupManager
from ai_action_guard.confirm import ConfirmGate
from ai_action_guard.guard import Guard
from ai_action_guard.mcp_map import action_for
from ai_action_guard.models import Action, ActionType


def _guard(tmp_path, audit=None):
    return Guard(
        backup_dir=str(tmp_path / "backups"),
        confirm_gate=ConfirmGate(lambda desc: True),
        audit_log=audit,
    )


# ---------------------------------------------------------------------------
# 1. BackupManager.recycle 的 copy_only 分支
# ---------------------------------------------------------------------------

def test_recycle_copy_only_keeps_original_file(tmp_path):
    """copy_only：副本留下，原文件保留（删除交给执行器）。"""
    bm = BackupManager(str(tmp_path / "bk"))
    target = tmp_path / "a.txt"
    target.write_text("hello A", encoding="utf-8")

    copy = bm.recycle(str(target), copy_only=True)

    assert copy and os.path.exists(copy)
    assert target.exists(), "copy_only 不得把原文件移走"
    assert open(copy, encoding="utf-8").read() == "hello A"
    assert "recycle" in copy


def test_recycle_copy_only_keeps_original_dir(tmp_path):
    """目录也要走 copytree，且内容完整。"""
    bm = BackupManager(str(tmp_path / "bk"))
    src = tmp_path / "d"
    src.mkdir()
    (src / "inner.txt").write_text("inner", encoding="utf-8")

    copy = bm.recycle(str(src), copy_only=True)

    assert copy and os.path.isdir(copy)
    assert src.is_dir()
    assert (os.path.join(copy, "inner.txt")) and open(
        os.path.join(copy, "inner.txt"), encoding="utf-8").read() == "inner"


def test_recycle_copy_only_missing_returns_none(tmp_path):
    assert BackupManager(str(tmp_path / "bk")).recycle(
        str(tmp_path / "nope.txt"), copy_only=True) is None


def test_recycle_default_is_still_move(tmp_path):
    """默认语义必须还是 move：Guard 自己完成删除，不依赖外部工具真删。"""
    bm = BackupManager(str(tmp_path / "bk"))
    target = tmp_path / "m.txt"
    target.write_text("x", encoding="utf-8")

    moved = bm.recycle(str(target))

    assert moved and not target.exists()


# ---------------------------------------------------------------------------
# 2. Guard 按 delete_strategy 选备份策略
# ---------------------------------------------------------------------------

def test_guard_delete_copy_backup_lets_executor_delete(tmp_path):
    """copy_backup：Guard 只留副本，执行器能拿到目标并真删。"""
    target = tmp_path / "del.txt"
    target.write_text("delete me", encoding="utf-8")
    seen = {}

    def executor(action):
        p = action.paths[0]
        seen["existed_at_exec"] = os.path.exists(p)
        os.remove(p)
        return {"isError": False, "content": f"deleted: {p}"}

    action = Action(type=ActionType.FILE_DELETE, paths=[str(target)],
                    metadata={"delete_strategy": "copy_backup"})
    result = _guard(tmp_path).execute(action, executor=executor)

    assert seen["existed_at_exec"] is True, "真删时必须目标仍在，否则执行器必然 isError"
    assert result.executed is True
    assert not target.exists()
    assert len(result.backups) == 1
    assert open(result.backups[0], encoding="utf-8").read() == "delete me"


def test_guard_delete_default_move_hides_target_from_executor(tmp_path):
    """默认 move 语义保持不变：执行器拿到动作时目标已被移入回收站。"""
    target = tmp_path / "mv.txt"
    target.write_text("move me", encoding="utf-8")
    seen = {}

    def executor(action):
        seen["existed_at_exec"] = os.path.exists(action.paths[0])

    result = _guard(tmp_path).execute(
        Action(type=ActionType.FILE_DELETE, paths=[str(target)]), executor=executor)

    assert result.executed is True
    assert seen["existed_at_exec"] is False
    assert not target.exists()
    assert len(result.backups) == 1


def test_guard_executor_is_error_becomes_failure(tmp_path):
    """执行器返回 isError 必须落成执行失败，不能再记 ok。"""
    audit = tmp_path / "audit.jsonl"
    target = tmp_path / "x.txt"
    target.write_text("x", encoding="utf-8")

    result = _guard(tmp_path, audit=str(audit)).execute(
        Action(type=ActionType.FILE_DELETE, paths=[str(target)],
               metadata={"delete_strategy": "copy_backup"}),
        executor=lambda a: {"isError": True, "content": "不存在: x.txt"})

    assert result.executed is False
    assert "isError" in result.reason
    lines = [json.loads(l) for l in audit.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert lines[-1]["result"] == "fail"


def test_guard_executor_ok_dict_still_success(tmp_path):
    """MCP 风格的正常返回（isError=False）不能被误判为失败。

    注意执行器必须真删：本用例原本让执行器什么都不删却返回 ok，正好是
    "假删除"样本，P1 补测后会被删除后校验判 fail（见第 4 节）。这里改成真删，
    保留"正常 dict 返回不算失败"的原意。
    """
    target = tmp_path / "y.txt"
    target.write_text("y", encoding="utf-8")

    def executor(a):
        os.remove(target)
        return {"isError": False, "content": "ok"}

    result = _guard(tmp_path).execute(
        Action(type=ActionType.FILE_DELETE, paths=[str(target)],
               metadata={"delete_strategy": "copy_backup"}),
        executor=executor)

    assert result.executed is True


def test_guard_executor_none_return_is_success(tmp_path):
    """既有接入里执行器不返回值，语义不变（仍算成功）。"""
    target = tmp_path / "z.txt"
    target.write_text("z", encoding="utf-8")

    result = _guard(tmp_path).execute(
        Action(type=ActionType.FILE_DELETE, paths=[str(target)]),
        executor=lambda a: None)

    assert result.executed is True


# ---------------------------------------------------------------------------
# 3. 接入层：action_for 对删除语义默认 copy_backup
# ---------------------------------------------------------------------------

def test_action_for_delete_sets_copy_backup_strategy():
    action = action_for("delete_file", {"path": "/tmp/a.txt"}, strict=True)

    assert action.type is ActionType.FILE_DELETE
    assert (action.metadata or {}).get("delete_strategy") == "copy_backup"


def test_action_for_non_delete_has_no_delete_strategy():
    action = action_for("list_directory", {"path": "/tmp"}, strict=True)

    assert "delete_strategy" not in (action.metadata or {})


def test_delete_still_high_risk_and_blocked_outside_roots(tmp_path):
    """删除的既有边界不因备份策略改动而放宽：越界仍拒、仍需确认。"""
    g = Guard(allowed_roots=[str(tmp_path / "box")],
              backup_dir=str(tmp_path / "backups"),
              confirm_gate=ConfirmGate(lambda desc: True))
    outside = tmp_path / "outside.txt"
    outside.write_text("x", encoding="utf-8")

    d = g.evaluate(Action(type=ActionType.FILE_DELETE, paths=[str(outside)]))
    assert d.risk.value == "high"
    assert d.decision.value == "deny"

    inside = tmp_path / "box" / "in.txt"
    inside.parent.mkdir(exist_ok=True)
    inside.write_text("x", encoding="utf-8")
    d2 = g.evaluate(Action(type=ActionType.FILE_DELETE, paths=[str(inside)]))
    assert d2.risk.value == "high"
    assert d2.decision.value == "confirm"


@pytest.mark.parametrize("strategy", ["copy_backup", "move"])
def test_delete_without_backup_dir_still_executes(tmp_path, strategy):
    """没有备份目录时两种策略都不得阻断执行（只少了回滚材料）。"""
    target = tmp_path / f"{strategy}.txt"
    target.write_text("x", encoding="utf-8")
    g = Guard(confirm_gate=ConfirmGate(lambda desc: True))

    result = g.execute(
        Action(type=ActionType.FILE_DELETE, paths=[str(target)],
               metadata={"delete_strategy": strategy}),
        executor=lambda a: os.remove(a.paths[0]) if os.path.exists(a.paths[0]) else None)

    assert result.executed is True
    assert result.backups == []
    assert not target.exists()

# ---------------------------------------------------------------------------
# 4. 删除后校验：执行器"假删除"（返回 ok 但目标仍在）必须落成 fail
# ---------------------------------------------------------------------------

def _guard_v(tmp_path, **kw):
    """带审计日志的 Guard，便于断言 delete_verify 字段。"""
    kw.setdefault("audit_log", str(tmp_path / "audit_v.jsonl"))
    return Guard(
        backup_dir=str(tmp_path / "backups"),
        confirm_gate=ConfirmGate(lambda desc: True),
        **kw
    )


def _copy_backup_action(tmp_path, name="victim.txt"):
    """copy_backup 语义：删掉由执行器完成，Guard 只留副本——校验才有判别力。"""
    p = tmp_path / name
    p.write_text("payload", encoding="utf-8")
    return Action(type=ActionType.FILE_DELETE, paths=[str(p)],
                  metadata={"delete_strategy": "copy_backup"}), p


def test_fake_delete_detected_as_fail(tmp_path):
    """执行器返回 ok 但目标还在 → 必须判 fail，不允许记 ok。"""
    action, p = _copy_backup_action(tmp_path)
    result = _guard_v(tmp_path).execute(action, executor=lambda a: {"ok": True})

    assert result.executed is False
    assert "删除校验失败" in (result.reason or "")
    assert p.exists(), "校验只做判定，不得替执行器删文件"
    assert result.audit_record["result"] == "fail"
    assert result.audit_record["delete_verify"] == "still_exists"


def test_real_delete_passes_and_audits_verdict(tmp_path):
    """真删 → ok，且审计留下 delete_verify=passed 证据。"""
    action, p = _copy_backup_action(tmp_path)

    def executor(a):
        os.remove(p)
        return {"isError": False}

    result = _guard_v(tmp_path).execute(action, executor=executor)

    assert result.executed is True
    assert not p.exists()
    assert result.audit_record["result"] == "ok"
    assert result.audit_record["delete_verify"] == "passed"


def test_verify_delete_can_be_disabled(tmp_path):
    """verify_delete=False 保持旧行为：假删除仍记 ok。"""
    action, p = _copy_backup_action(tmp_path)
    result = _guard_v(tmp_path, verify_delete=False).execute(
        action, executor=lambda a: {"ok": True})

    assert result.executed is True
    assert p.exists()
    assert "delete_verify" not in (result.audit_record or {})


def test_injected_verifier_overrides_local_check(tmp_path):
    """注入校验器优先：本机文件仍在，但校验器说已删 → passed。"""
    action, p = _copy_backup_action(tmp_path)
    result = _guard_v(tmp_path, delete_verifier=lambda a: True).execute(
        action, executor=lambda a: {"ok": True})

    assert result.executed is True
    assert result.audit_record["delete_verify"] == "passed"


def test_injected_verifier_reports_still_exists(tmp_path):
    """本机已删、但校验器（server 视角）说还在 → 判假删除。"""
    action, p = _copy_backup_action(tmp_path)

    def executor(a):
        os.remove(p)
        return {"isError": False}

    result = _guard_v(tmp_path, delete_verifier=lambda a: False).execute(
        action, executor=executor)

    assert result.executed is False
    assert "删除校验失败" in (result.reason or "")
    assert result.audit_record["delete_verify"] == "still_exists"


def test_verifier_none_means_skipped_not_fail(tmp_path):
    """校验器无法判断（None）→ skipped，不误杀。"""
    action, p = _copy_backup_action(tmp_path)
    result = _guard_v(tmp_path, delete_verifier=lambda a: None).execute(
        action, executor=lambda a: {"ok": True})

    assert result.executed is True
    assert result.audit_record["delete_verify"] == "skipped"


def test_verifier_exception_means_skipped(tmp_path):
    """校验器自身异常 → skipped，不能把校验故障算成删除失败。"""
    def boom(a):
        raise RuntimeError("network down")

    action, p = _copy_backup_action(tmp_path)
    result = _guard_v(tmp_path, delete_verifier=boom).execute(
        action, executor=lambda a: {"ok": True})

    assert result.executed is True
    assert result.audit_record["delete_verify"] == "skipped"


def test_remote_path_space_skips_local_probe(tmp_path):
    """metadata 声明远程路径空间且无校验器 → 跳过本机探测。"""
    p = tmp_path / "remote_victim.txt"
    p.write_text("x", encoding="utf-8")
    action = Action(type=ActionType.FILE_DELETE, paths=[str(p)],
                    metadata={"delete_strategy": "copy_backup", "path_space": "remote"})
    result = _guard_v(tmp_path).execute(action, executor=lambda a: {"ok": True})

    assert result.executed is True, "远程路径不能被本机探测误杀"
    assert result.audit_record["delete_verify"] == "skipped"


def test_iserror_wins_over_verify(tmp_path):
    """isError 先抛 → 走原有失败链路，校验不覆盖。"""
    action, p = _copy_backup_action(tmp_path)
    result = _guard_v(tmp_path).execute(
        action, executor=lambda a: {"isError": True, "content": "denied"})

    assert result.executed is False
    assert "isError" in (result.reason or "")
    assert "delete_verify" not in (result.audit_record or {})


def test_non_delete_action_has_no_verify_field(tmp_path):
    """非删除动作不带 delete_verify 字段。"""
    p = tmp_path / "note.txt"
    action = Action(type=ActionType.CREATE, paths=[str(p)],
                    metadata={"risk_hint": "medium"})
    result = _guard_v(tmp_path, auto_allow_medium=True).execute(
        action, executor=lambda a: None)

    assert "delete_verify" not in (result.audit_record or {})

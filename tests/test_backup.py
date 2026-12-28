"""回滚备份测试：删除走回收站（备份目录）、覆盖前备份、可恢复。"""
import os

import pytest

from ai_action_guard.backup import BackupManager
from ai_action_guard.guard import Guard
from ai_action_guard.models import Action, ActionType


def test_backup_file_before_overwrite(tmp_path):
    target = tmp_path / "a.txt"
    target.write_text("old", encoding="utf-8")
    bm = BackupManager(str(tmp_path / "backups"))
    snap = bm.backup_file(str(target))
    assert snap and os.path.exists(snap)
    with open(snap, "r", encoding="utf-8") as f:
        assert f.read() == "old"
    # 覆盖
    target.write_text("new", encoding="utf-8")
    assert bm.restore(snap, str(target))
    with open(target, "r", encoding="utf-8") as f:
        assert f.read() == "old"


def test_backup_file_missing_returns_none(tmp_path):
    bm = BackupManager(str(tmp_path / "backups"))
    assert bm.backup_file(str(tmp_path / "none.txt")) is None


def test_recycle_moves_not_deletes(tmp_path):
    target = tmp_path / "del.txt"
    target.write_text("data", encoding="utf-8")
    bm = BackupManager(str(tmp_path / "backups"))
    recycled = bm.recycle(str(target))
    assert recycled and os.path.exists(recycled)
    assert not os.path.exists(str(target))  # 原位置已移除
    assert bm.restore(recycled, str(target))
    assert os.path.exists(str(target))


def test_recycle_missing_returns_none(tmp_path):
    bm = BackupManager(str(tmp_path / "backups"))
    assert bm.recycle(str(tmp_path / "none.txt")) is None


def test_recycle_relative_path_under_cwd_drift(tmp_path, monkeypatch):
    """相对路径在 cwd 漂移后仍必须进回收站，不得静默跳过。"""
    work = tmp_path / "work"
    work.mkdir()
    target = work / "note.txt"
    target.write_text("data", encoding="utf-8")
    bm = BackupManager(str(tmp_path / "backups"))
    monkeypatch.chdir(work)
    recycled = bm.recycle("note.txt")
    assert recycled and os.path.exists(recycled)
    assert not target.exists()


def test_backup_file_relative_path_under_cwd_drift(tmp_path, monkeypatch):
    """覆盖前备份对相对路径同样生效。"""
    work = tmp_path / "work"
    work.mkdir()
    target = work / "a.txt"
    target.write_text("old", encoding="utf-8")
    bm = BackupManager(str(tmp_path / "backups"))
    monkeypatch.chdir(work)
    snap = bm.backup_file("a.txt")
    assert snap and os.path.exists(snap)


def test_guard_pins_absolute_paths_before_backup(tmp_path, monkeypatch):
    """Guard.execute 先把相对路径固定为绝对路径，备份与执行用同一路径。"""
    work = tmp_path / "work"
    work.mkdir()
    target = work / "del.txt"
    target.write_text("data", encoding="utf-8")
    seen = {}

    def executor(action):
        seen["paths"] = list(action.paths)

    from ai_action_guard.confirm import ConfirmGate

    g = Guard(backup_dir=str(tmp_path / "backups"),
              confirm_gate=ConfirmGate(lambda desc: True))
    action = Action(type=ActionType.FILE_DELETE, paths=["del.txt"], force=True)
    monkeypatch.chdir(work)
    result = g.execute(action, executor=executor)
    assert seen["paths"] and os.path.isabs(seen["paths"][0])
    assert result.backups, "相对路径删除必须留下回收站副本"


def test_guard_execute_delete_recycles_file(tmp_path):
    target = tmp_path / "del.txt"
    target.write_text("data", encoding="utf-8")
    backup_dir = tmp_path / "backups"
    from ai_action_guard.confirm import ConfirmGate

    # 删除是 HIGH，无人工确认 → 拒绝不执行。
    # 用极短超时的确认门禁模拟"无人应答"：默认 30s 超时会让这条单测白等 30 秒
    # （P9 体检时 --durations 抓到，占全量回归用时的大头），语义不变。
    g = Guard(backup_dir=str(backup_dir), confirm_gate=ConfirmGate(timeout=0.05))
    result = g.execute(Action(type=ActionType.FILE_DELETE, paths=[str(target)]),
                       executor=lambda a: None)
    assert result.decision.value == "deny"
    assert os.path.exists(str(target))  # 未被执行
    # 批准后执行 → 文件移入回收站目录
    g2 = Guard(backup_dir=str(backup_dir),
               confirm_gate=ConfirmGate(lambda desc: True))
    result2 = g2.execute(Action(type=ActionType.FILE_DELETE, paths=[str(target)]),
                         executor=lambda a: None)
    assert result2.executed
    assert not os.path.exists(str(target))
    assert len(result2.backups) == 1
    assert os.path.exists(result2.backups[0])
    assert "recycle" in result2.backups[0]


def test_guard_execute_overwrite_backs_up_first(tmp_path):
    target = tmp_path / "a.txt"
    target.write_text("old", encoding="utf-8")
    backup_dir = tmp_path / "backups"
    from ai_action_guard.confirm import ConfirmGate
    g = Guard(backup_dir=str(backup_dir),
              confirm_gate=ConfirmGate(lambda desc: True))
    result = g.execute(Action(type=ActionType.FILE_OVERWRITE, paths=[str(target)]),
                       executor=lambda a: target.write_text("new", encoding="utf-8"))
    assert result.executed
    assert len(result.backups) == 1
    with open(result.backups[0], "r", encoding="utf-8") as f:
        assert f.read() == "old"
    with open(str(target), "r", encoding="utf-8") as f:
        assert f.read() == "new"

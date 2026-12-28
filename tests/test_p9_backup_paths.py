"""P9：备份 / 回收 / 快照的冲突与降级路径单测。

为什么补这些
------------
P8 收口时 backup.py 覆盖率 88%，缺口不是"平台测不了"，而是"没测到"，
且全部落在真会动文件的链路上：

1. `_unique_name` 的去重循环（第 43-45 行）——同一秒内两次备份/回收会撞名。
   这里若失效，后一份会覆盖前一份，回滚材料静默丢失，事后无从恢复。
2. `_run` 遇到不存在的可执行文件返回 None（第 121-122 行）——采集命令缺失时
   快照还能不能落盘，取决于调用方是否处理 None。
3. 非 Windows 平台各 `snapshot_*` 的降级说明（第 136-224 行）——降级也要留痕，
   否则"没采集"和"采集失败"在台账里长得一样。
4. `restore` 的失败分支与目录副本分支（第 254、258 行）、`list_recycle`（第 264 行）
   ——恢复与回收站列表是删除动作的兜底，不能只有 happy path。

本文件不执行任何真实系统采集命令：非 Windows 分支用 os 代理触发，
`restore` / `_run` 只在本进程内建临时文件。
"""
from __future__ import annotations

import json
import os

import pytest

from ai_action_guard import backup as backup_mod
from ai_action_guard.backup import BackupManager

FROZEN_STAMP = "20260101_120000"


@pytest.fixture
def bm(tmp_path):
    return BackupManager(str(tmp_path / "bk"))


@pytest.fixture
def frozen_stamp(monkeypatch):
    """冻结时间戳，制造"同一秒内多次备份"这一真实会发生的撞名场景。"""
    monkeypatch.setattr(BackupManager, "_stamp", staticmethod(lambda: FROZEN_STAMP))
    return FROZEN_STAMP


class _PosixOs:
    """把 os.name 伪装成 posix，其余属性全部转发真实 os（不影响全局与 tmp_path）。"""

    name = "posix"

    def __getattr__(self, item):
        return getattr(os, item)


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


# ---------------------------------------------------------------- 撞名去重


class TestUniqueNameCollision:
    def test_same_second_backups_do_not_overwrite(self, bm, tmp_path, frozen_stamp):
        """同秒两次备份必须落成两份，"后一份盖掉前一份"等于回滚材料丢失。"""
        src = _write(tmp_path / "a.txt", "v1")
        first = bm.backup_file(str(src))
        src.write_text("v2", encoding="utf-8")
        second = bm.backup_file(str(src))

        assert first and second and first != second
        assert os.path.basename(first) == f"{FROZEN_STAMP}__a.txt"
        assert os.path.basename(second) == f"{FROZEN_STAMP}__a_1.txt"
        with open(first, encoding="utf-8") as f:
            assert f.read() == "v1"
        with open(second, encoding="utf-8") as f:
            assert f.read() == "v2"

    def test_third_collision_increments_again(self, bm, tmp_path, frozen_stamp):
        src = _write(tmp_path / "b.log", "1")
        names = []
        for i in range(3):
            src.write_text(str(i), encoding="utf-8")
            names.append(os.path.basename(bm.backup_file(str(src))))
        assert names == [f"{FROZEN_STAMP}__b.log", f"{FROZEN_STAMP}__b_1.log",
                         f"{FROZEN_STAMP}__b_2.log"]

    def test_same_second_recycle_keeps_both_copies(self, bm, tmp_path, frozen_stamp):
        """回收站撞名同样不能互相覆盖：两份都要能从 list_recycle 里找回。"""
        one = _write(tmp_path / "d1" / "note.txt", "one")
        two = _write(tmp_path / "d2" / "note.txt", "two")
        r1 = bm.recycle(str(one))
        r2 = bm.recycle(str(two))
        assert r1 != r2
        assert os.path.exists(one) is False and os.path.exists(two) is False
        assert sorted(os.path.basename(p) for p in (r1, r2)) == [
            f"{FROZEN_STAMP}__note.txt", f"{FROZEN_STAMP}__note_1.txt"]
        with open(r1, encoding="utf-8") as f:
            assert f.read() == "one"
        with open(r2, encoding="utf-8") as f:
            assert f.read() == "two"


# ---------------------------------------------------------------- _run 与空输入


class TestRunAndEmptyInput:
    def test_run_returns_none_for_missing_executable(self, bm):
        """采集命令不存在时必须返回 None，而不是抛 OSError 打断快照流程。"""
        assert bm._run(["__aag_no_such_command__"]) is None

    def test_backup_missing_file_returns_none(self, bm, tmp_path):
        assert bm.backup_file(str(tmp_path / "nope.txt")) is None

    def test_recycle_missing_file_returns_none(self, bm, tmp_path):
        assert bm.recycle(str(tmp_path / "nope.txt")) is None

    @pytest.mark.parametrize("method,arg", [("snapshot_registry", ""),
                                            ("snapshot_service", ""),
                                            ("snapshot_processes", []),
                                            ("snapshot_processes", None)])
    def test_empty_target_yields_nothing(self, bm, method, arg):
        assert getattr(bm, method)(arg) == []

    def test_snapshot_processes_drops_blank_entries(self, bm, monkeypatch):
        monkeypatch.setattr(backup_mod, "os", _PosixOs())
        arts = bm.snapshot_processes(["", "a.exe", ""])
        assert len(arts) == 1
        data = _load(arts[0])
        assert data["targets"] == ["a.exe"]


# ---------------------------------------------------------------- 非 Windows 降级


class TestNonWindowsDegrade:
    @pytest.fixture(autouse=True)
    def _posix(self, monkeypatch):
        monkeypatch.setattr(backup_mod, "os", _PosixOs())

    def test_registry_note_is_traceable(self, bm):
        arts = bm.snapshot_registry("HKLM\\Software\\Test", {"action": "del"})
        assert len(arts) == 1
        data = _load(arts[0])
        assert data["kind"] == "registry_unsupported"
        # P7 修复点：原 kind 必须留在 payload_kind，不能只剩文件名带 unsupported
        assert data["payload_kind"] == "registry"
        assert data["key"] == "HKLM\\Software\\Test"
        assert data["action"] == "del"
        # 降级路径不产出产物文件，因此不应出现（更不应假装有）artifact 字段
        assert "artifact" not in data
        assert "非 Windows" in data["note"]

    def test_service_note_is_traceable(self, bm):
        arts = bm.snapshot_service("Spooler")
        data = _load(arts[0])
        assert data["kind"] == "service_unsupported"
        assert data["service"] == "Spooler"
        assert "非 Windows" in data["note"]

    def test_process_note_is_traceable(self, bm):
        arts = bm.snapshot_processes(["notepad.exe"])
        data = _load(arts[0])
        assert data["kind"] == "process_unsupported"
        assert data["targets"] == ["notepad.exe"]
        assert "非 Windows" in data["note"]

    def test_security_note_is_traceable(self, bm):
        arts = bm.snapshot_security({"action": "net_user_add"})
        data = _load(arts[0])
        assert data["kind"] == "security_unsupported"
        assert data["action"] == "net_user_add"
        # 降级时不应留下任何假装采集成功的字段
        for key in ("net_user", "firewall", "defender"):
            assert key not in data
        assert "非 Windows" in data["note"]


# ---------------------------------------------------------------- restore / 回收站列表


class TestRestore:
    def test_restore_missing_backup_returns_false(self, bm, tmp_path):
        assert bm.restore(str(tmp_path / "ghost.bin"), str(tmp_path / "t" / "ghost.bin")) is False

    def test_restore_file_creates_parent_dir(self, bm, tmp_path):
        saved = _write(tmp_path / "save" / "x.txt", "restored")
        target = tmp_path / "deep" / "nested" / "x.txt"
        assert bm.restore(str(saved), str(target)) is True
        assert target.read_text(encoding="utf-8") == "restored"
        assert saved.exists(), "恢复是复制语义，备份副本本身不应被消耗"

    def test_restore_file_overwrites_existing(self, bm, tmp_path):
        saved = _write(tmp_path / "save" / "y.txt", "new")
        target = _write(tmp_path / "live" / "y.txt", "old")
        assert bm.restore(str(saved), str(target)) is True
        assert target.read_text(encoding="utf-8") == "new"

    def test_restore_directory_uses_copytree(self, bm, tmp_path):
        """目录副本走 copytree：整棵树都要回来，含子目录。"""
        saved_dir = tmp_path / "save" / "folder"
        _write(saved_dir / "inner" / "deep.txt", "deep")
        _write(saved_dir / "top.txt", "top")
        target = tmp_path / "live" / "folder"
        assert bm.restore(str(saved_dir), str(target)) is True
        assert (target / "top.txt").read_text(encoding="utf-8") == "top"
        assert (target / "inner" / "deep.txt").read_text(encoding="utf-8") == "deep"

    def test_restore_directory_over_existing_directory(self, bm, tmp_path):
        """目标已存在目录时仍走 copytree 合并分支，不覆盖无关文件。

        P9 回归：旧实现在这条路径上落到 shutil.copy2(目录) 直接抛 PermissionError。
        """
        saved_dir = tmp_path / "save" / "mix"
        _write(saved_dir / "a.txt", "from-backup")
        target = tmp_path / "live" / "mix"
        _write(target / "keep.txt", "keep-me")
        assert bm.restore(str(saved_dir), str(target)) is True
        assert (target / "a.txt").read_text(encoding="utf-8") == "from-backup"
        assert (target / "keep.txt").read_text(encoding="utf-8") == "keep-me"

    def test_restore_directory_onto_existing_file_refuses(self, bm, tmp_path):
        """目录备份遇到同名文件：不销毁原文件，返回 False 交人工。"""
        saved_dir = tmp_path / "save" / "conflict"
        _write(saved_dir / "a.txt", "from-backup")
        target = _write(tmp_path / "live" / "conflict", "user-data")
        assert bm.restore(str(saved_dir), str(target)) is False
        assert target.read_text(encoding="utf-8") == "user-data", "原文件不得被销毁"


class TestListRecycle:
    def test_empty_recycle(self, bm):
        assert bm.list_recycle() == []

    def test_lists_recycled_copies_sorted(self, bm, tmp_path):
        for name in ("c.txt", "a.txt", "b.txt"):
            bm.recycle(str(_write(tmp_path / "src" / name, name)))
        listed = bm.list_recycle()
        assert len(listed) == 3
        assert listed == sorted(listed)
        assert [os.path.basename(p) for p in listed] == [
            f"{bm._stamp()}__a.txt", f"{bm._stamp()}__b.txt", f"{bm._stamp()}__c.txt"]

    def test_snapshot_dir_is_separate_from_recycle(self, bm, tmp_path):
        """备份副本与回收站副本不能混在一起：前者是覆盖前留底，后者是删除物。"""
        _write(tmp_path / "src" / "s.txt", "s")
        snap = bm.backup_file(str(tmp_path / "src" / "s.txt"))
        assert os.path.dirname(snap) == bm.snapshots_dir
        assert bm.list_recycle() == []

"""P7 回归：注册表快照的 flaky 修复。

复现：全量并发跑测试时 `reg export` 偶发超时，或返回 0 但产物是 0 字节。旧实现
只要 returncode==0 且路径存在就记 kind="registry"，于是 artifact 指向一个空/不完整
的 .reg —— 审计上写着"有快照可回滚"，真回滚时才发现导不出来。

修复后"成功"的定义是：returncode==0 且产物存在且 size > 0，并且失败会重试一次。
本文件用假 proc 注入失败路径，不依赖真实 reg.exe 的时序。
"""
import json
import os
import subprocess

import pytest

from ai_action_guard.backup import BackupManager


def _proc(rc, out="", err=""):
    return subprocess.CompletedProcess(args=["reg"], returncode=rc,
                                       stdout=out, stderr=err)


def _note(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture
def bm(tmp_path):
    return BackupManager(str(tmp_path / "bk"))


def test_timeout_writes_failed_note(monkeypatch, bm):
    """超时（_run 返回 None）必须走 registry_failed，并留下可读原因。"""
    monkeypatch.setattr(BackupManager, "_run", lambda self, args, timeout=10: None)
    arts = bm.snapshot_registry(r"HKCU\Software")
    assert len(arts) == 1
    data = _note(arts[0])
    assert data["kind"] == "registry_failed"
    assert data["artifact"] is None
    assert data["returncode"] is None
    assert "人工记录" in data["restore_hint"]


def test_zero_byte_artifact_is_not_success(monkeypatch, bm):
    """returncode==0 但产物为空：旧实现误判成功，修复后必须判失败。"""
    def fake_run(self, args, timeout=10):
        open(args[-2], "w", encoding="utf-8").close()
        return _proc(0)

    monkeypatch.setattr(BackupManager, "_run", fake_run)
    arts = bm.snapshot_registry(r"HKCU\Software")
    assert len(arts) == 1
    data = _note(arts[0])
    assert data["kind"] == "registry_failed"
    assert data["artifact_size"] == 0


def test_retry_succeeds_on_second_attempt(monkeypatch, bm):
    """第一次失败后必须重试；第二次成功即算成功，且只跑两轮。"""
    calls = {"n": 0}

    def fake_run(self, args, timeout=10):
        calls["n"] += 1
        if calls["n"] == 1:
            return _proc(1, err="ERROR: timeout")
        with open(args[-2], "w", encoding="utf-8") as f:
            f.write("Windows Registry Editor Version 5.00\n")
        return _proc(0)

    monkeypatch.setattr(BackupManager, "_run", fake_run)
    arts = bm.snapshot_registry(r"HKCU\Software")
    assert calls["n"] == 2
    assert len(arts) == 2
    assert arts[0].endswith(".reg") and os.path.exists(arts[0])
    data = _note(arts[1])
    assert data["kind"] == "registry"
    assert data["artifact"] == arts[0]
    assert data["artifact_size"] > 0
    assert data["restore_hint"].startswith("reg import")


def test_export_timeout_is_30s(monkeypatch, bm):
    """超时值必须是 30s：并发下 reg.exe 起进程本身就慢，10s 会假超时。"""
    seen = {}

    def fake_run(self, args, timeout=10):
        seen["timeout"] = timeout
        return _proc(1)

    monkeypatch.setattr(BackupManager, "_run", fake_run)
    bm.snapshot_registry(r"HKCU\Software")
    assert seen["timeout"] == 30


@pytest.mark.skipif(os.name != "nt", reason="reg export 仅 Windows")
def test_real_reg_export_produces_nonempty_artifact(bm):
    """真机路径：导出的 .reg 必须非空，否则等于没快照。"""
    arts = bm.snapshot_registry(r"HKCU\Software")
    assert arts and arts[0].endswith(".reg")
    assert os.path.getsize(arts[0]) > 0
    assert _note(arts[1])["kind"] == "registry"

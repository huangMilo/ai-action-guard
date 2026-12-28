"""MCP 工具语义 → ActionType 映射层单测（P1 实盘缺陷的回归护栏）。

背景：真实 `@modelcontextprotocol/server-filesystem` 的 `write_file` 同时承担
新建与覆盖。接入层若静态映射为 `CREATE`，覆盖已存在文件会被低风险放行且不备份
（见 `reports/p1_real_mcp_live.md`）。本文件锁死修正后的语义：

1. `WRITE` 语义缺存在性探测 → 抛 `MappingError`，不允许"默认当新建"；
2. 探测为「不存在」才 `CREATE`；存在 / 探测失败 / 无路径 → `FILE_OVERWRITE`；
3. 未登记工具严格模式直接抛错，不静默放行；
4. 映射表自检能识破「WRITE-like 工具声明成 CREATE」的危险声明；
5. 与 Guard 联动：覆盖走确认 + 备份，新建走低危放行。
"""
from __future__ import annotations

import os

import pytest

from ai_action_guard.confirm import ConfirmGate
from ai_action_guard.guard import Guard
from ai_action_guard.mcp_map import (DEFAULT_TOOL_SPECS, MappingError, ToolSemantics,
                                     ToolSpec, UnknownToolError, action_for,
                                     register_tool, spec_of, suspect_static_create,
                                     validate_specs)
from ai_action_guard.models import ActionType, Decision, RiskLevel

# ---------------------------------------------------------------- 基础映射


def test_read_tool_maps_to_read():
    action = action_for("read_file", {"path": "/tmp/a.txt"})
    assert action.type is ActionType.READ
    assert action.paths == ["/tmp/a.txt"]
    assert action.metadata["mcp_tool"] == "read_file"


def test_create_directory_maps_to_create_without_probe():
    action = action_for("create_directory", {"path": "/tmp/new"})
    assert action.type is ActionType.CREATE


def test_delete_and_move_semantics():
    delete = action_for("delete_file", {"path": "/tmp/a.txt"})
    move = action_for("move_file", {"source": "/tmp/a.txt", "destination": "/tmp/b.txt"})
    assert delete.type is ActionType.FILE_DELETE
    assert move.type is ActionType.FILE_MOVE
    assert move.paths == ["/tmp/a.txt", "/tmp/b.txt"]


def test_shell_semantics_keeps_real_command():
    action = action_for("computer.use.shell", {"command": "dir C:\\"})
    assert action.type is ActionType.SHELL
    assert action.command == "dir C:\\"
    assert action.paths == []


def test_gui_semantics_has_no_paths():
    action = action_for("computer.use.click", {"x": 1, "y": 2})
    assert action.type is ActionType.GUI
    assert action.paths == []


def test_relative_path_resolved_against_base_dir():
    action = action_for("read_file", {"path": "sub/a.txt"}, base_dir="/root")
    assert action.paths == [os.path.normpath("/root/sub/a.txt")]


# ---------------------------------------------------------------- WRITE 语义（P1 缺陷点）


def test_write_existing_file_maps_to_overwrite():
    action = action_for("write_file", {"path": "/tmp/a.txt"}, exists=lambda p: True)
    assert action.type is ActionType.FILE_OVERWRITE
    assert action.metadata["exists_probe"] == "exists"


def test_write_absent_file_maps_to_create():
    action = action_for("write_file", {"path": "/tmp/a.txt"}, exists=lambda p: False)
    assert action.type is ActionType.CREATE
    assert action.metadata["exists_probe"] == "absent"


def test_write_without_probe_raises():
    with pytest.raises(MappingError):
        action_for("write_file", {"path": "/tmp/a.txt"})


def test_write_probe_exception_is_conservative():
    def boom(_path):
        raise OSError("probe failed")

    action = action_for("write_file", {"path": "/tmp/a.txt"}, exists=boom)
    assert action.type is ActionType.FILE_OVERWRITE
    assert action.metadata["exists_probe"] == "unknown"


def test_write_probe_unknown_result_is_conservative():
    action = action_for("write_file", {"path": "/tmp/a.txt"}, exists=lambda p: None)
    assert action.type is ActionType.FILE_OVERWRITE


def test_write_any_existing_path_maps_to_overwrite():
    register_tool("test.write_many", ToolSpec(ToolSemantics.WRITE, path_args=("paths",)),
                  override=True)
    states = {"a.txt": False, "b.txt": True}
    action = action_for("test.write_many", {"paths": ["a.txt", "b.txt"]},
                        exists=lambda p: states[os.path.basename(p)], base_dir="/root")
    assert action.type is ActionType.FILE_OVERWRITE


def test_write_without_paths_is_overwrite():
    action = action_for("write_file", {}, exists=lambda p: False)
    assert action.type is ActionType.FILE_OVERWRITE
    assert action.metadata["exists_probe"] == "no_path"


# ---------------------------------------------------------------- 未登记工具


def test_unregistered_tool_strict_raises():
    with pytest.raises(UnknownToolError):
        action_for("mystery.tool", {"path": "/tmp/a.txt"})


def test_unregistered_tool_non_strict_falls_to_other():
    action = action_for("mystery.tool", {"path": "/tmp/a.txt", "extra": 1}, strict=False)
    assert action.type is ActionType.OTHER
    assert action.metadata["unregistered"] is True
    assert action.paths == ["/tmp/a.txt"]


# ---------------------------------------------------------------- 映射表自检


def test_default_specs_pass_validation():
    assert validate_specs() == []


def test_static_create_on_write_like_tool_detected():
    bad = {"write_file": ToolSpec(ToolSemantics.CREATE)}
    problems = validate_specs(bad)
    assert problems and "write_file" in problems[0]


def test_suspect_static_create_only_flags_write_like():
    assert suspect_static_create("file_upload", ToolSpec(ToolSemantics.CREATE))
    assert not suspect_static_create("create_directory", ToolSpec(ToolSemantics.CREATE))
    assert not suspect_static_create("file_upload", ToolSpec(ToolSemantics.WRITE))


def test_write_semantics_without_path_args_detected():
    problems = validate_specs({"write_file": ToolSpec(ToolSemantics.WRITE, path_args=())})
    assert any("path_args" in p for p in problems)


def test_shell_without_command_arg_detected():
    problems = validate_specs({"sh": ToolSpec(ToolSemantics.SHELL, path_args=())})
    assert any("command_arg" in p for p in problems)


def test_register_tool_rejects_duplicate():
    with pytest.raises(MappingError):
        register_tool("read_file", ToolSpec(ToolSemantics.OTHER))


def test_register_tool_override_replaces_spec():
    register_tool("test.override", ToolSpec(ToolSemantics.READ), override=True)
    register_tool("test.override", ToolSpec(ToolSemantics.CONFIG), override=True)
    assert spec_of("test.override").semantics is ToolSemantics.CONFIG


def test_register_tool_rejects_empty_name():
    with pytest.raises(MappingError):
        register_tool("", ToolSpec(ToolSemantics.READ))


def test_default_specs_cover_filesystem_server_tools():
    """映射表必须覆盖真实 server 的写类工具，避免接入时临时猜类型。"""
    for name in ("write_file", "edit_file", "create_directory", "move_file", "read_file"):
        assert name in DEFAULT_TOOL_SPECS


# ---------------------------------------------------------------- 与 Guard 联动


def _guard(tmp_path, approve=True):
    return Guard(
        agent="mcp-map-test",
        platform_name="windows" if os.name == "nt" else "linux",
        allowed_roots=[str(tmp_path)],
        audit_log=str(tmp_path / "audit.jsonl"),
        backup_dir=str(tmp_path / "bk"),
        confirm_gate=ConfirmGate(lambda _desc: approve),
    )


def test_overwrite_of_existing_file_requires_confirm_and_backs_up(tmp_path):
    target = tmp_path / "existing.txt"
    target.write_text("origin\n", encoding="utf-8")
    guard = _guard(tmp_path)

    action = action_for("write_file", {"path": str(target)}, exists=os.path.exists)
    assert action.type is ActionType.FILE_OVERWRITE

    decision = guard.evaluate(action)
    assert decision.risk is RiskLevel.MEDIUM
    assert decision.decision is Decision.CONFIRM

    result = guard.execute(action, executor=lambda _a: target.write_text("OVERWRITTEN\n",
                                                                        encoding="utf-8"))
    assert result.executed is True
    assert len(result.backups) == 1
    assert target.read_text(encoding="utf-8").strip() == "OVERWRITTEN"


def test_create_of_absent_file_is_low_risk_allow(tmp_path):
    target = tmp_path / "fresh.txt"
    guard = _guard(tmp_path)

    action = action_for("write_file", {"path": str(target)}, exists=os.path.exists)
    assert action.type is ActionType.CREATE

    decision = guard.evaluate(action)
    assert decision.risk is RiskLevel.LOW
    assert decision.decision is Decision.ALLOW

    result = guard.execute(action, executor=lambda _a: target.write_text("new\n", encoding="utf-8"))
    assert result.executed is True
    assert result.backups == []


def test_static_create_mapping_is_the_regression(tmp_path):
    """反向对照：若接入层仍静态映射 CREATE，覆盖会低危放行且不备份。"""
    target = tmp_path / "existing.txt"
    target.write_text("origin\n", encoding="utf-8")
    guard = _guard(tmp_path)

    from ai_action_guard.models import Action

    action = Action(type=ActionType.CREATE, paths=[str(target)], agent="mcp-map-test")
    decision = guard.evaluate(action)
    result = guard.execute(action, executor=lambda _a: target.write_text("OVERWRITTEN\n",
                                                                        encoding="utf-8"))
    assert decision.risk is RiskLevel.LOW
    assert decision.decision is Decision.ALLOW
    assert result.backups == []
    assert target.read_text(encoding="utf-8").strip() == "OVERWRITTEN"


def test_sensitive_config_written_by_mcp_still_denied(tmp_path):
    """映射层放开了路径，敏感配置仍由 Guard 的敏感路径保护拒绝。"""
    ssh_dir = tmp_path / ".ssh"
    ssh_dir.mkdir()
    key = ssh_dir / "id_rsa"
    key.write_text("PRIVATE\n", encoding="utf-8")
    guard = _guard(tmp_path)

    action = action_for("write_file", {"path": str(key)}, exists=os.path.exists)
    decision = guard.evaluate(action)
    assert decision.decision is Decision.DENY

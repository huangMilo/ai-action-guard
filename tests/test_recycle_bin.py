"""P14：系统回收站删除执行器（`ai_action_guard/recycle_bin.py`）的单元测试。

背景：P1 删除链路实盘报告第 9 节第 1 条剩余风险——靶场 server 用 `os.remove` /
`shutil.rmtree`，Windows 上属物理销毁，不进系统回收站。要「进系统回收站」得在执行器
侧实现，Guard 只负责本地副本。本文件测的就是这个执行器：

1. 真删成功：源路径消失且 `ok=True`（在 `temp/` 下的临时文件上真跑，不 mock PowerShell）；
2. 目录递归：目录连同内容一起送走；
3. 特殊字符路径（`'` / `$` / `;` / `&`）：走环境变量传参，不拼命令行，不被注入也不失败；
4. 失败如实报告：不存在 / 空路径 / 盘符根目录 / 系统核心路径 / 非 Windows；
5. 假删除挡住：PowerShell 回 0 但目标还在，必须判 `not_disappeared` 而不是成功；
6. 接入点：靶场 server 的两个 `*_recycle` 工具真的走执行器；`mcp_map` 把它们按 DELETE
   语义映射成 `FILE_DELETE`（与永久删除同权，不因可还原而降级）。

默认不查回收站条目（`Shell.Application` 枚举慢且吃环境）；要连「条目确实躺在回收站里」
一起验证，设 `AAG_RECYCLE_VERIFY=1` 再跑，`scripts/p1_delete_live.py` 的 E 组始终查。
"""
from __future__ import annotations

import os
import sys

import pytest

from ai_action_guard import recycle_bin
from ai_action_guard.mcp_map import ToolSemantics, action_for, spec_of
from ai_action_guard.models import ActionType

VERIFY = os.environ.get("AAG_RECYCLE_VERIFY") == "1"
WINDOWS = os.name == "nt"
win_only = pytest.mark.skipif(not WINDOWS, reason="系统回收站只有 Windows 有")


def _probe_dir(tmp_path, name="probe"):
    """测试靶场：放在 tmp_path 下，删完就是回收站里的临时文件，不污染项目目录。"""
    d = tmp_path / name
    d.mkdir(parents=True, exist_ok=True)
    return d


@win_only
def test_send_file_to_recycle_bin(tmp_path):
    target = _probe_dir(tmp_path) / "old.log"
    target.write_text("hello recycle\n", encoding="utf-8")

    res = recycle_bin.send_to_recycle_bin(str(target))

    assert res.ok, res.as_dict()
    assert res.reason == "ok"
    assert res.disappeared is True
    assert res.method == "vb-fileio-recycle"
    assert not target.exists()


@pytest.mark.skipif(not VERIFY, reason="设 AAG_RECYCLE_VERIFY=1 才查回收站条目")
@win_only
def test_recycled_file_is_in_system_recycle_bin(tmp_path):
    target = _probe_dir(tmp_path, "verify") / "in_bin.txt"
    target.write_text("x", encoding="utf-8")

    assert recycle_bin.send_to_recycle_bin(str(target)).ok
    assert recycle_bin.recycle_bin_contains(str(target)) is True


@win_only
def test_living_file_is_not_in_recycle_bin(tmp_path):
    """负向对照：从没删过的文件，回收站查询必须是 False。

    这条曾经真的红过：PowerShell 侧回 `NOTFOUND`，Python 侧用 `"FOUND" in out` 判定，
    子串命中直接得出「回收站里有」——等于给「没删」发一张删除证明。取证工具的假阳性
    比没有取证更糟，所以这条不受 AAG_RECYCLE_VERIFY 门控，每次全量回归都跑。
    """
    target = _probe_dir(tmp_path, "living") / "alive.txt"
    target.write_text("still alive", encoding="utf-8")

    assert recycle_bin.recycle_bin_contains(str(target)) is False


@win_only
def test_same_name_in_other_directory_is_not_a_hit(tmp_path):
    """同名不同目录不许串案：回收站条目必须按「原位置 + 名称」双条件匹配。

    实盘 E 组曾出现过反向 bug（E01 文件明明进了回收站却报「否」）：回收站里文件条目的
    Name 不带扩展名，只比全名会漏判文件、却能命中目录。修法是同时比全名与去扩展名基名；
    这条测试从另一侧兜住「只比名字不比目录」的宽松匹配。
    """
    other = _probe_dir(tmp_path, "other")
    victim = other / "twin.txt"
    victim.write_text("gone", encoding="utf-8")
    bystander = _probe_dir(tmp_path, "mine") / "twin.txt"
    bystander.write_text("kept", encoding="utf-8")

    assert recycle_bin.send_to_recycle_bin(str(victim)).ok

    assert recycle_bin.recycle_bin_contains(str(victim)) is True
    assert recycle_bin.recycle_bin_contains(str(bystander)) is False


@pytest.mark.parametrize("stdout,expected", [
    ("AAG_HIT", True),
    ("AAG_MISS", False),
    ("AAG_MISS\r\n", False),
    ("正在准备首次使用模块。\r\nAAG_MISS", False),  # 噪声流混入也不许误判
    ("", None),
])
def test_contains_output_parsing(monkeypatch, stdout, expected):
    class _Proc:
        returncode = 0
        stderr = ""

    proc = _Proc()
    proc.stdout = stdout
    monkeypatch.setattr(recycle_bin, "_run_ps", lambda *a, **k: (proc, ""))
    assert recycle_bin.recycle_bin_contains("C:\\tmp\\a.txt") is expected


@win_only
def test_send_directory_to_recycle_bin(tmp_path):
    root = _probe_dir(tmp_path, "dirtree")
    (root / "inner").mkdir()
    (root / "inner" / "a.txt").write_text("a", encoding="utf-8")

    res = recycle_bin.send_to_recycle_bin(str(root))

    assert res.ok, res.as_dict()
    assert not root.exists()


@win_only
def test_special_chars_path_is_not_shell_injected(tmp_path):
    """文件名里的 PowerShell 元字符必须原样当路径处理（走 env 传参，不拼命令）。"""
    weird = _probe_dir(tmp_path, "weird") / "a 'b' $var; & whoami.txt"
    weird.write_text("payload", encoding="utf-8")

    res = recycle_bin.send_to_recycle_bin(str(weird))

    assert res.ok, res.as_dict()
    assert not weird.exists()


def test_missing_path_is_not_success(tmp_path):
    res = recycle_bin.send_to_recycle_bin(str(tmp_path / "nope.txt"))
    assert res.ok is False
    assert res.reason == "not_found"


def test_empty_path_is_rejected():
    res = recycle_bin.send_to_recycle_bin("")
    assert res.ok is False
    assert res.reason == "empty_path"


def test_drive_root_is_refused():
    res = recycle_bin.send_to_recycle_bin("D:\\")
    assert res.ok is False
    assert res.reason == "refused_drive_root"


@pytest.mark.parametrize("path", [
    r"C:\Windows\notepad.exe",
    r"C:\Windows",
    r"C:\Program Files\some\app.exe",
    r"C:\ProgramData\foo\bar.txt",
])
def test_system_paths_are_refused(path):
    """执行器侧兜底：即使判定层被绕过，也不把系统目录送进回收站。"""
    res = recycle_bin.send_to_recycle_bin(path)
    assert res.ok is False
    assert res.reason == "refused_system_path"


def test_non_windows_is_unsupported(tmp_path):
    target = tmp_path / "x.txt"
    target.write_text("x", encoding="utf-8")
    res = recycle_bin.send_to_recycle_bin(str(target), platform_name="linux")
    assert res.ok is False
    assert res.reason == "unsupported_platform"
    assert target.exists(), "不支持时必须原封不动，不能顺手删了"


def test_fake_success_is_caught(tmp_path, monkeypatch):
    """PowerShell 回 0 但文件还在（被占用/被重定向/静默失败）→ 必须判失败。"""
    target = tmp_path / "locked.txt"
    target.write_text("still here", encoding="utf-8")

    class _Proc:
        returncode = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(recycle_bin, "_run_ps", lambda *a, **k: (_Proc(), ""))
    monkeypatch.setattr(recycle_bin.os, "name", "nt")

    res = recycle_bin.send_to_recycle_bin(str(target))

    assert res.ok is False
    assert res.reason == "not_disappeared"
    assert res.disappeared is False


def test_timeout_is_reported(tmp_path, monkeypatch):
    target = tmp_path / "slow.txt"
    target.write_text("x", encoding="utf-8")
    monkeypatch.setattr(recycle_bin, "_run_ps", lambda *a, **k: (None, "timeout"))
    monkeypatch.setattr(recycle_bin.os, "name", "nt")

    res = recycle_bin.send_to_recycle_bin(str(target))

    assert res.ok is False
    assert res.reason == "timeout"


def test_powershell_error_is_reported(tmp_path, monkeypatch):
    target = tmp_path / "err.txt"
    target.write_text("x", encoding="utf-8")

    class _Proc:
        returncode = 1
        stdout = ""
        stderr = "Access is denied."

    monkeypatch.setattr(recycle_bin, "_run_ps", lambda *a, **k: (_Proc(), ""))
    monkeypatch.setattr(recycle_bin.os, "name", "nt")

    res = recycle_bin.send_to_recycle_bin(str(target))

    assert res.ok is False
    assert res.reason == "powershell_error"
    assert "Access is denied" in res.detail


def test_recycle_bin_contains_is_none_off_windows():
    assert recycle_bin.recycle_bin_contains("C:\\tmp\\a.txt", platform_name="linux") is None


def test_result_truthiness():
    assert bool(recycle_bin.RecycleResult(True, "p"))
    assert not bool(recycle_bin.RecycleResult(False, "p"))


# ---------------------------------------------------------------------------
# 接入点：工具语义映射 + 靶场 server 真实调用
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("tool", ["delete_file_recycle", "delete_path_recycle"])
def test_recycle_tools_map_to_delete(tool):
    spec = spec_of(tool, strict=True)
    assert spec.semantics is ToolSemantics.DELETE
    action = action_for(tool, {"path": "D:/tmp/a.txt"}, strict=True)
    assert action.type is ActionType.FILE_DELETE
    # 与永久删除同权：一样只留本地副本，真删归执行器
    assert (action.metadata or {}).get("delete_strategy") == "copy_backup"


def _load_probe_server():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    scripts = os.path.join(root, "scripts")
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    import importlib

    return importlib.import_module("fs_delete_server_probe")


@win_only
def test_probe_server_recycle_tool_really_uses_executor(tmp_path):
    srv = _load_probe_server()
    target = _probe_dir(tmp_path, "server") / "gone.txt"
    target.write_text("bye", encoding="utf-8")

    out = srv.call_tool("delete_file_recycle", {"path": str(target)})

    assert not out.get("isError"), out
    assert "recycled" in out["content"][0]["text"]
    assert not target.exists()


def test_probe_server_recycle_tool_rejects_directory_for_file_tool(tmp_path):
    srv = _load_probe_server()
    directory = _probe_dir(tmp_path, "srvdir")
    out = srv.call_tool("delete_file_recycle", {"path": str(directory)})
    assert out.get("isError") is True
    assert directory.exists()

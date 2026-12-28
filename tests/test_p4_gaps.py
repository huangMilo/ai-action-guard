"""P4 缺口回归：观察轮（37 条审计流量）点名的 7 项护栏缺口。

1. 关键进程终止 / 系统关键项 → HIGH
2. 系统关键项（注册表、服务、进程）执行前通用快照
3. `other` 类命令词典补齐
4. 多路径动作全路径统计（熔断 key / 通配符计数 / 审计）
5. `a..b.txt` 不再误判为路径遍历
6. FILE_RENAME 不再是死类型
7. 通配符拒绝文案不再把命令开关当路径片段
"""
import json
import os

import pytest

from ai_action_guard.backup import BackupManager
from ai_action_guard.confirm import ConfirmGate
from ai_action_guard.guard import Guard
from ai_action_guard.models import Action, ActionType, Decision, RiskLevel
from ai_action_guard.parser import classify_text
from ai_action_guard.paths import has_traversal
from ai_action_guard.risk import decide_risk, critical_process_in


# ---------------------------------------------------------------- 1. HIGH 定级

@pytest.mark.parametrize("cmd", [
    "taskkill /F /IM csrss.exe",
    "taskkill /F /IM lsass.exe",
    'taskkill /F /PID 4',
    "Stop-Process -Id 4",
])
def test_critical_process_kill_is_high(cmd):
    a = classify_text(cmd, agent="computer-agent")
    assert decide_risk(a) == RiskLevel.HIGH, f"{cmd} -> {decide_risk(a)}"


def test_critical_process_not_downgraded_by_risk_hint():
    """集成方给的 risk_hint 不得把"终止关键进程"降级放行。"""
    a = Action(type=ActionType.PROCESS_KILL, command="taskkill /F /PID 4",
               metadata={"risk_hint": RiskLevel.LOW})
    assert decide_risk(a) == RiskLevel.HIGH


def test_normal_process_kill_stays_medium():
    a = classify_text("taskkill /F /IM notepad.exe")
    assert decide_risk(a) == RiskLevel.MEDIUM


def test_critical_process_helper_ignores_substrings():
    assert critical_process_in("echo csrss.exe is critical") == "csrss.exe"
    assert critical_process_in("echo my_csrss.exe_copy") == ""


def test_registry_delete_run_key_is_high():
    a = classify_text(
        r'reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v Evil /f')
    assert a.type == ActionType.REGISTRY
    assert decide_risk(a) == RiskLevel.HIGH


def test_service_stop_is_high():
    a = classify_text("net stop spooler")
    assert a.type == ActionType.SERVICE
    assert decide_risk(a) == RiskLevel.HIGH


@pytest.mark.parametrize("cmd", ["sc stop spooler", "sc config spooler start= disabled",
                                 "net stop spooler", "Stop-Service spooler"])
def test_service_state_change_typed_as_service(cmd):
    assert classify_text(cmd).type == ActionType.SERVICE


@pytest.mark.parametrize("cmd", ["sc query spooler", "sc qc spooler", "net start"])
def test_service_query_stays_read(cmd):
    """查询类命令不能因为提到服务就被当服务变更（否则每次查询都要确认）。"""
    a = classify_text(cmd)
    assert a.type in (ActionType.READ, ActionType.OTHER)
    assert decide_risk(a) != RiskLevel.HIGH


@pytest.mark.parametrize("desc", ["停止系统服务", "强杀进程", "删除注册表启动项",
                                  "清空日志", "改开机启动"])
def test_description_only_action_escalated(desc):
    """审计里的 target 可能只是中文动作名（无命令原文），必须按语义抬 HIGH。"""
    a = Action(type=ActionType.OTHER, target=desc)
    assert decide_risk(a) == RiskLevel.HIGH


def test_description_keywords_do_not_leak_into_typed_actions():
    """PROCESS_KILL 的 target 本身就是"终止进程"，不能因此把所有 kill 都判 HIGH。"""
    a = classify_text("taskkill /F /IM notepad.exe")
    assert a.target == "终止进程"
    assert decide_risk(a) == RiskLevel.MEDIUM


# ------------------------------------------------------- 2. 通用快照（可回滚材料）

def _guard(tmp_path, approve=True):
    return Guard(confirm_gate=ConfirmGate(lambda desc: approve),
                 backup_dir=str(tmp_path / "bk"), audit_log=str(tmp_path / "audit.jsonl"))


def _notes(result):
    return [p for p in result.backups if p.endswith(".json")]


def test_registry_action_writes_export_snapshot(tmp_path):
    g = _guard(tmp_path)
    a = Action(type=ActionType.REGISTRY,
               command=r'reg add "HKCU\Software" /v P4Probe /t REG_SZ /d 1 /f')
    r = g.execute(a, executor=lambda x: None)
    assert r.executed
    notes = _notes(r)
    assert notes, "注册表动作没有任何通用快照"
    data = json.load(open(notes[0], encoding="utf-8"))
    assert data["kind"] in ("registry", "registry_failed")
    assert data["key"].lower().startswith("hkc")
    if data["kind"] == "registry":
        assert data["artifact"] and os.path.exists(data["artifact"])
        assert data["restore_hint"].startswith("reg import")


def test_service_action_writes_qc_snapshot(tmp_path):
    g = _guard(tmp_path)
    a = Action(type=ActionType.SERVICE, command="sc stop spooler")
    r = g.execute(a, executor=lambda x: None)
    assert r.executed
    data = json.load(open(_notes(r)[0], encoding="utf-8"))
    assert data["kind"] == "service"
    assert data["service"].lower() == "spooler"
    assert "sc_qc" in data and "sc_query" in data
    assert "sc config" in data["restore_hint"]


def test_process_kill_writes_scene_snapshot(tmp_path):
    g = _guard(tmp_path)
    a = Action(type=ActionType.PROCESS_KILL, command="taskkill /F /PID 4")
    r = g.execute(a, executor=lambda x: None)
    assert r.executed
    data = json.load(open(_notes(r)[0], encoding="utf-8"))
    assert data["kind"] == "process"
    assert "4" in data["targets"]


def test_snapshot_note_survives_weird_target(tmp_path):
    bm = BackupManager(str(tmp_path / "bk"))
    p = bm.write_snapshot_note("action", {"target": r"HKCU\Software\a b:c*?"})
    assert os.path.exists(p)
    assert json.load(open(p, encoding="utf-8"))["created_at"]


# ------------------------------------------------------------ 3. other 词典补齐

@pytest.mark.parametrize("cmd", [
    "xcopy D:\\src D:\\dst /E /I",
    "robocopy D:\\src D:\\dst /MIR",
    "Expand-Archive -Path a.zip -DestinationPath D:\\x",
    "icacls D:\\x /grant Everyone:F",
    "takeown /f D:\\x /r",
    "schtasks /create /tn Evil /tr calc.exe /sc onlogon",
    "netsh advfirewall set allprofiles state off",
    "powercfg /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c",
    "shutdown /s /t 0",
    "pnputil /add-driver x.inf /install",
    "bcdedit /set default safeboot minimal",
    "chkdsk C: /f",
    "wevtutil cl System",
    "docker rm -f api",
    "choco install git -y",
    "npm install -g pnpm",
    "pip cache purge",
    "git reset --hard HEAD",
    "msiexec /i setup.msi /qn",
    "subst X: D:\\x",
    "Set-ExecutionPolicy RemoteSigned",
    "sfc /scannow",
    "curl -o a.zip https://example.com/a.zip",
    "start notepad.exe",
    "tasklist",
    "ipconfig /all",
    "Get-Clipboard",
    r"reg query HKLM\Software",
    "sc query spooler",
])
def test_command_dictionary_no_longer_other(cmd):
    a = classify_text(cmd)
    assert a.type != ActionType.OTHER, f"{cmd} 仍落到 other"
    assert a.target, f"{cmd} 缺可读 target"


def test_dictionary_risk_hint_applied():
    a = classify_text("shutdown /s /t 0")
    assert decide_risk(a) == RiskLevel.HIGH


# ------------------------------------------------------- 4. 多路径全路径统计

def test_breaker_key_covers_all_paths():
    g = Guard()
    a1 = Action(type=ActionType.FILE_DELETE, paths=[r"C:\a.txt", r"C:\b.txt"])
    a2 = Action(type=ActionType.FILE_DELETE, paths=[r"C:\a.txt", r"C:\c.txt"])
    assert g._breaker_key(a1) != g._breaker_key(a2), "多路径仍只用首个路径做 key"
    single = Action(type=ActionType.FILE_DELETE, paths=[r"C:\a.txt"])
    assert g._breaker_key(single) == "file_delete:C:\\a.txt"


def test_multipath_delete_backs_up_and_audits_every_path(tmp_path):
    paths = []
    for name in ("a.txt", "b.txt", "c.txt"):
        p = tmp_path / name
        p.write_text("x", encoding="utf-8")
        paths.append(str(p))
    g = _guard(tmp_path)
    r = g.execute(Action(type=ActionType.FILE_DELETE, paths=list(paths)),
                  executor=lambda x: None)
    assert r.executed
    assert len(r.backups) == 3, f"只备份了 {len(r.backups)} 个目标"
    rec = json.loads(open(tmp_path / "audit.jsonl", encoding="utf-8")
                     .read().strip().splitlines()[-1])
    assert len(rec["paths"]) == 3
    assert len(rec["backups"]) == 3


def test_multipath_wildcard_aggregates_count(tmp_path):
    for i in range(3):
        (tmp_path / f"a{i}.log").write_text("x", encoding="utf-8")
    for i in range(2):
        (tmp_path / f"b{i}.log").write_text("x", encoding="utf-8")
    g = Guard()
    a = Action(type=ActionType.FILE_DELETE,
               paths=[str(tmp_path / "a*.log"), str(tmp_path / "b*.log")])
    d = g.evaluate(a)
    assert d.decision == Decision.CONFIRM
    assert d.wildcard_count == 5, f"只统计了 {d.wildcard_count} 个"
    assert "2 个通配模式" in d.reason


def test_multipath_describe_lists_all_paths(tmp_path):
    g = Guard()
    a = Action(type=ActionType.FILE_DELETE,
               paths=[str(tmp_path / "a.txt"), str(tmp_path / "b.txt")])
    desc = g._describe(a, g.evaluate(a))
    assert "共 2 个路径" in desc


# --------------------------------------------------------- 5. a..b.txt 非遍历

@pytest.mark.parametrize("p", [
    r"C:\data\a..b.txt",
    r"D:\x\report..final.md",
    "C:/data/v..1/x.txt",
])
def test_dotdot_in_filename_is_not_traversal(p):
    assert not has_traversal(p)


@pytest.mark.parametrize("p", [
    r"..\..\windows\system32",
    r"C:\a\..\..\b",
    "../x",
    r"C:\a\..\b",
])
def test_real_traversal_still_detected(p):
    assert has_traversal(p)


def test_dotdot_filename_passes_path_protection(tmp_path):
    f = tmp_path / "a..b.txt"
    f.write_text("x", encoding="utf-8")
    g = Guard(allowed_roots=[str(tmp_path)])
    d = g.evaluate(Action(type=ActionType.READ, paths=[str(f)]))
    assert d.decision == Decision.ALLOW, d.reason


# ----------------------------------------------------- 6. FILE_RENAME 不再死类型

@pytest.mark.parametrize("cmd,expected", [
    (r"ren C:\a.txt C:\b.txt", ActionType.FILE_RENAME),
    (r"Rename-Item -Path C:\a.txt -NewName b.txt", ActionType.FILE_RENAME),
    (r"mv C:\a.txt C:\b.txt", ActionType.FILE_MOVE),
    (r"Move-Item C:\a.txt C:\b.txt", ActionType.FILE_MOVE),
    (r"重命名 a.txt", ActionType.FILE_RENAME),
])
def test_rename_and_move_split(cmd, expected):
    assert classify_text(cmd).type == expected


def test_rename_backs_up_target(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("hi", encoding="utf-8")
    g = _guard(tmp_path)
    r = g.execute(Action(type=ActionType.FILE_RENAME, paths=[str(f)]),
                  executor=lambda x: None)
    assert r.executed
    assert r.backups and not r.backups[0].endswith(".json")


def test_rename_requires_confirm(tmp_path):
    g = Guard(confirm_gate=ConfirmGate(lambda d: False))
    a = Action(type=ActionType.FILE_RENAME, paths=[r"C:\a.txt"])
    assert g.evaluate(a).decision == Decision.CONFIRM


# ------------------------------------------------- 7. 通配符拒绝文案与开关过滤

def test_wildcard_unmatched_reason_names_pattern_not_flag(tmp_path):
    g = Guard()
    pattern = str(tmp_path / "zzz*.log")
    d = g.evaluate(Action(type=ActionType.FILE_DELETE, paths=[pattern]))
    assert d.decision == Decision.DENY
    assert pattern in d.reason
    assert "/q" not in d.reason
    assert "拒绝对象是通配模式本身" in d.reason


def test_del_flag_not_treated_as_path():
    a = classify_text(r"del /q C:\temp\x.log")
    assert "/q" not in a.paths
    assert all("\\" in p or p.endswith(".log") for p in a.paths)


def test_windows_switch_filters_various_flags():
    for cmd, flag in [(r"xcopy D:\a D:\b /E", "/e"),
                      (r"taskkill /F /IM notepad.exe", "/f"),
                      (r"icacls D:\x /grant Everyone:F", "/grant")]:
        a = classify_text(cmd)
        assert flag not in [p.lower() for p in a.paths], f"{cmd} -> {a.paths}"


def test_registry_key_not_treated_as_path():
    a = classify_text(r"reg delete HKLM\Software\Evil /f")
    assert not any("HKLM" in p for p in a.paths), a.paths

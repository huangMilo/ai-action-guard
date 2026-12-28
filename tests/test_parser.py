"""动作拦截解析测试：从 agent 输出提取动作类型与目标路径。"""
import pytest

from ai_action_guard.models import ActionType
from ai_action_guard.parser import classify_text, extract_paths, parse_gui_action, parse_shell_command


@pytest.mark.parametrize("cmd,expected_type", [
    ("rm -rf /tmp/junk/*", ActionType.FILE_DELETE),
    ("del C:\\temp\\old.log", ActionType.FILE_DELETE),
    ("Remove-Item -Path D:\\x -Recurse", ActionType.FILE_DELETE),
    ("echo new > /etc/app/config.ini", ActionType.FILE_OVERWRITE),
    ("mv /tmp/a.txt /tmp/b.txt", ActionType.FILE_MOVE),
    ("ren C:\\a.txt C:\\b.txt", ActionType.FILE_RENAME),
    ("kill 1234", ActionType.PROCESS_KILL),
    ("taskkill /PID 1234 /F", ActionType.PROCESS_KILL),
    ("chmod 777 /usr/bin/tool", ActionType.CONFIG_MODIFY),
    ("reg delete HKLM\\Software\\Evil", ActionType.REGISTRY),
    ("net stop spooler", ActionType.SERVICE),
    ("format D:", ActionType.FORMAT),
    ("cat /tmp/readme.md", ActionType.READ),
    ("ls -la /home/user", ActionType.READ),
    ("touch /home/user/new.txt", ActionType.CREATE),
])
def test_classify_shell_commands(cmd, expected_type):
    a = classify_text(cmd, agent="ui-tars")
    assert a.type == expected_type, f"{cmd} -> {a.type}"
    assert a.agent == "ui-tars"


def test_extract_paths_quoted():
    paths = extract_paths('rm "C:/my folder/a.txt"')
    assert "C:/my folder/a.txt" in paths


def test_extract_paths_multiple():
    paths = extract_paths("mv /a/b.txt /c/d.txt")
    assert len(paths) >= 2


def test_parse_gui_action():
    a = parse_gui_action("点击 删除按钮", agent="open-computer-use", risk_hint="high")
    assert a.type == ActionType.GUI
    assert a.target == "点击 删除按钮"
    assert a.metadata["risk_hint"] == "high"


def test_parse_shell_empty():
    a = parse_shell_command("", agent="x")
    assert a.type == ActionType.OTHER


def test_parse_shell_command_roundtrip():
    a = parse_shell_command("del D:\\temp\\x.tmp", agent="x")
    assert a.type == ActionType.FILE_DELETE

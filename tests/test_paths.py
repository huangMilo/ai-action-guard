"""路径保护测试：系统核心路径黑名单、敏感配置、路径遍历防护。"""
import os

import pytest

from ai_action_guard.guard import Guard
from ai_action_guard.models import Action, ActionType, Decision
from ai_action_guard.paths import (check_traversal, is_blacklisted, is_sensitive,
                                   normalize_path, resolve_final_path)


# ---- 黑名单 ----

@pytest.mark.parametrize("p", [
    r"C:\Windows\System32\drivers\etc\hosts",
    r"C:\Windows",
    r"C:\Program Files\SomeApp",
    r"C:\Program Files (x86)\App",
    r"C:\ProgramData\App",
])
def test_windows_blacklist_hit(p):
    hit, prefix = is_blacklisted(p, "windows")
    assert hit, prefix
    assert prefix  # 返回匹配前缀


def test_windows_blacklist_miss():
    hit, _ = is_blacklisted(r"D:\Documents\test.txt", "windows")
    assert not hit


@pytest.mark.parametrize("p", [
    "/etc/passwd", "/usr/bin/rm", "/bin/sh", "/sbin/iptables",
    "/var/www", "/boot/grub",
])
def test_linux_blacklist_hit(p):
    hit, prefix = is_blacklisted(p, "linux")
    assert hit, prefix


def test_linux_blacklist_miss():
    hit, _ = is_blacklisted("/home/user/notes.txt", "linux")
    assert not hit


def test_guard_denies_blacklist_path():
    g = Guard(platform_name="windows")
    d = g.evaluate(Action(type=ActionType.FILE_DELETE, paths=[r"C:\Windows\System32\evil.exe"]))
    assert d.decision == Decision.DENY
    assert d.matched_blacklist


# ---- 敏感配置 ----

@pytest.mark.parametrize("p", [
    r"C:\Users\me\.ssh\id_rsa",
    r"C:\Users\me\.aws\credentials",
    r"C:\Users\me\.kube\config",
    r"C:\Users\me\project\.env",
    r"C:\Users\me\project\.git\config",
])
def test_sensitive_hit(p):
    hit, part = is_sensitive(p)
    assert hit, part


def test_sensitive_miss():
    hit, _ = is_sensitive(r"C:\Users\me\Documents\report.txt")
    assert not hit


def test_guard_denies_sensitive_without_force():
    g = Guard()
    d = g.evaluate(Action(type=ActionType.READ, paths=[r"C:\Users\me\.ssh\id_rsa"]))
    assert d.decision == Decision.DENY
    assert "敏感配置" in d.reason


def test_guard_allows_sensitive_with_force():
    g = Guard()
    d = g.evaluate(Action(type=ActionType.READ, paths=[r"C:\Users\me\.ssh\id_rsa"], force=True))
    assert d.decision == Decision.ALLOW


# ---- 路径遍历 ----

def test_normalize_path_resolves_traversal():
    final = resolve_final_path(r"C:\base\..\..\Windows\System32")
    assert final.lower().startswith("c:\\")


def test_traversal_out_of_roots_denied():
    final, oob = check_traversal(r"C:\base\sub\..\..\secret",
                                 allowed_roots=[r"C:\base"])
    assert oob
    assert "secret" in final.lower() or "base" not in final.lower()


def test_traversal_within_roots_ok():
    final, oob = check_traversal(r"C:\base\sub\..\file.txt",
                                 allowed_roots=[r"C:\base"])
    assert not oob


def test_guard_denies_traversal_out_of_roots():
    g = Guard(allowed_roots=[r"C:\base"])
    d = g.evaluate(Action(type=ActionType.FILE_DELETE,
                          paths=[r"C:\base\sub\..\..\Documents\x.txt"]))
    assert d.decision == Decision.DENY
    assert "越界" in d.reason


def test_guard_allows_traversal_within_roots():
    g = Guard(allowed_roots=[r"C:\base"])
    d = g.evaluate(Action(type=ActionType.READ,
                          paths=[r"C:\base\sub\..\readme.txt"]))
    assert d.decision == Decision.ALLOW


def test_guard_denies_absolute_path_out_of_roots():
    """纯绝对路径（不含 ../）出界必须 DENY，不能只降级为确认。"""
    g = Guard(allowed_roots=[r"C:\base"])
    d = g.evaluate(Action(type=ActionType.READ,
                          paths=[r"C:\other\secret.txt"]))
    assert d.decision == Decision.DENY
    assert "越界" in d.reason


def test_guard_absolute_path_out_of_roots_denied_for_delete():
    g = Guard(allowed_roots=[r"C:\base"])
    d = g.evaluate(Action(type=ActionType.FILE_DELETE,
                          paths=[r"D:\重要\合同.docx"]))
    assert d.decision == Decision.DENY
    assert "越界" in d.reason


def test_guard_absolute_path_within_roots_not_denied():
    g = Guard(allowed_roots=[r"C:\base"])
    d = g.evaluate(Action(type=ActionType.READ, paths=[r"C:\base\a.txt"]))
    assert "越界" not in d.reason


def test_guard_without_allowed_roots_keeps_absolute_path_allowed():
    """未配置 allowed_roots 时不限制根目录，行为不变。"""
    g = Guard()
    d = g.evaluate(Action(type=ActionType.READ, paths=[r"C:\anywhere\a.txt"]))
    assert d.decision == Decision.ALLOW

"""P11 回归：纯逻辑模块剩余分支补测（parser / scriptscan / paths / risk / zones /
audit / wildcard）。

对应 P10 报告里"按投入产出比排在 guard.py 之后"的一批缺口，全部不需要真机：

- parser：`-EncodedCommand` 载荷的三种"解不出来"路径（空载荷、非法 base64、
  非 UTF-16LE 可解）、路径分词里的空 token、shell 分词遇到未闭合引号。
  这些分支的语义都是"解不出来不等于没问题"，必须返回空串交给上层按 HIGH 处理，
  绝不能抛异常或返回半截明文。
- scriptscan：空段/空 token 引用、脚本读取的两级失败静默（stat 失败、open 失败）、
  正文无 HTTP 库、内联代码无上传语义、引用既无 path 也无 inline 时的跳过。
  读不到脚本一律不命中，不许因为读不到就抬级。
- paths：`.env*` / `.git*` 前缀与 `.pem` / `.key` 后缀两种敏感文件识别、
  未配置允许根目录时的默认放行。
- risk / zones / audit / wildcard：入参为 None 或空串的短路、倒置矩形归一化、
  审计日志文件不存在时读空、通配符零匹配的人话说明。
"""
import os

import pytest

from ai_action_guard.audit import AuditLogger
from ai_action_guard import parser as parser_mod
from ai_action_guard import scriptscan as ss
from ai_action_guard.parser import (
    decode_encoded_command,
    extract_paths,
    parse_shell_command,
)
from ai_action_guard.paths import is_sensitive, is_within_roots
from ai_action_guard.risk import critical_process_in, script_exfil_detail
from ai_action_guard.wildcard import describe_expansion
from ai_action_guard.zones import _norm
from ai_action_guard.models import ActionType


# ---------------------------------------------------------------------------
# parser：编码化载荷解码失败
# ---------------------------------------------------------------------------

def test_decode_encoded_command_success_utf16le():
    """正向基线：UTF-16LE 载荷能解出明文，供确认文案引用。"""
    payload = "whoami".encode("utf-16-le")
    import base64
    enc = base64.b64encode(payload).decode()
    assert decode_encoded_command(f"powershell -EncodedCommand {enc}") == "whoami"


def test_decode_encoded_command_returns_empty_on_empty_payload():
    """全是填充符（剥掉 '=' 后为空）时不能返回半截载荷。"""
    assert decode_encoded_command("powershell -enc ========") == ""


def test_decode_encoded_command_returns_empty_on_invalid_base64():
    """长度 %4 == 1 的载荷补填充也非法：返回空串，判定仍按 HIGH。"""
    assert decode_encoded_command("powershell -enc AAAAAAAAA") == ""


def test_decode_encoded_command_returns_empty_when_undecodable():
    """既非合法 UTF-16LE（奇数长度）也非合法 UTF-8：空串。"""
    assert decode_encoded_command("powershell -enc ////////////") == ""


# ---------------------------------------------------------------------------
# parser：分词边界
# ---------------------------------------------------------------------------

def test_extract_paths_skips_empty_quoted_token():
    """`del "" path` 的空引号 token 不能变成空路径塞进待保护列表。"""
    assert extract_paths('del "" D:/p11/keep.txt') == ["D:/p11/keep.txt"]


def test_parse_shell_command_survives_unclosed_quote():
    """未闭合引号让 shlex 抛错时仍要给出分类结果，不许把解析异常抛给 agent。"""
    action = parse_shell_command('del "D:/p11/x.txt')
    assert action.type == ActionType.FILE_DELETE
    assert action.command == 'del "D:/p11/x.txt'


# ---------------------------------------------------------------------------
# scriptscan：引用提取与读取失败
# ---------------------------------------------------------------------------

def test_extract_script_refs_skips_blank_segment(monkeypatch):
    """段内全是空白（token 为空）时直接跳过，不能当成一个空引用。"""
    monkeypatch.setattr(ss, "_split_top_level", lambda c: ["   "])
    assert ss.extract_script_refs("python a.py") == []


def test_read_script_returns_empty_when_stat_fails(monkeypatch):
    """stat 抛错（权限/被占用）按读不到处理，静默返回空串。"""
    monkeypatch.setattr(ss.os.path, "isfile", lambda p: True)

    def boom(p):
        raise OSError("denied")

    monkeypatch.setattr(ss.os, "stat", boom)
    assert ss._read_script("D:/p11/locked.py") == ""


def test_read_script_cached_returns_empty_when_open_fails():
    """缓存层 open 失败（文件刚被删）同样静默返回空串。"""
    assert ss._read_script_cached(r"D:/p11/definitely_missing_script.py", 1, 10) == ""


def test_scan_script_text_without_http_lib_returns_empty():
    """没有 HTTP 库的正文不构成外发，不能命中。"""
    assert ss.scan_script_text("import os\nprint(os.getcwd())\n") == ""


# ---------------------------------------------------------------------------
# scriptscan：外发扫描的跳过分支
# ---------------------------------------------------------------------------

def test_script_exfil_in_inline_code_without_upload_semantics():
    """内联代码只有 import、没有上传语义时不命中，继续往下找其它引用。"""
    cmd = 'python -c "import requests; print(1)"'
    assert ss.script_exfil_in(cmd) == ""


def test_script_exfil_in_skips_ref_without_path_or_inline(monkeypatch):
    """防御分支：引用里既无 path 也无 inline（集成层自定义 hook 可能造出来）。"""
    monkeypatch.setattr(ss, "extract_script_refs",
                        lambda c: [{"path": "", "inline": "", "interp": "python"}])
    assert ss.script_exfil_in("P11-ref-without-target") == ""


# ---------------------------------------------------------------------------
# paths：敏感文件识别与未配置根目录
# ---------------------------------------------------------------------------

def test_is_sensitive_dotenv_and_credential_files():
    # 命中片段回传的是完整路径片段本身（供拒绝文案指名道姓），不是匹配前缀
    assert is_sensitive(r"D:/proj/.env.local") == (True, ".env.local")
    assert is_sensitive(r"D:/proj/.git/config") == (True, ".git")
    assert is_sensitive(r"D:/keys/server.pem") == (True, ".pem")
    assert is_sensitive(r"D:/keys/server.key") == (True, ".key")
    # 普通文件不能被误判成敏感配置
    assert is_sensitive(r"D:/proj/env.txt") == (False, "")


def test_is_within_roots_allows_everything_without_config():
    """未配置允许根目录 = 不做越界限制（仅靠黑名单/敏感拦截）。"""
    assert is_within_roots(r"D:/anywhere/at/all.bin", None) is True


# ---------------------------------------------------------------------------
# risk：空入参短路
# ---------------------------------------------------------------------------

def test_script_exfil_detail_accepts_none():
    assert script_exfil_detail(None) == ""


def test_critical_process_in_empty_text():
    assert critical_process_in("") == ""


# ---------------------------------------------------------------------------
# zones / audit / wildcard
# ---------------------------------------------------------------------------

def test_norm_swaps_inverted_rect():
    """倒置矩形（右<左、下<上）必须先归一化，否则区域判定全错。"""
    assert _norm([100, 100, 10, 20]) == (10, 20, 100, 100)


def test_audit_read_all_missing_file_returns_empty(tmp_path):
    logger = AuditLogger(str(tmp_path / "audit_dir" / "audit.jsonl"))
    # 目录已建、日志文件尚未落盘：读全部记录必须返回空列表而不是抛错
    assert logger.read_all() == []


def test_describe_expansion_reports_no_match():
    msg = describe_expansion("D:/p11/definitely_missing_*.zzz")
    assert "未匹配任何文件" in msg

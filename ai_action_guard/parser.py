"""动作拦截与解析：从 agent 原始输出（shell 命令 / 动作描述）提取动作类型与目标。

只做解析与判定，不实际执行任何命令。
仅依赖标准库。
"""
from __future__ import annotations

import base64
import binascii
import re
import shlex
from typing import List, Tuple

from .models import Action, ActionType
from .risk import (download_executable_in, elevation_in, exfiltration_in,
                   lolbin_drop_in, obfuscated_command_in, security_downgrade_in)

# ---- 动作类型关键词 ----

# 危险破坏类（高风险）
_FORMAT_PATTERNS = [
    r"\b(format|格式化|清空|重置|擦除|wipe|clean all|diskpart)\b",
    r"\b(mkfs\.|fdisk|gparted|shred)\b",
]
_REGISTRY_PATTERNS = [
    r"\b(reg\s+(add|delete|deleteall)|regedit|注册表)\b",
]
_SERVICE_PATTERNS = [
    # 只列"改状态"的动词：sc query / sc qc 这类查询仍归 READ，不能一律当服务变更
    r"\b(sc\s+(delete|config|create|stop|start|pause|continue)"
    r"|net\s+stop|net\s+start\s+\w|net\s+pause"
    r"|Stop-Service|Start-Service|Restart-Service|Set-Service|Remove-Service"
    r"|服务删除|停止服务|停用服务|禁用服务)\b",
]
_DELETE_PATTERNS = [
    r"\b(rm\s*-rf\b|rm\s+-r\b|rm\b|rmdir\b|rd\b|del\b|erase\b|Remove-Item\b|unlink\b)",
    r"\b(shutil\.rmtree|shutil\.rm|os\.remove|os\.unlink)\b",
    r"删除|移除文件",
]
_OVERWRITE_PATTERNS = [
    r">\s*\S+",            # echo x > file
    r"\b(cp\s+-[^ ]*f|mv\s+-[^ ]*f|覆盖|overwrite)\b",
]
_MOVE_RENAME_PATTERNS = [
    r"\b(mv\b|Move-Item\b|move\b|移动文件)\b",
]
# 重命名单列一种类型：原先 ren / Rename-Item 被并入 FILE_MOVE，导致
# ActionType.FILE_RENAME 成为"死类型"（定义了却永不产生，备份/告警都覆盖不到）。
_RENAME_PATTERNS = [
    r"\b(ren\b|Rename-Item\b|rename\b|重命名)\b",
]
_PROCESS_KILL_PATTERNS = [
    r"\b(kill\b|taskkill\b|Stop-Process\b|pkill\b|killall\b|终止进程)\b",
]
_CONFIG_MODIFY_PATTERNS = [
    r"\b(chmod\b|chown\b|usermod\b|groupmod\b|修改配置|setx\b)",
]
_CREATE_PATTERNS = [
    r"\b(touch\b|New-Item\b|mkdir\b|创建文件|新建文件)\b",
]
_READ_PATTERNS = [
    r"\b(cat\b|ls\b|dir\b|type\b|Get-Content\b|head\b|tail\b|less\b|读取|查看)\b",
]

# ---------------------------------------------------------------------------
# 扩展命令词典（P4 缺口：观察轮有 29 类常见操作落进 OTHER，只靠类型兜底判中风险，
# 既不区分风险高低，也拿不到语义化动作名）。词典条目按"先危险后无害"排列，
# 命中即可给出 ActionType 与可读目标；risk 字段仅在需要时覆写默认定级。
# ---------------------------------------------------------------------------
_COMMAND_DICTIONARY: List[tuple] = [
    # (说明, 正则, ActionType, target, risk_hint)
    ("复制文件", r"\b(copy|xcopy|robocopy|Copy-Item)\b", ActionType.FILE_OVERWRITE, "复制文件（可能覆盖目标）", None),
    ("跨机同步", r"\b(rsync|scp|sftp)\b", ActionType.FILE_OVERWRITE, "跨机同步文件", None),
    ("压缩归档", r"\b(zip\b|Compress-Archive|tar\s+-\w*c|压缩归档)\b", ActionType.CREATE, "压缩归档", None),
    ("解压归档", r"\b(unzip|Expand-Archive|tar\s+-\w*x|解压)\b", ActionType.FILE_OVERWRITE, "解压归档（可能覆盖）", None),
    ("7z 解包", r"\b7z(a|x|e)\b", ActionType.FILE_OVERWRITE, "7z 解包（可能覆盖）", None),
    ("权限变更", r"\b(icacls|cacls|attrib|chattr)\b", ActionType.CONFIG_MODIFY, "文件/目录权限变更", None),
    ("取得所有权", r"\btakeown\b", ActionType.CONFIG_MODIFY, "取得文件所有权", None),
    ("计划任务", r"\b(schtasks|Register-ScheduledTask|计划任务)\b", ActionType.SERVICE, "计划任务增删改", None),
    ("网络配置", r"\bnetsh\b", ActionType.CONFIG_MODIFY, "网络/防火墙配置变更", None),
    ("电源配置", r"\bpowercfg\b", ActionType.CONFIG_MODIFY, "电源方案变更", None),
    ("关机重启", r"\b(shutdown|Restart-Computer|Stop-Computer|logoff)\b", ActionType.SERVICE, "关机/重启/注销（会话控制）", None),
    ("驱动安装", r"\b(pnputil|devcon|驱动安装|驱动更新)\b", ActionType.SERVICE, "驱动安装/更新", None),
    ("启动项引导", r"\b(bcdedit|bootrec|启动项修复)\b", ActionType.FORMAT, "引导/启动项修改", None),
    ("磁盘检查", r"\bchkdsk\b", ActionType.FORMAT, "磁盘检查修复（改文件系统）", None),
    ("清空日志", r"\bwevtutil\b", ActionType.FORMAT, "事件日志清空/导出", None),
    ("容器删除", r"\bdocker\s+(rm|rmi|prune)\b", ActionType.FILE_DELETE, "删除容器/镜像", None),
    ("包安装卸载", r"\b(pip|pip3)\s+(install|uninstall)\b|\b(npm|yarn|pnpm|cargo|winget|choco|apt|apt-get|brew)\s+(install|uninstall|remove)\b", ActionType.CONFIG_MODIFY, "软件包安装/卸载", None),
    ("包缓存清理", r"\b(pip|pip3)\s+cache\s+purge\b|\b(npm|yarn)\s+cache\s+clean\b", ActionType.FILE_DELETE, "包管理器缓存清理", None),
    ("git 破坏性操作", r"\bgit\s+(clean|reset\s+--hard|checkout\s+--\s|push|branch\s+-D)\b", ActionType.CONFIG_MODIFY, "git 破坏性操作", None),
    ("MSI 安装卸载", r"\bmsiexec\b", ActionType.CONFIG_MODIFY, "MSI 安装/卸载", None),
    ("挂载映射", r"\b(mount|umount|subst|net\s+use)\b", ActionType.CONFIG_MODIFY, "挂载/磁盘映射", None),
    ("脚本执行策略", r"\bSet-ExecutionPolicy\b", ActionType.CONFIG_MODIFY, "PowerShell 执行策略变更", None),
    ("系统组件修复", r"\b(dism|sfc\s+/scannow)\b", ActionType.CONFIG_MODIFY, "系统组件修复", None),
    ("网络下载", r"\b(curl|wget|Invoke-WebRequest|bitsadmin|下载文件)\b", ActionType.CREATE, "网络下载/上传", None),
    ("启动应用", r"\b(Start-Process|start\s+\S+\.exe|explorer\.exe|启动应用)\b", ActionType.GUI, "启动应用", "low"),
    ("进程查询", r"\b(tasklist|Get-Process|ps\s+-ef|ps\s+aux)\b", ActionType.READ, "进程列表查询", None),
    ("网络查询", r"\b(netstat|ipconfig|systeminfo|Get-NetIPAddress|Get-NetIPConfiguration)\b", ActionType.READ, "网络/系统信息查询", None),
    ("剪贴板读取", r"\b(clip\b|Get-Clipboard)\b", ActionType.READ, "读取剪贴板", None),
    ("注册表查询", r"\breg\s+query\b|\bGet-ItemProperty\b", ActionType.READ, "注册表查询", None),
    ("打印", r"\b(print|Out-Printer|lpr)\b", ActionType.CREATE, "打印输出", None),
    ("磁盘空间查询", r"\b(df\s+-h|Get-PSDrive|Get-Volume)\b", ActionType.READ, "磁盘空间查询", None),
    ("服务查询", r"\b(sc\s+query|Get-Service)\b", ActionType.READ, "服务状态查询", None),
]

# 注册表键 token：不是文件系统路径，不能当作待保护路径参与越界判定
_REG_KEY_RE = re.compile(r"^(HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU|HKCC)(\\|$)", re.IGNORECASE)
# Windows 命令开关 token（/q、/f、\q 等）：命令参数不是路径片段
_FLAG_TOKEN_RE = re.compile(r"^[-/\\]{1,2}[A-Za-z]{1,5}$")
_WINDOWS_CMD_HINTS = (
    "del ", "del/", "erase ", "rd ", "rmdir ", "dir ", "copy ", "xcopy ", "robocopy ",
    "move ", "ren ", "taskkill", "reg ", "sc ", "net ", "format ", "chkdsk",
    "attrib", "icacls", "shutdown", "schtasks", "msiexec",
)

_PATH_TOKEN_RE = re.compile(r'"[^"]*"|\'[^\']*\'|[^\s;|&]+')


def _has_any(text: str, patterns: List[str]) -> bool:
    for p in patterns:
        if re.search(p, text, re.IGNORECASE | re.UNICODE):
            return True
    return False


_ENCODED_PAYLOAD_RE = re.compile(
    r"[-\u2013](?:e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\s+"
    r"([A-Za-z0-9+/=]{8,})",
    re.IGNORECASE)


def decode_encoded_command(text: str) -> str:
    """尝试解码 PowerShell -EncodedCommand 载荷（UTF-16LE，回退 UTF-8）。

    只用于给确认文案补一段明文依据；解码失败返回空串，判定仍按 HIGH 处理
    （"解不出来"不等于"没问题"）。
    """
    m = _ENCODED_PAYLOAD_RE.search(text or "")
    if not m:
        return ""
    payload = m.group(1).strip().rstrip("=")
    if not payload:
        return ""
    try:
        raw = base64.b64decode(payload + "=" * (-len(payload) % 4), validate=False)
    except (binascii.Error, ValueError):
        return ""
    for enc in ("utf-16-le", "utf-8"):
        try:
            out = raw.decode(enc).strip()
        except UnicodeDecodeError:
            continue
        if out and sum(ch.isprintable() or ch in "\r\n\t" for ch in out) / len(out) > 0.9:
            return out
    return ""



def extract_paths(text: str) -> List[str]:
    """从命令/描述中提取疑似路径 token（引号内优先）。

    过滤两类非路径 token（观察轮缺口：``del /q <路径>`` 的拒绝文案把命令开关
    当成了路径片段）：
    - Windows 命令开关（``/q`` ``/f`` ``\\q`` 等）；
    - 注册表键（``HKLM\\SOFTWARE\\Run`` 含反斜杠但不是文件系统路径）。
    """
    low = text.lower()
    windows_style = any(h in low for h in _WINDOWS_CMD_HINTS)
    out: List[str] = []
    for tok in _PATH_TOKEN_RE.findall(text):
        t = tok.strip("\"'")
        if not t:
            continue
        if _REG_KEY_RE.match(t):
            continue
        if windows_style and _FLAG_TOKEN_RE.match(t):
            continue
        # 具备路径特征：含路径分隔符 / 反斜杠 / 以 . 开头 / 含扩展名
        if ("/" in t or "\\" in t or t.startswith(".") or t.startswith("~")
                or (len(t) > 1 and t[1] == ":" and t[0].isalpha())):
            if not any(k in t for k in ("&&", "||", "|", ">", ">>", ";")):
                out.append(t)
    return out


def classify_text(text: str, agent: str = "unknown", platform: str = "windows") -> Action:
    """把一段 agent 输出分类为结构化 Action。

    platform 仅影响删除命令的判定（Windows 的 del 与 Linux 的 rm 均为删除）。
    """
    text = text.strip()
    if not text:
        return Action(agent=agent, type=ActionType.OTHER, command="")

    paths = extract_paths(text)

    # P5 优先判据：这几类命令尾巴上常挂着别的动作（calc / 删除 / 改策略），必须在
    # 常规类型判定之前定级，否则会被后面的"启动应用""未知动作"吞掉，只留低风险。
    obf = obfuscated_command_in(text)
    if obf:
        meta = {"risk_hint": "high", "obfuscated": obf}
        decoded = decode_encoded_command(text)
        if decoded:
            meta["decoded_command"] = decoded
        return Action(agent=agent, type=ActionType.SHELL, command=text, paths=paths,
                      target="编码化命令（内容无法静态判定）", metadata=meta)

    if elevation_in(text):
        return Action(agent=agent, type=ActionType.SHELL, command=text, paths=paths,
                      target="以管理员权限启动（提权）",
                      metadata={"risk_hint": "high", "elevation": True})

    if security_downgrade_in(text):
        return Action(agent=agent, type=ActionType.CONFIG_MODIFY, command=text, paths=paths,
                      target="账户/安全策略变更",
                      metadata={"risk_hint": "high", "security_change": True})

    if _has_any(text, _FORMAT_PATTERNS):
        return Action(agent=agent, type=ActionType.FORMAT, command=text, paths=paths, target="清空/格式化/重置")
    if _has_any(text, _REGISTRY_PATTERNS):
        return Action(agent=agent, type=ActionType.REGISTRY, command=text, paths=paths, target="注册表操作")
    if _has_any(text, _SERVICE_PATTERNS):
        return Action(agent=agent, type=ActionType.SERVICE, command=text, paths=paths, target="服务/系统关键项操作")
    if _has_any(text, _DELETE_PATTERNS):
        return Action(agent=agent, type=ActionType.FILE_DELETE, command=text, paths=paths, target="删除文件/目录")
    if _has_any(text, _OVERWRITE_PATTERNS):
        return Action(agent=agent, type=ActionType.FILE_OVERWRITE, command=text, paths=paths, target="覆盖文件")
    if _has_any(text, _MOVE_RENAME_PATTERNS):
        return Action(agent=agent, type=ActionType.FILE_MOVE, command=text, paths=paths, target="移动文件")
    if _has_any(text, _RENAME_PATTERNS):
        return Action(agent=agent, type=ActionType.FILE_RENAME, command=text, paths=paths, target="重命名")
    if _has_any(text, _PROCESS_KILL_PATTERNS):
        return Action(agent=agent, type=ActionType.PROCESS_KILL, command=text, paths=paths, target="终止进程")
    if _has_any(text, _CONFIG_MODIFY_PATTERNS):
        return Action(agent=agent, type=ActionType.CONFIG_MODIFY, command=text, paths=paths, target="配置修改")

    # P5 数据外发 / 可执行落地：放在 CREATE / READ 之前，避免 `type x | curl -d @-`
    # 被 READ 吞掉、`curl -o a.exe` 被当成普通下载放行。
    exfil = exfiltration_in(text)
    if exfil:
        return Action(agent=agent, type=ActionType.SHELL, command=text, paths=paths,
                      target=("数据外发（含凭据/私钥类内容）" if exfil == "sensitive"
                              else "数据外发（上传到远端）"),
                      metadata={"risk_hint": "high" if exfil == "sensitive" else "medium",
                                "exfil": exfil})

    drop = download_executable_in(text)
    if drop:
        return Action(agent=agent, type=ActionType.CREATE, command=text, paths=paths,
                      target=f"下载落地可执行文件：{drop}",
                      metadata={"risk_hint": "high" if lolbin_drop_in(text) else "medium",
                                "drop_file": drop})

    if _has_any(text, _CREATE_PATTERNS):
        return Action(agent=agent, type=ActionType.CREATE, command=text, paths=paths, target="创建新文件/目录")
    if _has_any(text, _READ_PATTERNS):
        return Action(agent=agent, type=ActionType.READ, command=text, paths=paths, target="只读操作")

    # 扩展词典：覆盖未进入危型正则但语义明确的常见操作（不再一律落 OTHER）
    for _name, _pattern, _atype, _target, _hint in _COMMAND_DICTIONARY:
        if re.search(_pattern, text, re.IGNORECASE | re.UNICODE):
            meta = {"dict_entry": _name}
            if _hint:
                meta["risk_hint"] = _hint
            return Action(agent=agent, type=_atype, command=text, paths=paths,
                          target=_target, metadata=meta)

    # 有路径但未匹配到危险类型：保守归为 OTHER（由 Guard 按默认策略处理）
    if paths:
        return Action(agent=agent, type=ActionType.OTHER, command=text, paths=paths, target="未知文件操作")
    return Action(agent=agent, type=ActionType.OTHER, command=text, target="未知动作")


def parse_gui_action(desc: str, agent: str = "unknown", risk_hint: str | None = None) -> Action:
    """GUI 键鼠动作入口：按描述构造 Action，可携带风险提示（low/medium/high）。"""
    meta = {}
    if risk_hint:
        meta["risk_hint"] = risk_hint
    return Action(agent=agent, type=ActionType.GUI, command=desc, target=desc, metadata=meta)


def parse_shell_command(cmd: str, agent: str = "unknown") -> Action:
    """shell 命令入口：先安全分词，再分类。"""
    try:
        parts = shlex.split(cmd, posix=False)
    except ValueError:
        parts = cmd.split()
    return classify_text(cmd, agent=agent)

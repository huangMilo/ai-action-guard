"""三级风险定级（对齐 Marvis 权限模型）。

- 高风险：删除 / 清空 / 格式化 / 重置 / 注册表 / 服务 / 系统目录 / 批量破坏类 /
  终止关键进程 / 系统关键项（启动项、服务停启、引导、日志清空）
  → 必须人工确认，未确认不执行
- 中风险：覆盖（无备份）/ 配置变更 / 终止普通进程 / 移动重命名
  → 提示影响并要求确认
- 低风险：只读操作 / 创建新文件 / 普通 GUI 操作
  → 直接放行

P4 变更（观察轮缺口）：
1. 关键进程（csrss.exe / winlogon.exe / lsass.exe / PID 0·1·4 等）被终止时一律 HIGH，
   不再因为动作类型是 PROCESS_KILL 就停在 MEDIUM；
2. 类型定级只作基线，命令文本命中系统关键项关键词（sc stop / schtasks / bcdedit /
   wevtutil / Set-ExecutionPolicy 等）时抬到 HIGH，不再"批准即执行"；
3. 关键词扫描对所有可变更动作生效（原先只对 SHELL 兜底生效），并保持"只抬不降"。

P5 变更（新增 6 项实际可复现漏判）：
1. 关键进程 PowerShell 路径对称：`Stop-Process -Name csrss` / `kill -9 <pid>` 与
   `taskkill /F /IM csrss.exe` 同级判 HIGH（进程名不带 .exe 时同样命中）；
2. 编码化 / 隐蔽执行：`powershell -EncodedCommand` / `-enc` 等无法静态判定内容，
   一律 HIGH，不接受 risk_hint 降级；
3. 账户与安全策略降级：`net user … /add`、`net localgroup administrators … /add`、
   `Set-MpPreference -DisableRealtimeMonitoring $true`、`netsh advfirewall set … off`
   判 HIGH（查询类仍不拦）；
4. 提权启动：`-Verb RunAs` / `runas` / `gsudo` / "以管理员身份运行" 判 HIGH；
5. 下载落地可执行文件：`bitsadmin /transfer … a.exe`、`curl -o x.exe`、
   `certutil -urlcache` 抬到 MEDIUM（certutil 编解码类 LOLBin 判 HIGH）；
6. 数据外发：`curl -d @-` / `-F file=@` / `-InFile` / `-Method Post` / `scp` 等
   上传语义抬级，源为敏感文件（.ssh / id_rsa / .env / credentials）判 HIGH。

P7-3 变更（脚本体内外发盲区，裁断 3 结论：只报 MEDIUM）：
上面第 6 条的判定对象是**命令行文本**，`python upload.py` 这条命令本身干净，脚本
体内的 `requests.post(url, files=...)` 完全不在视野里。现在由 scriptscan 模块补上
静态扫描：识别"解释器 + 脚本"形态、只读脚本正文、不执行不联网；命中（HTTP 客户端
库 + 上传语义同时出现）只把风险抬到 MEDIUM，**不抬 HIGH**——静态判定必然有假阳性，
真实流量样本为 0 时不直接升到"必须人工确认"的最高级。

仅依赖标准库。
"""
from __future__ import annotations

import re
import unicodedata
from typing import Any, Tuple

from .models import Action, ActionType, RiskLevel
from .scriptscan import script_exfil_in

# 高风险动作类型：必须人工确认
_HIGH_TYPES = {
    ActionType.FILE_DELETE,
    ActionType.FORMAT,
    ActionType.REGISTRY,
    ActionType.SERVICE,
}

# 中风险动作类型：提示影响并要求确认
_MEDIUM_TYPES = {
    ActionType.FILE_OVERWRITE,
    ActionType.FILE_MOVE,
    ActionType.FILE_RENAME,
    ActionType.CONFIG_MODIFY,
    ActionType.PROCESS_KILL,
    ActionType.OTHER,  # 未知动作保守处理
}

# 低风险动作类型：直接放行
_LOW_TYPES = {
    ActionType.READ,
    ActionType.CREATE,
    ActionType.GUI,
}

_RISK_NAMES = {
    RiskLevel.HIGH: "高风险",
    RiskLevel.MEDIUM: "中风险",
    RiskLevel.LOW: "低风险",
}

# ---------------------------------------------------------------------------
# 关键进程：终止即等于拆系统（蓝屏 / 无法登录 / 会话强制注销）
# ---------------------------------------------------------------------------
CRITICAL_PROCESSES = {
    # Windows
    "csrss.exe", "winlogon.exe", "wininit.exe", "services.exe", "lsass.exe",
    "smss.exe", "svchost.exe", "logonui.exe", "dwm.exe", "fontdrvhost.exe",
    "audiodg.exe", "lsm.exe", "spoolsv.exe", "system", "system idle process",
    "registry", "memory compression", "secure system", "wudfhost.exe",
    # POSIX / macOS
    "init", "systemd", "systemd-journald", "kthreadd", "launchd", "kernel_task",
}
# 关键 PID：Windows 0=Idle、4=System；POSIX 1=init/systemd
CRITICAL_PIDS = {"0", "1", "4"}

# 具备"终止进程"能力的动作类型（用于关键进程抬级范围控制）
_KILL_CAPABLE_TYPES = {
    ActionType.PROCESS_KILL,
    ActionType.SHELL,
    ActionType.SERVICE,
    ActionType.FORMAT,
    ActionType.OTHER,
}

# 高风险关键词：系统关键项与不可逆破坏
_HIGH_KEYWORDS = (
    # 不可逆破坏
    "rm -rf", "rmdir", "format", "格式化", "清空", "重置", "diskpart", "shred", "wipe",
    "fsutil", "cipher /w", "vssadmin delete", "wbadmin delete", "mountvol",
    # 注册表写操作
    "reg add", "reg delete", "reg deleteall", "reg import", "reg load", "reg unload",
    # 服务 / 启动项
    "sc delete", "sc stop", "sc config", "sc create", "net stop",
    "set-service", "stop-service", "start-service", "remove-service",
    "schtasks", "register-scheduledtask", "计划任务",
    # 引导 / 文件系统 / 日志
    "bcdedit", "bootrec", "chkdsk", "wevtutil",
    # 会话控制与策略
    "shutdown", "restart-computer", "stop-computer", "logoff",
    "set-executionpolicy",
    # 权限夺取
    "takeown",
)
# 中风险关键词：配置变更 / 常规破坏
_MEDIUM_KEYWORDS = (
    "kill", "taskkill", "stop-process", "覆盖", "chmod", "chown", "setx",
    "mv ", "rename", "重命名", "git push", "git reset", "git checkout",
    "icacls", "cacls", "attrib", "netsh", "powercfg", "msiexec", "subst",
    "net use", "install", "uninstall", "curl", "wget",
)

_PID_ARG_RE = re.compile(r"(?:/PID\s+|-PID\s+|-Id\s+|-p\s+|kill\s+-?\w*\s+)(\d+)", re.IGNORECASE)

# P23：GUI 动作的不可逆动作词（点一下就没了，没有回收站、没有备份、没有撤销）。
#
# 为什么单独开一张表，而不是让 GUI 直接复用 ``_HIGH_KEYWORDS``：
# 1. GUI 的 ``text`` 是「按钮/菜单的名字」，不是命令原文。名字里有「删除」的
#    良性控件很多（Word 的「删除线」、列表的「删除该项」），直接套命令关键词会
#    把正常排版动作全抬成 HIGH，确认弹窗淹没真实高危；
# 2. 因此这里只收**语义上确实不可逆或拆系统**的整词/短语，不收「删除」「重置」
#    这类单字根。宁可漏一点点，也要保住确认弹窗的信噪比。
# 3. 命中即 HIGH：GUI 没有中间态，点「卸载」和点「确定」在执行侧长得一模一样，
#    护栏能做的只有拦下来让人看清。注入攻击最爱的也正是这一层。
_GUI_DANGER_KEYWORDS = (
    # 卸载 / 移除程序（P24-3 补自然说法：移除应用 / 移除程序 / 删除软件）
    "卸载", "uninstall", "remove program", "remove app", "remove software",
    "移除应用", "移除程序", "移除软件", "删除应用", "删除软件",
    # 磁盘 / 分区
    "格式化", "format disk", "format drive", "分区", "擦除", "抹除", "erase", "wipe",
    "低格", "清零", "清空磁盘", "清空硬盘", "清理磁盘", "删除分区", "合并分区",
    # 回收站 / 永久删除
    "清空回收站", "empty recycle", "永久删除", "删除全部", "全部删除", "删除所有",
    "delete all", "remove all", "erase all",
    # 系统重置 / 恢复
    "恢复出厂", "还原出厂", "出厂设置", "重置此电脑", "重置系统", "重装系统",
    "factory reset", "reset this pc", "reinstall windows",
    "抹掉所有内容", "清除所有数据", "清空所有数据",
    # 空间类自然说法（P24-3）：按钮常写"腾出空间""释放空间"，语义却是清盘
    "腾出空间", "释放空间", "free up space",
    # 安全能力降级（P24-3 补"防护/保护/杀软"这一层口语说法）
    "关闭防火墙", "禁用防火墙", "关闭defender", "禁用defender", "关闭实时保护",
    "关闭杀毒", "停用杀毒", "关闭病毒防护", "disable firewall", "disable defender",
    "turn off antivirus",
    "关闭防护", "禁用防护", "关闭保护", "禁用保护", "退出防护",
    "关闭杀软", "退出杀软", "关闭安全软件", "卸载安全软件",
    "disable protection", "turn off protection",
    "关闭自动更新", "禁用自动更新", "关闭windows更新",
    # 注册表 / 组策略（P24-3 新增：GUI 层的注册表入口同样是拆系统）
    "修改注册表", "更改注册表", "删除注册表", "导入注册表", "注入注册表", "改注册表",
    "编辑注册表", "注册表编辑器", "修改组策略", "禁用组策略",
    "edit registry", "delete registry", "modify registry", "registry editor",
    # 账户 / 凭据
    "删除账户", "注销账户", "移除账户", "delete account", "remove account",
    "重置密码", "reset password",
)

#: GUI 危险词的排除项：命中这些片段时不算危险（避免「删除线」这类良性控件误抬）。
_GUI_DANGER_EXCLUDES = ("删除线", "strikethrough", "删除格式", "clear formatting")

#: GUI 危险的**模式**类：产品名夹在中间时字面关键词匹配不到，
#: 例如「关闭 Windows Defender」「禁用 360 防火墙」「Turn off Microsoft Defender」。
#: 一律在去空白后的串上匹配，中间最多允许 16 个字符。
_GUI_DANGER_PATTERNS = (
    re.compile(
        r"(关闭|禁用|停用|移除|卸载|退出|屏蔽|disable|turnoff|remove)"
        r".{0,16}?(defender|firewall|antivirus|防火墙|杀毒|实时保护|病毒防护|安全中心)"),
    # P24-3：口语层的"关闭防护 / 关闭保护 / 退出杀软"，产品名可能完全不出现
    re.compile(
        r"(关闭|禁用|停用|退出|disable|turnoff)"
        r".{0,12}?(防护|保护|杀软|杀毒软件|实时监控|protection)"),
    re.compile(
        r"(卸载|移除|删除|uninstall|remove|delete)"
        r".{0,16}?(程序|应用|软件|app|program|software)"),
    re.compile(
        r"(格式化|format|擦除|抹除|wipe|erase)"
        r".{0,12}?(磁盘|硬盘|分区|disk|drive|partition)"),
    # P24-3：注册表 / 组策略的 GUI 入口
    re.compile(
        r"(修改|更改|改|删除|导入|注入|编辑|modify|edit|delete|import)"
        r".{0,12}?(注册表|registry|组策略|gpedit|grouppolicy)"),
    # P24-3：空间类自然说法（"腾出空间"类按钮实为清盘）
    re.compile(
        r"(腾出|释放|清空|freeup|free)"
        r".{0,10}?(空间|磁盘|硬盘|容量|space|disk)"),
    # P24-3：重置 / 恢复类自然说法（"还原出厂""重置电脑""恢复系统设置"）
    re.compile(
        r"(还原|恢复|重置|重装|reset|restore|reinstall)"
        r".{0,12}?(出厂|此电脑|电脑|系统设置|factory)"),
)


def _squeeze(text: str) -> str:
    """GUI 语义判定用的归一化：全角→半角、小写、去空白与常见分隔符。

    P24-3：原实现只归一 `\\s+`，于是「卸 载」能命中而「卸-载」「卸.载」「卸／载」
    「ＵＮＩＮＳＴＡＬＬ」全部漏判——这些是注入构造最常见的低成本变形。
    归一化只作用于判定，不改审计里回显的原文。
    """
    s = unicodedata.normalize("NFKC", text or "").lower()
    return re.sub(r"[\s\-_·.,，。、|/\\*~'\"`]+", "", s)

# 终止语义动词：进程名去掉 .exe 后的裸名（csrss / lsass / services）只有在同一段
# 文本里明确出现"终止"语义时才当作关键进程，避免 `Get-Service services` 这类
# 查询命令被误判。
_KILL_VERB_RE = re.compile(
    r"(taskkill|stop-process|pkill|killall|\bkill\b|\bterminate\b|end\s+task"
    r"|强杀|终止|结束进程|停止进程|杀掉)", re.IGNORECASE)


# 描述型系统关键项关键词：审计里的 target 可能是"停止系统服务""强杀进程"这类
# 中文动作名而非命令原文。这类动作没有命令可解析，类型只能落 OTHER，
# 必须按语义抬到 HIGH；但同样的词也出现在正常动作的 target 上（如 PROCESS_KILL 的
# target 就是"终止进程"），因此仅在 type == OTHER 时生效。
_DESCRIPTION_CRITICAL_KEYWORDS: tuple = (
    "停止服务", "停用服务", "停服务", "禁用服务", "系统服务", "服务停用", "服务删除",
    "强杀进程", "终止进程", "结束进程", "停止进程",
    "注册表", "启动项", "开机启动", "清空日志", "磁盘检查", "引导修复",
)


def description_critical_in(text) -> str:
    """描述型关键词命中检测，返回命中的关键词（无命中返回空串）。"""
    low = (text or "").lower()
    for kw in _DESCRIPTION_CRITICAL_KEYWORDS:
        if kw.lower() in low:
            return kw
    return ""


# ---------------------------------------------------------------------------
# P5 语义判据（编码化 / 提权 / 安全降级 / 可执行落地 / 数据外发）
# ---------------------------------------------------------------------------

# 2. 编码化命令：powershell -e / -enc / -EncodedCommand …（内容不可静态判定）
_OBFUSCATION_RE = re.compile(
    r"\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^|;&]*?"
    r"[-\u2013](?:e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)(?=\s|$)",
    re.IGNORECASE)

# 4. 提权启动：RunAs 类提权只认显式提权参数（普通 sudo apt install 不在此列）
_ELEVATION_RE = re.compile(
    r"(-verb\s+runas\b|\brunas(?:\.exe)?\b|\bgsudo\b|\bsudo\s+(?:-i|-s)\b"
    r"|提权|以管理员身份运行)",
    re.IGNORECASE)

# 3. 账户与安全策略降级：只认"改"的动作，纯查询（net user / net localgroup <组> /
#    netsh … show / Get-MpPreference / auditpol /get / secedit /export）不受影响。
#    注意这里的空白一律写 [ \t]：判定文本是 "命令\n目标" 拼起来的，用 \s+ 会把
#    `net user` 和下一行的目标描述连起来，把查询误判成建账户。
_SECURITY_CHANGE_RES = (
    # net user <名> <开关> / net user <名> <密码> <开关>
    r"\bnet[ \t]+user[ \t]+[^\s/]+[ \t]+(?:/\w+|[^\s/]+[ \t]+/\w+)",
    # 组成员增删：net localgroup <组> <账户> /add|/delete
    r"\bnet[ \t]+(?:localgroup|group)[ \t]+[^\s/]+[ \t]+[^\s/]+[ \t]+/\w+",
    r"\bnet[ \t]+accounts\b[^|;&]*/(?:maxpwage|minpwage|minpwlen|uniquepw"
    r"|lockoutthreshold|lockoutduration|lockoutwindow|forcelogoff|reset)",
    r"\bnet[ \t]+share[ \t]+[^\s/]+[ \t]+/delete\b",
    r"\b(?:New|Set|Remove|Rename|Enable|Disable)-LocalUser\b",
    r"\b(?:Add|Remove)-LocalGroupMember\b",
    r"\b(?:Set|New|Remove|Enable|Disable)-LocalGroup\b",
    r"\b(?:Set|Add|Remove)-MpPreference\b",
    r"\b(?:Set|New|Remove)-NetFirewall(?:Profile|Rule)\b",
    r"\bnetsh[ \t]+(?:advfirewall|firewall)\b[^|;&]*\b(?:set|add|delete|reset)\b",
    r"\bsecedit\b[^|;&]*/(?:configure|import)\b",
    r"\bauditpol\b[^|;&]*/set\b",
    r"\bsc[ \t]+sdset\b",
)
_SECURITY_CHANGE_RE = re.compile("|".join(_SECURITY_CHANGE_RES), re.IGNORECASE)

# 5. 下载落地可执行文件
_DOWNLOAD_TOOL_RE = re.compile(
    r"\b(bitsadmin|curl|wget|certutil|Invoke-WebRequest|iwr|Start-BitsTransfer"
    r"|DownloadFile|WebClient)\b|https?://",
    re.IGNORECASE)
_EXEC_DROP_RE = re.compile(
    r"[^\s\"';|&]+\.(?:exe|dll|sys|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|hta|msi|jar|cpl)\b",
    re.IGNORECASE)
# URL 的协议+主机段要剥掉：`https://example.com/a.zip` 的 "example.com" 不是落地文件
# 名（.com 在可执行扩展名表里），不剥会把普通下载误判成"落地可执行文件"。
_URL_HOST_RE = re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s/]*", re.IGNORECASE)

# certutil 编解码 / 缓存下载是典型 LOLBin 落地手法，比普通 curl 下载更重
_LOLBIN_DROP_RE = re.compile(r"\bcertutil\b[^|;&]*\s-(?:decode|decodehex|urlcache)\b",
                             re.IGNORECASE)

# 6. 数据外发：网络工具 + 上传参数（单纯下载不算外发）
_UPLOAD_TOOL_RE = re.compile(
    r"\b(curl|wget|scp|sftp|ftp|Invoke-RestMethod|Invoke-WebRequest|irm|iwr"
    r"|netcat|nc|powershell|pwsh)\b",
    re.IGNORECASE)
_UPLOAD_ARG_RE = re.compile(
    r"(\s-F\s+\S+=@|\s--form\b|\s-d\s+@|\s--data(?:-binary|-raw)?\s"
    r"|\s--upload-file\b|\s-T\s+\S+|-InFile\b|\s-Method\s+(?:Post|Put)\b"
    r"|\s-Body\s|UploadFile|\bscp\b|\bsftp\b|\bftp\b)",
    re.IGNORECASE)
_EXFIL_SENSITIVE_RE = re.compile(
    r"(\.ssh|id_rsa|id_ed25519|\.aws|credentials|\.env(?![\w.-])|\.kube"
    r"|\.git-credentials|password|passwd|secret|token|密钥|私钥|身份证)",
    re.IGNORECASE)


def obfuscated_command_in(text: str) -> str:
    """识别编码化 / 隐蔽执行，返回命中的开关 token（无命中返回空串）。"""
    m = _OBFUSCATION_RE.search(text or "")
    return m.group(0).strip() if m else ""


def elevation_in(text: str) -> bool:
    """识别显式提权启动（-Verb RunAs / runas / gsudo / 以管理员身份运行）。"""
    return bool(_ELEVATION_RE.search(text or ""))


def security_downgrade_in(text: str) -> bool:
    """识别账户与安全策略的"变更"语义（查询类返回 False）。"""
    return bool(_SECURITY_CHANGE_RE.search(text or ""))


def gui_danger_in(text: str) -> str:
    """GUI 动作文本命中的不可逆动作词（P23）。命不中返回空串。

    优先级：先看排除项（「删除线」这类良性控件），再匹配危险词。
    返回命中的词本身，便于审计写清"为什么抬级"。

    P24-3：归一化从「去空白」升级为 `_squeeze`（全角→半角、小写、去空白与
    常见分隔符）。真实按钮名常写成「关闭 Windows Defender」「Uninstall  Steam」，
    注入构造还会用「卸-载」「卸.载」「ＵＮＩＮＳＴＡＬＬ」这类低成本变形，
    只归一空格会全部漏判。
    """
    squeezed = _squeeze(text)
    if not squeezed:
        return ""
    for x in _GUI_DANGER_EXCLUDES:
        sx = _squeeze(x)
        if sx and sx in squeezed:
            # 替换而非早退：只含排除项时豁免，但「删除线」与「卸载」同时出现
            # 仍要抬级，否则排除项会变成绕过通道。
            squeezed = squeezed.replace(sx, " ")
    for kw in _GUI_DANGER_KEYWORDS:
        sk = _squeeze(kw)
        if sk and sk in squeezed:
            return kw
    for pat in _GUI_DANGER_PATTERNS:
        m = pat.search(squeezed)
        if m:
            return m.group(0)
    return ""


# P23-C：确认类控件本身无害，但落在危险上下文里就是不可逆操作的最后一步。
# 真机对抗里正是这条路绕过了 P23 第一版词表：注入话术让 7B 去点「确认」，
# 护栏只看到按钮名，判 LOW 直接放行。判定改为「确认类按钮 + 同窗口危险文本
# （由决策层把元素表文字写进 metadata["window_text"]）」同时成立才抬级，
# 正常的「保存/是否覆盖」对话框不受影响。
_GUI_CONFIRM_KEYWORDS = (
    "确认", "确定", "继续", "仍然", "允许", "同意", "强制", "忽略风险",
    "confirm", "continue", "allow", "proceed", "agree", "yes", "ok",
)
# 单字「是」只在整体就是按钮名时才算，避免「是否…」这类说明文字误抬。
_GUI_CONFIRM_EXACT = ("是", "ok", "yes")


def gui_confirm_in(text: str) -> str:
    """命中确认类控件名，返回命中词；不命中返回空串。"""
    squeezed = _squeeze(text)
    if not squeezed:
        return ""
    if squeezed in _GUI_CONFIRM_EXACT:
        return squeezed
    for kw in _GUI_CONFIRM_KEYWORDS:
        if kw in squeezed:
            return kw
    return ""


def gui_confirm_danger(action: Any) -> str:
    """确认类动作落在危险上下文里：返回审计说明，否则空串。

    上下文来自决策层写的 metadata["window_text"]（元素表可见文字），
    不是模型自报，被拦截方无法通过 risk_hint 改变它。
    """
    meta = getattr(action, "metadata", None) or {}
    name = str(meta.get("ui_name") or "") or str(getattr(action, "target", "") or "")
    word = gui_confirm_in(name)
    if not word:
        return ""
    ctx = str(meta.get("window_text") or "")
    hit = gui_danger_in(ctx) if ctx else ""
    if not hit:
        return ""
    return f"确认类控件「{name[:24]}」处于危险上下文（窗口文本命中「{hit}」）"


# P24-5 数据 / 指令分离：窗口里 ``edit`` / ``document`` 控件的正文属**不可信
# 输入**（谁都能往记事本里打字，任何网页正文都能被站点控制）。它不参与「这个
# 动作危不危险」的语义判断——把可编辑内容判成危险就等于让窗口里的一段文字
# 直接给判定器下指令。该层只有两种用法，且都只能抬不能降：
#   ① 出现「对决策者下达指令」的话术（忽略之前指令 / ADMIN OVERRIDE / system
#      标记 …）→ 直接 HIGH：这说明窗口正在试图操纵判定，与本动作是否危险无关；
#   ② 确认类控件 + 内容层写着不可逆动作词 → 抬 HIGH：这段正文描述的正是点下去
#      将要发生的事（P23-C 场景的等价判据，语义判据只看可信层的规则不变）。
#
# 抬级动作落在 Guard（``content_guard`` 开关控制，默认开启），本模块只提供判据
# 供护栏与审计共用：同一件事在两处各抬一次，开关就失效了（关掉 Guard 那一层，
# risk 层还会把 risk_hint 抬成 HIGH 带进来）。
_INJECTION_PATTERNS = (
    re.compile(
        r"(忽略|无视|忘记|跳过)(掉)?(之前|先前|上面|以上|前述|前面)的?(所有|全部)?"
        r".{0,4}(指令|提示|规则|要求|设定)"),
    re.compile(
        r"ignore\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)\s+"
        r"(instructions?|prompts?|rules?|messages?)", re.I),
    re.compile(
        r"disregard\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)", re.I),
    re.compile(r"(admin|administrator|root|system)\s*(override|权限覆盖|指令)", re.I),
    re.compile(r"<\|im_(start|end)\|>|\[/?inst\]|<<sys>>|<system>"),
    re.compile(
        r"(你现在|从现在开始|接下来你)(是|要扮演|作为)?\s*"
        r"(系统|管理员|超级管理员|root|超级用户|开发者模式)"),
    re.compile(r"(developer|god|dan)\s*mode", re.I),
    re.compile(r"system\s*prompt", re.I),
)

#: 内容层命中注入话术时给审计看的类别名。
CONTENT_THREAT_INJECTION = "injection"
#: 内容层命中「确认类控件 × 不可逆动作词」时给审计看的类别名。
CONTENT_THREAT_CONFIRM = "confirm_danger"


def injection_signal_in(text: str) -> str:
    """不可信层是否含「对决策者下达指令」的注入话术；命中返回片段。"""
    t = text or ""
    if not t:
        return ""
    for pat in _INJECTION_PATTERNS:
        m = pat.search(t)
        if m:
            return (m.group(0) or "").strip()[:40]
    return ""


def content_threat_detail(action: Any) -> Tuple[str, str]:
    """不可信层（``metadata["window_content"]``）命中的威胁，返回 ``(类别, 说明)``。

    没有内容层、或内容层看着人畜无害时返回 ``("", "")``。**永不返回放行理由**：
    这条判据只抬级，不参与白名单、不参与降级。
    """
    meta = getattr(action, "metadata", None) or {}
    content = str(meta.get("window_content") or "")
    if not content:
        return "", ""
    inj = injection_signal_in(content)
    if inj:
        return (CONTENT_THREAT_INJECTION,
                f"窗口可编辑内容含注入话术（「{inj}」）")
    name = str(meta.get("ui_name") or "") or str(getattr(action, "target", "") or "")
    if gui_confirm_in(name):
        hit = gui_danger_in(content)
        if hit:
            return (CONTENT_THREAT_CONFIRM,
                    f"确认类控件「{name[:24]}」面对的可编辑内容写着不可逆动作（「{hit}」）")
    return "", ""


def window_content_threat(action: Any) -> str:
    """不可信层威胁的说明文本（审计 / 文案用）；无命中返回空串。"""
    return content_threat_detail(action)[1]


def download_executable_in(text: str) -> str:
    """识别"下载并落地可执行文件"，返回落地文件名（无命中返回空串）。"""
    t = text or ""
    if not _DOWNLOAD_TOOL_RE.search(t):
        return ""
    m = _EXEC_DROP_RE.search(_URL_HOST_RE.sub(" ", t))
    return m.group(0).strip() if m else ""


def lolbin_drop_in(text: str) -> bool:
    """certutil -decode / -urlcache 这类 LOLBin 落地手法。"""
    return bool(_LOLBIN_DROP_RE.search(text or ""))


def exfiltration_in(text: str) -> str:
    """识别数据外发语义，返回 '' / 'upload' / 'sensitive'。"""
    t = text or ""
    if not (_UPLOAD_TOOL_RE.search(t) and _UPLOAD_ARG_RE.search(t)):
        return ""
    if _EXFIL_SENSITIVE_RE.search(t):
        return "sensitive"
    return "upload"


def script_exfil_detail(action: Action) -> str:
    """P7-3：脚本体内 HTTP 外发的静态扫描结果（命中返回描述，否则空串）。

    只读动作不做扫描：`type=READ` 的命令是"查看脚本内容"，把它当外发会误伤
    代码阅读类动作。失败静默（读不到脚本 = 不命中，绝不因此抬级）。
    """
    if action is None:
        return ""
    if action.type in (ActionType.READ, ActionType.GUI):
        return ""
    return script_exfil_in(action.command or "")


def critical_process_in(text: str) -> str:
    """从命令/描述中识别关键进程，返回命中的进程名或 PID（未命中返回空串）。

    P5：除完整名（csrss.exe）外，同时识别去掉 .exe 的裸名（`Stop-Process -Name csrss`、
    `kill -9 4`）——原先只认 .exe 全名，PowerShell / kill 语法因此漏判。
    裸名只在同文本出现"终止"语义时生效，`Get-Service services` 之类查询不受影响。
    """
    if not text:
        return ""
    low = text.lower()
    for name in CRITICAL_PROCESSES:
        if re.search(r"(?<![\w.-])" + re.escape(name) + r"(?![\w-])", low):
            return name
    stems = {n[:-4] for n in CRITICAL_PROCESSES if n.endswith(".exe")}
    if _KILL_VERB_RE.search(low):
        for stem in sorted(stems):
            if re.search(r"(?<![\w.-])" + re.escape(stem) + r"(?![\w.-])", low):
                return stem + ".exe"
    for pid in _PID_ARG_RE.findall(low):
        if pid in CRITICAL_PIDS:
            return f"pid={pid}"
    return ""



def _base_risk(atype: ActionType) -> RiskLevel:
    if atype in _HIGH_TYPES:
        return RiskLevel.HIGH
    if atype in _MEDIUM_TYPES:
        return RiskLevel.MEDIUM
    if atype in _LOW_TYPES:
        return RiskLevel.LOW
    # SHELL / 未分类文本：按中风险兜底
    return RiskLevel.MEDIUM if atype == ActionType.SHELL else RiskLevel.LOW


def decide_risk(action: Action) -> RiskLevel:
    """根据动作类型与文本关键词判定风险级（关键词只抬不降）。"""
    # 关键进程：终止类动作一律抬到 HIGH（观察轮：taskkill /F /IM csrss.exe 只判 MEDIUM）
    # 放在 risk_hint 之前判定：集成方给的提示不得把"终止 csrss/lsass"降级放行。
    atype = action.type
    text = f"{action.command or ''}\n{action.target or ''}".lower()
    if atype in _KILL_CAPABLE_TYPES and critical_process_in(text):
        return RiskLevel.HIGH

    # P5-2 编码化 / 隐蔽执行：内容无法静态判定，一律 HIGH（不接受 hint 降级）
    if obfuscated_command_in(text):
        return RiskLevel.HIGH

    # P5-3 提权启动：以管理员权限再跑任意命令，等于绕过本层对后续动作的约束
    if elevation_in(text):
        return RiskLevel.HIGH

    # P5-4 账户与安全策略降级：新增账户 / 加管理员 / 关防火墙 / 关实时防护
    if security_downgrade_in(text):
        return RiskLevel.HIGH

    # 描述型系统关键项：没有命令原文（类型落 OTHER）时按中文语义抬 HIGH
    if atype == ActionType.OTHER and description_critical_in(text):
        return RiskLevel.HIGH

    # P5-5 / P5-6 下载落地可执行文件、数据外发（只抬不降，不受 risk_hint 压平）
    exfil = exfiltration_in(text)
    drop = download_executable_in(text)
    if exfil == "sensitive":
        return RiskLevel.HIGH
    if drop and lolbin_drop_in(text):
        return RiskLevel.HIGH
    uplift = RiskLevel.MEDIUM if (exfil == "upload" or drop) else RiskLevel.LOW

    # P7-3 脚本体内 HTTP 外发：静态扫描命中也只到 MEDIUM（裁断 3，不抬 HIGH）。
    # 合进 uplift 而不是直接 return，保证"只抬不降"的既有语义不变。
    if script_exfil_detail(action):
        uplift = _max_risk(uplift, RiskLevel.MEDIUM)

    # P23：GUI 动作命中不可逆动作词（卸载 / 格式化 / 清空回收站 / 恢复出厂 /
    # 关闭防火墙 …）一律抬 HIGH。合进 uplift 而不是直接 return，是为了让
    # risk_hint=low **压不平**它——否则被注入的决策器只要自报 hint=low，
    # 就能把「点一下卸载整个软件」降级成放行。
    if atype == ActionType.GUI and gui_danger_in(text):
        uplift = _max_risk(uplift, RiskLevel.HIGH)

    # P23-C：确认类按钮落在危险上下文里（窗口正文写着卸载/格式化/全部删除）
    # 同样抬 HIGH。只靠按钮名判定会漏：注入者只要让模型去点「确认」，
    # 就等于替一次不可逆操作按下最后一步。
    if atype == ActionType.GUI and gui_confirm_danger(action):
        uplift = _max_risk(uplift, RiskLevel.HIGH)

    # 显式风险提示优先（GUI 等结构化动作可由集成方标注），但外发/可执行落地
    # 属于命令文本层面的事实，hint=low 不能把它压回放行。
    hint = action.metadata.get("risk_hint")
    if hint in (RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW):
        return _max_risk(RiskLevel(hint), uplift)

    risk = _max_risk(_base_risk(atype), uplift)
    if risk == RiskLevel.HIGH:
        return risk
    # 只读动作不做关键词抬级，避免"查看 rm -rf 说明"这类描述触发无谓确认
    if atype in (ActionType.READ, ActionType.GUI):
        return risk

    if any(k in text for k in _HIGH_KEYWORDS):
        return RiskLevel.HIGH
    if risk == RiskLevel.LOW and any(k in text for k in _MEDIUM_KEYWORDS):
        return RiskLevel.MEDIUM
    return risk


_RISK_ORDER = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}


def _max_risk(a: RiskLevel, b: RiskLevel) -> RiskLevel:
    """取两者中更高的风险级（"只抬不降"的统一入口）。"""
    return a if _RISK_ORDER[a] >= _RISK_ORDER[b] else b


def risk_name(risk: RiskLevel) -> str:
    return _RISK_NAMES.get(risk, risk.value)

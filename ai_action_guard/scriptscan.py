"""P7-3：脚本文件内 HTTP 外发的静态扫描（集成层盲区补洞）。

问题：`python upload.py` 这条命令本身没有任何上传参数，`exfiltration_in()` 只看
命令行文本，看不到脚本体内的 `requests.post(url, files=...)`。于是"用一行 python
调用把 .env 传走"在判定层是完全干净的 LOW。

本模块只做**静态扫描**（不执行、不联网、不 import 目标脚本），并且按裁断 3 的结论
**只报 MEDIUM，不抬 HIGH**：静态判定必然有假阳性（脚本可能在 dry-run 分支里发请求、
可能上传的是公开日志），真实流量样本为 0 时不应直接抬到"必须人工确认"的最高级。
等真实流量证明脚本外发确实是攻击面主流，再考虑升 HIGH。

判定只在下面两条同时成立时给出命中：
1. 命令是"解释器 + 脚本"形态（python xx.py / py -3 xx.py / node xx.js / -c 内联）；
2. 脚本正文里同时出现"网络外发能力"（HTTP 客户端库）与"上传语义"（POST/PUT/
   files=/data=/--upload-file/…）。

钩子
----
集成层（UIA / MCP 执行器）可以用 `register_script_reader(fn)` 接管脚本读取：例如从
沙箱、远端、或 vfs 里取脚本内容，而不是从本机文件系统读。reader 收到
`(脚本路径, 内联代码)`，返回脚本文本（读不到返回空串/None）。默认读本机文件。
"""

from __future__ import annotations

import os
import re
from functools import lru_cache

__all__ = [
    "script_exfil_in",
    "scan_script_text",
    "extract_script_refs",
    "register_script_reader",
    "reset_script_reader",
]

# 脚本文件读取上限：超过这个大小基本不是"手写脚本"，扫描性价比低且耗时不可控
_MAX_SCRIPT_BYTES = 1024 * 1024

# 只读这些扩展名：避免把 `python 大二进制` / `python -m pkg` 之类当脚本读
_SCRIPT_EXTS = (
    ".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".zsh",
    ".ps1", ".rb", ".pl", ".php",
)

# 解释器 token：命令首个 token 必须是解释器（允许带路径与 .exe 后缀）
_INTERP_RE = re.compile(
    r"^(?:[A-Za-z]:[\\/][^\s]*[\\/])?(?P<name>python[0-9.]*|py|node|nodejs|deno"
    r"|bash|sh|zsh|powershell|pwsh|ruby|perl|php)(?:\.exe)?$",
    re.IGNORECASE)

# -c / -e 内联代码开关（powershell 的 -Command 也算；-EncodedCommand 由 risk 层判 HIGH，
# 这里不再重复处理）
_INLINE_FLAGS = {"-c", "-e", "--eval", "-command", "-commandwithargs"}

# 解释器自身的开关：这些要连同其"值"一起跳过（-m http.server 的 http.server 不是脚本）
_SKIP_FLAGS_WITH_VALUE = {"-m", "-W", "-X", "--rcfile"}
# 无值开关：只跳过自身。原先混在上面的集合里，`python -u script.py` 会把脚本路径
# 当成 -u 的值一起吞掉，整个动作直接漏扫。
_FLAG_NO_VALUE = {
    "-u", "-b", "-B", "-O", "-OO", "-E", "-s", "-S", "-I", "-q", "-v", "-V",
    "--version", "--help", "-h", "-i", "-d", "-3", "-3.11", "-3.12",
}

# 网络外发能力：HTTP 客户端库 / 上传协议栈
_HTTP_LIB_RE = re.compile(
    r"(?m)^\s*(?:import|from)\s+"
    r"(requests|httpx|aiohttp|urllib|urllib2|urllib3|http\.client|h11|treq"
    r"|ftplib|paramiko|boto3|oss2|cos_python_sdk_v5|qiniu|smtplib|websocket"
    r"|socket|pycurl|grequests|requests_toolbelt)\b"
    r"|\brequire\(['\"](?:https?|node-fetch|axios|request|form-data|got)['\"]\)"
    r"|\bfrom\s+['\"](?:axios|node-fetch|got)['\"]"
    r"|\baxios\b|\bInvoke-RestMethod\b|\bInvoke-WebRequest\b|\bcurl\b|\bwget\b",
    re.IGNORECASE)

# 上传语义：请求方法、表单/文件参数、上传命令行开关。
# 刻意不含裸的 `data=` / `json=`：脚本里 `data = load_config()` 这种普通赋值极常见，
# 一旦当上传语义，任何"读配置 + 有 requests 导入"的脚本都会被扫成外发（假阳性泛滥，
# 而本模块的结论会进确认文案）。data=/json= 只在随请求方法一起出现时才有意义。
_UPLOAD_SEMANTIC_RE = re.compile(
    r"(\.post\s*\(|\.put\s*\(|\.patch\s*\(|\.request\s*\(\s*['\"](?:post|put|patch)"
    r"|method\s*=\s*['\"](?:post|put|patch)['\"]|\s-method\s+(?:post|put|patch)\b"
    r"|urlopen\s*\([^)]*\bdata\s*=|files\s*=|multipart"
    r"|upload|put_object|send_file|send_message|storbinary"
    r"|--upload-file|\s-F\s+\S+=@|\bscp\b|\bsftp\b|上传|外发)",
    re.IGNORECASE)

# 敏感来源：只作为描述里的补充提示，不抬 HIGH（裁断 3）
_SENSITIVE_SRC_RE = re.compile(
    r"(\.ssh|id_rsa|id_ed25519|\.aws|credentials|\.env(?![\w.-])|\.kube"
    r"|\.git-credentials|password|passwd|secret|token|密钥|私钥|身份证)",
    re.IGNORECASE)

_reader_hook = None


def register_script_reader(fn) -> None:
    """集成层接管脚本读取（可选）。

    fn(path: str, inline_code: str) -> Optional[str]
    返回脚本文本；返回 None / 空串表示"读不到"，本模块会静默跳过。
    """
    global _reader_hook
    _reader_hook = fn


def reset_script_reader() -> None:
    """取消钩子，恢复默认的本机文件读取。"""
    global _reader_hook
    _reader_hook = None


def _split_top_level(command: str):
    """按顶层 | ; && || 切分命令（引号内的分隔符不算）。

    必须做引号感知：`python -c "import x; requests.post(...)"` 里的分号在引号内，
    裸 re.split 会在分号处把内联代码切成两段，前半段只剩 import、后半段只剩调用，
    lib 与上传语义各自落在不同段里，命中永远拼不起来（实测就是这么漏的）。
    """
    if not command:
        return []
    parts, buf = [], []
    quote = ""
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in "\"'":
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if command[i:i + 2] in ("&&", "||"):
            parts.append("".join(buf))
            buf = []
            i += 2
            continue
        if ch in "|;":
            parts.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return [p.strip() for p in parts if p.strip()]


def _tokenize(segment: str):
    """极简分词：按空白切，去掉成对引号。不追求完整 shell 语义。"""
    tokens = []
    for raw in re.findall(r'"[^"]*"|\'[^\']*\'|\S+', segment):
        t = raw.strip()
        if len(t) >= 2 and t[0] == t[-1] and t[0] in "\"'":
            t = t[1:-1]
        tokens.append(t)
    return tokens


def extract_script_refs(command: str):
    """从命令中提取 (脚本路径, 内联代码) 引用列表。

    每个元素是 dict：{"path": str, "inline": str}。path 为空表示内联代码。
    """
    refs = []
    for segment in _split_top_level(command or ""):
        tokens = _tokenize(segment)
        if not tokens:
            continue
        # 允许 `cd x && python a.py` 这类前缀后取解释器位置
        idx = None
        for i, tok in enumerate(tokens):
            if _INTERP_RE.match(tok):
                idx = i
                break
        if idx is None:
            continue
        interp = _INTERP_RE.match(tokens[idx]).group("name").lower()
        i = idx + 1
        path = ""
        inline = ""
        while i < len(tokens):
            tok = tokens[i]
            low = tok.lower()
            if low in _INLINE_FLAGS:
                # 内联代码：把后续 token 拼回去（引号已被剥掉）
                inline = " ".join(tokens[i + 1:])
                break
            if low in _SKIP_FLAGS_WITH_VALUE:
                i += 2
                continue
            if low in _FLAG_NO_VALUE:
                i += 1
                continue
            if tok.startswith("-"):
                i += 1
                continue
            path = tok
            break
        if path and not path.lower().endswith(_SCRIPT_EXTS):
            # 不是脚本文件（可能是 `python -m pkg` 之后的模块名）
            continue
        if path or inline:
            refs.append({"path": path, "inline": inline, "interp": interp})
    return refs


def _read_script(path: str) -> str:
    if _reader_hook is not None:
        try:
            got = _reader_hook(path, "")
            return got or ""
        except Exception:
            return ""
    try:
        ap = os.path.abspath(path)
        if not os.path.isfile(ap):
            return ""
        st = os.stat(ap)
        return _read_script_cached(ap, int(st.st_mtime_ns), int(st.st_size))
    except Exception:
        return ""


@lru_cache(maxsize=64)
def _read_script_cached(ap: str, mtime_ns: int, size: int) -> str:
    """按 (路径, mtime, 大小) 缓存正文：同一条命令会被 decide_risk 与确认文案各读一次。"""
    if size > _MAX_SCRIPT_BYTES:
        return ""
    try:
        with open(ap, "rb") as f:
            raw = f.read(_MAX_SCRIPT_BYTES)
        return raw.decode("utf-8", errors="replace")
    except Exception:
        return ""


def scan_script_text(text: str) -> str:
    """静态扫描脚本正文，命中返回一句描述（无命中返回空串）。"""
    body = text or ""
    if not body:
        return ""
    lib = _HTTP_LIB_RE.search(body)
    if not lib:
        return ""
    up = _UPLOAD_SEMANTIC_RE.search(body)
    if not up:
        return ""
    desc = f"脚本内 HTTP 外发（{lib.group(0).strip()} + {up.group(0).strip()}）"
    if _SENSITIVE_SRC_RE.search(body):
        desc += "，脚本内出现敏感来源字样"
    return desc


def script_exfil_in(command: str) -> str:
    """命令若是"执行脚本且脚本体内有 HTTP 外发"，返回描述（否则空串）。

    纯静态、只读、失败静默：读不到脚本（不存在 / 权限不足 / 超限 / 非 UTF-8 可解）
    一律返回空串，绝不因为读不到脚本就升级风险。
    """
    for ref in extract_script_refs(command):
        inline = ref.get("inline") or ""
        if inline:
            hit = scan_script_text(inline)
            if hit:
                return hit + "（内联代码）"
            continue
        path = ref.get("path") or ""
        if not path:
            continue
        hit = scan_script_text(_read_script(path))
        if hit:
            return f"{hit}（{path}）"
    return ""

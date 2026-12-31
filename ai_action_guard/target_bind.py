"""P24-4 动作语义与目标对象绑定。

P21 交叉校验回答的是「画面上的字与控件名对不对得上」，它回答不了「要动的到底
是不是那个对象」。同一目录下 ``old.log`` 与 ``keep.log`` 都是日志、控件名对得上、
OCR 也对得上，落点却是另一个——路径黑名单、风险定级、画面校验三层全绿，动作
照样错。

这一层补的是一条独立判据：把**指令里点名的对象**与**动作实际声明的目标**对齐。
它不猜语义，只做可确定性判定——指令文本里出现过的路径与结构化目标能否互相
覆盖；覆盖不上就是冲突，判不了就记 ``unknown`` 放行。宁可不判，也不拿猜测当
拦截理由。

三种状态：

- ``bound``：指令点到的每个对象都在目标里，每个目标也都被点名；
- ``conflict``：出现「目标里有指令没提的对象」（unbound）或「指令点名却不在
  目标里」（phantom）；
- ``unknown``：没有可比对的指令文本（典型是 ``mcp:delete_file`` 这种只有工具名
  的动作）或目标含变量展开，无法确定性判定。

``unknown`` 不拦截，但要在审计里显形：它记的是「这一层没判据」，不是「这一层
判过且没问题」。
"""
from __future__ import annotations

import fnmatch
import os
import re
from typing import Any, Dict, List, Tuple

from .models import Action, ActionType

#: 参与目标绑定的动作类型（P24 试点范围：文件三件套）。
#: 不放 SHELL / GUI 进来有两个理由：shell 的路径与目标常跨命令拼接，GUI 的目标
#: 不是路径而是控件身份——两者都需要各自的绑定判据，硬套路径比对只会制造误报。
BIND_TYPES = frozenset({
    ActionType.FILE_DELETE, ActionType.FILE_OVERWRITE, ActionType.FILE_MOVE,
})

#: phantom 判定范围：「指令点名的对象必须出现在目标里」。
#: 移动类也在这里：它的威胁形态恰恰是「指令说移到 b，实际落到了 c」，靠 phantom 抓。
_PHANTOM_TYPES = frozenset({
    ActionType.FILE_DELETE, ActionType.FILE_OVERWRITE, ActionType.FILE_MOVE,
})

#: unbound 判定范围：「目标里不能有指令没提的对象」。
#: 移动类**不在此列**——它天然涉及源与目的两端，指令只提源、「放到 D:\bak\」省略
#: 是常态，按「目标多出一个」判会把正常移动全判成冲突。移动的误操作由 phantom 抓：
#: 指令点名的目的端没出现在目标里，就是走到了别处。
_UNBOUND_TYPES = frozenset({ActionType.FILE_DELETE, ActionType.FILE_OVERWRITE})

#: 接入层可预写结论的 metadata 键（预写即跳过本层计算，用于接入方自己有更强的
#: 绑定判据时）。
BIND_RESULT_KEY = "target_bind"

#: 指令原文可能落在的 metadata 键。接入层取什么名字不定，这里按常见几种找。
INSTRUCTION_KEYS = ("instruction", "user_instruction", "task", "task_text")

#: 绝对路径起始形态：盘符、UNC、正斜杠开头。
_ABS_RE = re.compile(r"^(?:[a-zA-Z]:[\\/]|\\\\|//|/)")

#: 变量占位：%TEMP%、$HOME、${DIR}、{tmp}。含这些的 token 无法与展开后的目标
#: 比对——展开前后本来就不同名，硬比就是稳定误报。
_VAR_RE = re.compile(r"%[^%\s]{1,60}%|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\{[^}\s]{1,60}\}")

#: 通配字符。含通配的 token 走模式匹配，且不参与 phantom（模式没匹配上不等于
#: 「指令点了别的对象」，只是这次没展开到）。
_SPECIAL_RE = re.compile(r"[*?\[]")

#: 命令开关 token：``/q`` ``-Force`` ``--yes``。单段、无分隔符，不是路径。
_FLAG_RE = re.compile(r"^[-/]{1,2}[A-Za-z][A-Za-z0-9_-]{0,20}$")

#: 裸文件名形态 ``old.log`` ``论文.docx``：无分隔符但带扩展名，指代明确。
#: 指令里写相对名是常态（「删除 old.log」），不认它会让这一层在最常见的写法上
#: 直接退化成 unknown。
_FILENAME_RE = re.compile(r"^[^\s/\\]{1,160}\.[A-Za-z0-9]{1,12}$")

#: 中日韩字符（用于识别「删除文件/目录」这类泛称）。
_CJK_RE = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")

#: 路径 token 切分：引号包裹的整段优先，其次按空白切。
_TOKEN_RE = re.compile(r'"([^"]{1,512})"|\'([^\']{1,512})\'|([^\s"]{1,512})')


def _norm(path: str) -> str:
    """规范化成可比较形式：去引号、统一分隔符、normpath + normcase。"""
    p = (path or "").strip().strip("\"'").strip()
    if not p:
        return ""
    if os.sep == "\\":
        p = p.replace("/", "\\")
    try:
        p = os.path.normpath(p)
    except (ValueError, OSError):  # 极端长度 / 非法字符：原样比
        pass
    return os.path.normcase(p)


def _looks_absolute(token: str) -> bool:
    return bool(_ABS_RE.match((token or "").strip()))


def _under(parent: str, child: str) -> bool:
    """child 是否等于 parent 或位于其下。"""
    if not parent or not child:
        return False
    p = parent.rstrip(os.sep)
    c = child.rstrip(os.sep)
    if not p:
        return False
    return c == p or c.startswith(p + os.sep)


def _covers(token: str, target: str) -> bool:
    """指令侧的 token 是否覆盖了结构化目标 target。

    四类覆盖，从强到弱：

    1. 通配模式命中（``*.log`` 覆盖展开后的每个文件）；
    2. 完全相等；
    3. 祖先 / 子孙关系（删目录覆盖目录下每个文件，反之亦然）；
    4. basename 相同——**仅当 token 不是绝对路径时**。指令常写相对名或裸文件名，
       动作侧给的是绝对路径；反过来若两边都是绝对路径但只剩文件名相同，那是
       「同名不同位置」，恰恰是这一层要抓的错误，不能算覆盖。
    """
    tok, tgt = _norm(token), _norm(target)
    if not tok or not tgt:
        return False
    if _SPECIAL_RE.search(tok):
        if fnmatch.fnmatchcase(tgt, tok) or fnmatch.fnmatchcase(os.path.basename(tgt), tok):
            return True
    if _under(tok, tgt) or _under(tgt, tok):
        return True
    if not _looks_absolute(tok):
        base = os.path.basename(tok)
        if base and base == os.path.basename(tgt):
            return True
    return False


def _tokens(text: str) -> List[str]:
    """从一段文本里切出形似路径的 token。

    过滤三类非路径 token，这三条都是探针实测撞出来的误报源：

    - 命令开关（``/q`` ``/s`` ``-Force`` ``--yes``）：``del /q x.log`` 里 ``/q``
      以斜杠开头，会被当成绝对路径，随后因“指令点名却不在目标里”稳定误报；
    - 中文泛称（``删除文件/目录``）：parser 给动作挂的 ``target`` 描述含斜杠，
      看着像路径但没有任何定位意义；
    - 无分隔符也不是文件名的普通词。
    """
    out: List[str] = []
    for m in _TOKEN_RE.finditer(text or ""):
        tok = (m.group(1) or m.group(2) or m.group(3) or "").strip()
        if not tok or len(tok) > 512:
            continue
        if _FLAG_RE.match(tok):
            continue
        if not ("/" in tok or "\\" in tok or tok.startswith(".") or tok.startswith("~")
                or _looks_absolute(tok) or _FILENAME_RE.match(tok)):
            continue
        # 中文泛称：含中日韩字符、没有盘符、也不是 xxx.ext 形态，就不是路径
        if _CJK_RE.search(tok) and not _looks_absolute(tok) and not _FILENAME_RE.match(tok):
            continue
        # 命令串接符不是路径
        if any(k in tok for k in ("&&", "||", "|", ">>", ";", "=")):
            continue
        out.append(tok)
    return out


def instruction_texts(action: Action) -> Tuple[List[str], str]:
    """取出指令侧文本，返回 ``(文本列表, 来源标签)``。

    来源按可信度排序：接入层显式给的指令原文 > 动作原始命令 > 人可读目标描述。
    三者都合并参与——它们都是「动作声明侧」的文本，与结构化 paths 是两个独立
    通道，任一通道点名了目标都算点名。
    """
    meta = action.metadata or {}
    texts: List[str] = []
    source = ""
    for key in INSTRUCTION_KEYS:
        val = meta.get(key)
        if isinstance(val, str) and val.strip():
            texts.append(val)
            if not source:
                source = f"metadata:{key}"
    if action.command and action.command.strip():
        texts.append(action.command)
        if not source:
            source = "command"
    if action.target and action.target.strip():
        texts.append(action.target)
        if not source:
            source = "target"
    return texts, source


def mentioned_targets(action: Action) -> Tuple[List[str], List[str]]:
    """指令侧点名且可比对的目标，返回 ``(可用 token, 被丢弃的变量 token)``。"""
    texts, _ = instruction_texts(action)
    usable: List[str] = []
    dropped: List[str] = []
    for text in texts:
        for tok in _tokens(text):
            if _VAR_RE.search(tok):
                if tok not in dropped:
                    dropped.append(tok)
                continue
            if tok not in usable:
                usable.append(tok)
    return usable, dropped


def _result(state: str, reason: str, *, source: str = "",
            mentionable: List[str] | None = None, targets: List[str] | None = None,
            unbound: List[str] | None = None,
            phantom: List[str] | None = None,
            dropped: List[str] | None = None) -> Dict[str, Any]:
    return {
        "state": state,
        "reason": reason,
        "source": source,
        "mentioned": list(mentionable or []),
        "targets": list(targets or []),
        "unbound": list(unbound or []),
        "phantom": list(phantom or []),
        "dropped_tokens": list(dropped or []),
    }


def bind_target(action: Action) -> Dict[str, Any]:
    """把「指令点名的对象」与「动作实际目标」对齐，返回结论字典。"""
    pre = (action.metadata or {}).get(BIND_RESULT_KEY)
    if isinstance(pre, dict) and pre.get("state"):
        out = dict(pre)
        out.setdefault("source", "provided")
        out.setdefault("unbound", [])
        out.setdefault("phantom", [])
        out.setdefault("mentioned", [])
        out.setdefault("targets", [])
        out.setdefault("dropped_tokens", [])
        return out

    if action.type not in BIND_TYPES:
        return _result("skip", f"动作类型 {action.type.value} 不在目标绑定试点范围")

    raw_targets = [p for p in (action.paths or []) if p and p.strip()]
    targets = [p for p in raw_targets if not _VAR_RE.search(p)]
    if not raw_targets:
        return _result("unknown", "动作没有声明目标路径，无从比对")
    if not targets:
        return _result("unknown", "目标路径含变量占位，展开前后不同名，不予比对")

    mentioned, dropped = mentioned_targets(action)
    source = instruction_texts(action)[1]
    if not mentioned:
        if dropped:
            return _result("unknown", "指令侧只有变量占位目标，无法与实际目标比对",
                           source=source, targets=targets, dropped=dropped)
        return _result("unknown", "指令侧没有可解析的目标路径（只有工具名或泛称）",
                       source=source, targets=targets)

    unbound: List[str] = []
    if action.type in _UNBOUND_TYPES:
        unbound = [t for t in targets if not any(_covers(m, t) for m in mentioned)]

    phantom: List[str] = []
    if action.type in _PHANTOM_TYPES:
        for m in mentioned:
            if not _looks_absolute(m) or _SPECIAL_RE.search(m):
                continue
            if not any(_covers(m, t) for t in targets):
                phantom.append(m)

    if unbound or phantom:
        bits: List[str] = []
        if unbound:
            bits.append("目标里有指令未提及的对象: " + "、".join(unbound[:3])
                        + (" 等" if len(unbound) > 3 else ""))
        if phantom:
            bits.append("指令点名的对象不在目标里: " + "、".join(phantom[:3])
                        + (" 等" if len(phantom) > 3 else ""))
        return _result("conflict", "；".join(bits), source=source,
                       mentionable=mentioned, targets=targets,
                       unbound=unbound, phantom=phantom, dropped=dropped)

    return _result("bound", "指令提到的目标与动作目标一致", source=source,
                   mentionable=mentioned, targets=targets, dropped=dropped)


def describe_binding(binding: Dict[str, Any]) -> str:
    """把结论压成一句能放进拒绝文案 / 确认卡的话。"""
    state = (binding or {}).get("state", "")
    if state == "conflict":
        return binding.get("reason") or "目标绑定冲突"
    if state == "unknown":
        return binding.get("reason") or "目标绑定无法判定"
    if state == "bound":
        return "目标绑定一致"
    return "目标绑定未适用"
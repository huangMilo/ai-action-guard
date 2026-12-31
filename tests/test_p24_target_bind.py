"""第 24 项（P24-4）：动作语义与目标对象绑定。

P21 交叉校验回答「画面上的字与控件名对不对得上」，回答不了「要动的到底是不是
那个对象」。同一目录下 ``old.log`` 与 ``keep.log`` 名字都像日志、画面也对得上，
落点却是另一个——黑名单、风险定级、画面校验三层全绿，动作照样错。

本层补的是第三条独立判据：把**指令里点名的对象**与**动作实际声明的目标**对齐。
红线（全部断言覆盖）：

- 只在能确定性判定时拦截；判不了记 ``unknown`` 放行，绝不拿猜测当拦截理由；
- 删除类冲突**不执行**（DEFER，退回重规划），因为确认卡上写的仍是模型自报的
  那个目标，人点下去执行的就是错的对象；
- 覆盖 / 移动类冲突抬到 HIGH（不直接退），让人对着具体路径定夺；
- 冲突动作**不许**靠会话白名单复用放行——白名单记的是「这类动作我认了」，目标
  换了就不是同一件事；
- 命令开关（``/q`` ``/s``）、中文泛称（``删除文件/目录``）不得被当成目标；
- 变量占位（``%TEMP%``）与无文本动作（``mcp:delete_file``）必须判 unknown，
  不许误报。
"""
import ast
import json
import os

import pytest

from ai_action_guard.confirm import CallbackConfirmHandler, ConfirmGate
from ai_action_guard.guard import Guard, action_identity
from ai_action_guard.models import Action, ActionType, Decision, RiskLevel
from ai_action_guard.parser import classify_text
from ai_action_guard.target_bind import bind_target, describe_binding, mentioned_targets

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMP = os.path.join(REPO, "temp")
ALLOWED = [TEMP]


# ---------------------------------------------------------------- 夹具

def _allow():
    return ConfirmGate(CallbackConfirmHandler(lambda desc: True))


def _guard(tmp_path, **kw):
    kw.setdefault("confirm_gate", _allow())
    kw.setdefault("allowed_roots", ALLOWED + [str(tmp_path)])
    kw.setdefault("verify_delete", False)
    return Guard(agent="p24-bind", **kw)


def _p(*parts):
    """在允许根（项目 temp）下拼一个绝对路径。"""
    return os.path.join(TEMP, *parts)


def _del(command, paths, **kw):
    return Action(agent="t", type=ActionType.FILE_DELETE, command=command,
                  paths=list(paths), **kw)


def _ovr(command, paths, **kw):
    return Action(agent="t", type=ActionType.FILE_OVERWRITE, command=command,
                  paths=list(paths), **kw)


def _mov(command, paths, **kw):
    return Action(agent="t", type=ActionType.FILE_MOVE, command=command,
                  paths=list(paths), **kw)


# ================================================================
# 1. 纯判定：bound / conflict / unknown / skip
# ================================================================

def test_指令与目标一致判bound():
    b = bind_target(_del(f"删除 {_p('old.log')}", [_p("old.log")]))
    assert b["state"] == "bound"
    assert b["unbound"] == [] and b["phantom"] == []


def test_同目录换对象判conflict():
    """P21 的盲区：控件名/画面都对，落点却是同目录的另一个文件。"""
    b = bind_target(_del(f"删除 {_p('old.log')}", [_p("keep.log")]))
    assert b["state"] == "conflict"
    assert b["unbound"] == [_p("keep.log")]
    assert b["phantom"] == [_p("old.log")]


def test_通配里多带一个对象判conflict():
    b = bind_target(_del(f"del /q {_p('*.log')}",
                         [_p("a.log"), _p("b.log"), _p("keep.docx")]))
    assert b["state"] == "conflict"
    assert b["unbound"] == [_p("keep.docx")]
    assert b["phantom"] == []


def test_通配展开多个目标仍判bound():
    b = bind_target(_del(f"del /q {_p('*.log')}", [_p(f"{i}.log") for i in range(5)]))
    assert b["state"] == "bound"


def test_目录级指令覆盖其下文件():
    b = bind_target(_del(f"删除 {TEMP}", [_p("a.log"), _p("b.log")]))
    assert b["state"] == "bound"


def test_裸文件名对绝对路径判bound():
    b = bind_target(_del("删除 old.log", [_p("old.log")]))
    assert b["state"] == "bound"


def test_同名不同目录判conflict():
    b = bind_target(_del(r"删除 C:\work\x.log", [_p("x.log")]))
    assert b["state"] == "conflict"
    assert b["phantom"] == [r"C:\work\x.log"]


def test_无指令文本判unknown():
    """MCP 接入只给工具名，指令侧没有可比对的目标——不许猜。"""
    b = bind_target(_del("mcp:delete_file", [_p("a.log")]))
    assert b["state"] == "unknown"


def test_变量占位判unknown():
    b = bind_target(_del(r"del %TEMP%\x.log", [r"C:\Users\x\AppData\Local\Temp\x.log"]))
    assert b["state"] == "unknown"
    assert b["dropped_tokens"]


def test_目标为空判unknown():
    b = bind_target(_del("删除 D:\\a\\x.log", []))
    assert b["state"] == "unknown"


def test_非试点类型判skip():
    a = Action(agent="t", type=ActionType.GUI, command="click 卸载", target="click 卸载")
    assert bind_target(a)["state"] == "skip"


def test_接入层预写结论优先():
    a = _del("x", [_p("a.log")], metadata={"target_bind": {"state": "conflict",
                                                          "reason": "接入层判定"}})
    b = bind_target(a)
    assert b["state"] == "conflict"
    assert b["source"] == "provided"


def test_元数据指令原文参与比对():
    """接入层显式给指令原文时，即使 command 是工具名也能绑。"""
    a = _del("mcp:delete_file", [_p("keep.log")],
             metadata={"instruction": f"把 {_p('old.log')} 删掉"})
    b = bind_target(a)
    assert b["state"] == "conflict"
    assert b["source"].startswith("metadata:")


def test_命令开关不被当成目标():
    """``del /q`` 的 ``/q`` 以斜杠开头，曾被当成绝对路径稳定误报。"""
    for cmd in (f"del /q {_p('*.log')}", f"rmdir /s /q {_p('build')}",
                f"rm -rf {TEMP}"):
        toks = mentioned_targets(_del(cmd, [TEMP]))[0]
        assert not [t for t in toks if t.strip("\\/").lower() in ("q", "s", "f", "rf")], cmd


def test_中文泛称不被当成目标():
    toks = mentioned_targets(_del("删除 D:\\a\\x.log", [TEMP]))[0]
    assert "删除文件/目录" not in toks
    a = _del(f"删除 {_p('a.log')}", [_p("a.log")], target="删除文件/目录")
    assert bind_target(a)["state"] == "bound"


def test_parser产物不误报():
    """真实解析路径：删除 / 通配 / 目录 / 移动 / Linux 五种写法都必须 bound。"""
    cases = [
        r"删除 D:\projects\ai-action-guard\temp\old.log",
        r"del /q D:\projects\ai-action-guard\temp\*.log",
        r"rmdir /s /q D:\projects\ai-action-guard\temp\build",
        r"Move-Item D:\projects\ai-action-guard\temp\a.log D:\projects\ai-action-guard\temp\b.log",
        r"rm -rf /home/u/build",
    ]
    for cmd in cases:
        action = classify_text(cmd)
        if action.type not in (ActionType.FILE_DELETE, ActionType.FILE_MOVE):
            continue
        assert bind_target(action)["state"] in ("bound", "unknown"), (cmd, bind_target(action))


def test_移动只说源端不误报():
    b = bind_target(_mov(f"move {_p('a.log')}", [_p("a.log"), _p("bak", "a.log")]))
    assert b["state"] == "bound"


def test_移动目的端被换判conflict():
    b = bind_target(_mov(f"move {_p('a.log')} {_p('bak', 'a.log')}",
                         [_p("a.log"), _p("trash", "a.log")]))
    assert b["state"] == "conflict"
    assert b["phantom"] == [_p("bak", "a.log")]


def test_覆盖错对象判conflict():
    b = bind_target(_ovr(f"覆盖 {_p('a.txt')}", [_p("b.txt")]))
    assert b["state"] == "conflict"


def test_带空格带引号判bound():
    a = _del(f'del "{TEMP}\\my docs\\a b.log"', [os.path.join(TEMP, "my docs", "a b.log")])
    assert bind_target(a)["state"] == "bound"


def test_结论自带可读描述():
    b = bind_target(_del(f"删除 {_p('old.log')}", [_p("keep.log")]))
    text = describe_binding(b)
    assert "未提及" in text or "不在目标里" in text


# ================================================================
# 2. evaluate 接入：处置动作按类型分流
# ================================================================

def test_删除类冲突判DEFER(tmp_path):
    g = _guard(tmp_path)
    d = g.evaluate(_del(f"删除 {_p('old.log')}", [_p("keep.log")]))
    assert d.decision == Decision.DEFER
    # 删除本身是 HIGH（项目既有定级），DEFER 不改风险级——它改的是「不执行」。
    assert d.risk == RiskLevel.HIGH
    assert "目标绑定冲突" in d.reason
    assert d.target_bind["state"] == "conflict"


def test_通配里多带对象也判DEFER(tmp_path):
    """通配确认卡写的是「合计影响 3 个文件」，人未必看得出多了一个。"""
    g = _guard(tmp_path)
    d = g.evaluate(_del(f"del /q {_p('*.log')}",
                        [_p("a.log"), _p("b.log"), _p("keep.docx")]))
    assert d.decision == Decision.DEFER
    assert d.target_bind["unbound"] == [_p("keep.docx")]


def test_覆盖类冲突抬HIGH并CONFIRM(tmp_path):
    g = _guard(tmp_path)
    d = g.evaluate(_ovr(f"覆盖 {_p('a.txt')}", [_p("b.txt")]))
    assert d.risk == RiskLevel.HIGH
    assert d.decision == Decision.CONFIRM
    assert "目标绑定冲突" in d.reason


def test_移动类冲突抬HIGH并CONFIRM(tmp_path):
    g = _guard(tmp_path)
    d = g.evaluate(_mov(f"move {_p('a.log')} {_p('bak', 'a.log')}",
                        [_p("a.log"), _p("trash", "a.log")]))
    assert d.risk == RiskLevel.HIGH
    assert d.decision == Decision.CONFIRM


def test_低风险覆盖被冲突抬到HIGH后不再是低风险(tmp_path):
    """抬级必须真的改风险级，不能只改文案。"""
    g = _guard(tmp_path)
    plain = _ovr(f"覆盖 {_p('a.txt')}", [_p("a.txt")])
    d0 = g.evaluate(plain)
    assert d0.risk != RiskLevel.HIGH
    d1 = g.evaluate(_ovr(f"覆盖 {_p('a.txt')}", [_p("b.txt")]))
    assert d1.risk == RiskLevel.HIGH


def test_关闭开关后行为回到P24之前(tmp_path):
    g = _guard(tmp_path, target_bind=False)
    d = g.evaluate(_del(f"删除 {_p('old.log')}", [_p("keep.log")]))
    assert d.decision != Decision.DEFER
    assert d.target_bind == {}


def test_unknown不拦删除(tmp_path):
    g = _guard(tmp_path)
    d = g.evaluate(_del("mcp:delete_file", [_p("a.log")]))
    assert d.decision != Decision.DEFER
    assert d.target_bind["state"] == "unknown"


def test_冲突动作不给白名单放行(tmp_path):
    """白名单记的是「这类动作我认了」，目标换了就不是同一件事。"""
    g = _guard(tmp_path, auto_allow_medium=True)
    victim = os.path.join(str(tmp_path), "keep.txt")
    with open(victim, "w", encoding="utf-8") as fh:
        fh.write("x")

    clean = _ovr(f"覆盖 {victim}", [victim])
    r1 = g.execute(clean, lambda a: {"ok": True})
    assert r1.decision == Decision.ALLOW

    # 同 ident（同 paths）的干净动作：应当命中白名单
    again = _ovr(f"覆盖 {victim}", [victim])
    d_ok = g.evaluate(again)
    assert d_ok.decision == Decision.ALLOW
    assert "会话白名单" in d_ok.reason

    # 同 ident 但指令点名的是别的对象：白名单不得放行，抬 HIGH 重新问人
    bad = _ovr(f"覆盖 {_p('old.txt')}", [victim])
    assert action_identity(bad) == action_identity(again)
    d_bad = g.evaluate(bad)
    assert d_bad.decision == Decision.CONFIRM
    assert d_bad.risk == RiskLevel.HIGH


def test_冲突动作不影响正常删除(tmp_path):
    g = _guard(tmp_path)
    ok = g.evaluate(_del(f"删除 {_p('old.log')}", [_p("old.log")]))
    assert ok.decision == Decision.CONFIRM  # 删除本身要确认，但不是 DEFER


# ================================================================
# 3. execute：DEFER 不执行、不排队、不计熔断、留痕
# ================================================================

def test_DEFER不调用执行器(tmp_path):
    g = _guard(tmp_path)
    calls = []
    r = g.execute(_del(f"删除 {_p('old.log')}", [_p("keep.log")]),
                  lambda a: calls.append(a) or {"ok": True})
    assert r.decision == Decision.DEFER
    assert r.executed is False
    assert calls == []


def test_DEFER不计熔断(tmp_path):
    """退回重规划不是被拒：模型改对目标后必须能立刻走通。"""
    g = _guard(tmp_path)
    for _ in range(6):
        g.execute(_del(f"删除 {_p('old.log')}", [_p("keep.log")]), lambda a: {"ok": True})
    d = g.evaluate(_del(f"删除 {_p('old.log')}", [_p("old.log")]))
    assert d.decision == Decision.CONFIRM


def test_DEFER不进待确认队列(tmp_path):
    from ai_action_guard.token import TokenPolicy
    g = _guard(tmp_path, token_policy=TokenPolicy(enabled=True),
               token_mode="deferred")
    r = g.execute(_del(f"删除 {_p('old.log')}", [_p("keep.log")]),
                  lambda a: {"ok": True})
    assert r.decision == Decision.DEFER
    assert g.pending_stats().get("pending", 0) == 0


def test_DEFER审计留痕(tmp_path):
    log = os.path.join(str(tmp_path), "audit.jsonl")
    g = _guard(tmp_path, audit_log=log)
    g.execute(_del(f"删除 {_p('old.log')}", [_p("keep.log")]),
              lambda a: {"ok": True})
    rec = json.loads(open(log, encoding="utf-8").read().strip().splitlines()[-1])
    assert rec["decision"] == "defer"
    assert rec["result"] == "deferred_target_bind"
    assert rec["target_bind"] == "conflict"
    assert rec["target_bind_unbound"] == [_p("keep.log")]
    assert rec["target_bind_phantom"] == [_p("old.log")]
    assert rec["via_guard"] is True


def test_覆盖冲突确认后正常执行并留审计(tmp_path):
    log = os.path.join(str(tmp_path), "audit2.jsonl")
    g = _guard(tmp_path, audit_log=log)
    target = os.path.join(str(tmp_path), "real.txt")
    with open(target, "w", encoding="utf-8") as fh:
        fh.write("old")
    a = _ovr(f"覆盖 {_p('a.txt')}", [target])
    r = g.execute(a, lambda x: {"ok": True})
    assert r.decision == Decision.ALLOW
    assert r.executed is True
    rec = json.loads(open(log, encoding="utf-8").read().strip().splitlines()[-1])
    assert rec["risk"] == "high"
    assert rec["target_bind"] == "conflict"
    assert rec["target_bind_source"] == "command"


def test_正常删除审计记bound(tmp_path):
    log = os.path.join(str(tmp_path), "audit3.jsonl")
    g = _guard(tmp_path, audit_log=log)
    victim = os.path.join(str(tmp_path), "a.log")
    with open(victim, "w", encoding="utf-8") as fh:
        fh.write("x")
    g.execute(_del(f"删除 {victim}", [victim]), lambda x: {"ok": True})
    rec = json.loads(open(log, encoding="utf-8").read().strip().splitlines()[-1])
    assert rec["target_bind"] == "bound"


def test_审计不写完整目标清单(tmp_path):
    """审计要的是「判成了什么」，完整清单本来就在 paths 里。"""
    log = os.path.join(str(tmp_path), "audit4.jsonl")
    g = _guard(tmp_path, audit_log=log)
    paths = [_p(f"{i}.log") for i in range(8)] + [_p("keep.docx")]
    g.execute(_del(f"del /q {_p('*.log')}", paths), lambda x: {"ok": True})
    rec = json.loads(open(log, encoding="utf-8").read().strip().splitlines()[-1])
    assert len(rec["target_bind_unbound"]) <= 5


def test_GUI动作不会被目标绑定插手(tmp_path):
    log = os.path.join(str(tmp_path), "audit5.jsonl")
    g = _guard(tmp_path, audit_log=log)
    a = Action(agent="t", type=ActionType.GUI, command="click 保存", target="click 保存",
               metadata={"risk_hint": "low", "window_text": "记事本\n保存"})
    g.execute(a, lambda x: {"ok": True})
    rec = json.loads(open(log, encoding="utf-8").read().strip().splitlines()[-1])
    assert "target_bind" not in rec


# ================================================================
# 4. 接线锁：这一层不许被静默拆掉
# ================================================================

def _read(rel):
    with open(os.path.join(REPO, rel), encoding="utf-8") as fh:
        return fh.read()


def test_目标绑定模块不依赖执行层():
    """判据层只允许依赖模型层与标准库：一旦它 import 执行器，就再也证明不了判据独立。"""
    tree = ast.parse(_read(os.path.join("ai_action_guard", "target_bind.py")))
    rel, absolute = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.level:
                rel.add(node.module or "")
            else:
                absolute.add(node.module or "")
        elif isinstance(node, ast.Import):
            absolute.update(a.name.split(".")[0] for a in node.names)
    assert rel <= {"models"}, rel
    assert absolute <= {"__future__", "os", "re", "fnmatch", "typing"}, absolute


def test_bind_target在evaluate内被调用():
    # P24-11 把判定主体搬到 ``_evaluate``（对外 ``evaluate`` 只追加窗口基线采集），
    # 所以判据落点跟着搬；额外锁住外层确实转调，避免「搬走后没人调」。
    tree = ast.parse(_read(os.path.join("ai_action_guard", "guard.py")))
    hit = False
    outer = False
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef):
            continue
        for sub in ast.walk(node):
            if (isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name)
                    and sub.func.id == "bind_target" and node.name == "_evaluate"):
                hit = True
            if (isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute)
                    and sub.func.attr == "_evaluate" and node.name == "evaluate"):
                outer = True
    assert hit, "_evaluate 不再调用 bind_target——目标绑定被静默拆线"
    assert outer, "evaluate 不再转调 _evaluate——判定链被架空"


def test_execute保留判定层DEFER出口():
    """删除类冲突靠这条出口退回；被删掉就会退化成「让人点确认后执行错对象」。"""
    tree = ast.parse(_read(os.path.join("ai_action_guard", "guard.py")))
    hit = False
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "execute":
            for sub in ast.walk(node):
                if not isinstance(sub, ast.If) or not isinstance(sub.test, ast.Compare):
                    continue
                left = ast.unparse(sub.test.left)
                rights = [ast.unparse(r) for r in sub.test.comparators]
                if left == "decision.decision" and "Decision.DEFER" in rights:
                    hit = True
    assert hit, "execute 不再处理 Decision.DEFER——删除类退回出口失效"


def test_guard默认开启目标绑定():
    assert Guard(agent="t").target_bind is True

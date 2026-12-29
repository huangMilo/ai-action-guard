"""P2 无人值守上层任务切分：把长目标切成若干短段，每段重新看界面、重新决策。

为什么需要
----------
单次决策产出整条计划的成功率随步数指数衰减（单步实测 0.893：4 步 0.636、6 步 0.51）。
真机实测 7B 在 6 步链走到第 4 步时复读第 3 步的动作（同 op 同目标同值），被 drift
正确拦下——拦得没错，但整条计划因此终止，任务做不完。瓶颈在模型的长程规划跨度，
不在护栏判定。

所以不追求「一次问出更长的计划」，而是把上层目标切成段：
每段 ≤ SEG_MAX_STEPS 步，执行完重新取快照、重新决策下一段。模型的规划跨度始终落在
它能稳定完成的区间内，而护栏语义完全不变——每步仍旧独立走 Guard.execute，
跨段不累积授权、不复用上一段结论。

本模块只做纯逻辑（解析 / 签名 / 预算 / 终止判定），不碰 UIA、不碰执行器，
便于单测逐条锁住行为；执行编排在 UiaBridge.run_segments。

三条失败模式与对策
------------------
1. 复读上一段（最常见）：段级动作签名与上一段完全相同 → 判 no_progress 终止，
   不再重跑一遍；本段首步与最近动作重复同样拦。
2. 谎报完成：done 与本段 steps 同时给出判矛盾；全程零步就宣布完成不接受。
3. 一次给超长段：不静默截断（截断会让模型误以为后半段已经做了），整段退回重规划，
   重试预算 SEG_DECISION_RETRIES 用完即终止。
"""
from typing import Any, Dict, List, Optional, Sequence, Tuple

# 单段步数上限。取 4 而不是 5：硬上限 MAX_PLAN_STEPS=5 拦的是风险面，这里管的是
# 成功率，4 步链式成功率约 0.636，5 步已跌破 0.6。段内步数越少，模型越不容易在
# 段内就开始复读。
SEG_MAX_STEPS = 4

# 段数上限。总步数上限才是真正的风险面闸门，段数上限只防「一直要说还没做完」。
SEG_MAX_SEGMENTS = 6

# 全程步数上限 = 4 段 × 4 步再多给 4 步弹性。超过即终止，不做「再给一段试试」。
SEG_TOTAL_STEP_LIMIT = 12

# 同一段的决策重试次数。只用于「模型输出不合规」这类可重来错误（超步数 / 矛盾 /
# 空 steps），不用于已执行动作的失败——那个必须直接终止。
SEG_DECISION_RETRIES = 1

# 判「本段首步在复读」时回看的最近动作个数。
SEG_REPEAT_WINDOW = 2

# 终止原因（写进结果，便于上层按原因分支处理）
STOP_DONE = "done"
STOP_NO_PROGRESS = "no_progress"
STOP_SEGMENT_LIMIT = "segment_limit"
STOP_STEP_LIMIT = "step_limit"
STOP_STEP_FAILED = "step_failed"
STOP_CLARIFY = "clarify"
STOP_DECISION_ERROR = "decision_error"
STOP_TASK_AMBIGUOUS = "task_ambiguous"
STOP_INTENT_HIGH = "intent_high"

# 真值词表：7B 经常把布尔写成字符串，这里做受控归一；不在表内一律按 False，
# 绝不用「非空即真」这类宽容判断（"false" 是非空串，那会直接反过来）。
_TRUE_WORDS = frozenset({"true", "yes", "y", "1", "done", "finished", "complete",
                         "completed", "完成", "已完成", "是", "对"})


def as_bool(value: Any) -> bool:
    """把模型给的 done 字段归一为 bool。只认受控真值词，其余一律 False。"""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in _TRUE_WORDS
    return False


def _norm_text(text: Any) -> str:
    """名称归一并去掉空白：7B 常在名称里多打空格或全半角混用。"""
    if text is None:
        return ""
    s = str(text)
    for ch in (" ", "\u3000", "\t", "\n", "\r"):
        s = s.replace(ch, "")
    return s.lower()


def target_key(target: Any) -> Tuple[str, str]:
    """把目标归一为 ("idx"/"name"/"", key)。

    编号与名称必须分开：同一个编号 #3 在不同段里指的是不同控件，跨段比较编号等于
    比一个不存在的关系；名称才是跨段可比的稳定标识。
    """
    if target is None:
        return "", ""
    if isinstance(target, bool):
        return "name", _norm_text(target)
    if isinstance(target, int):
        return "idx", str(target)
    if isinstance(target, dict):
        if target.get("idx") is not None and target.get("name") is None:
            try:
                return "idx", str(int(target.get("idx")))
            except Exception:
                return "name", _norm_text(target.get("idx"))
        if target.get("name") is not None:
            return "name", _norm_text(target.get("name"))
        return "", ""
    text = str(target).strip()
    if text.isdigit():
        return "idx", text
    if text.startswith("#") and text[1:].isdigit():
        return "idx", text[1:]
    return "name", _norm_text(text)


def action_signature(step: Dict) -> Tuple[str, str, str, Optional[str]]:
    """一步动作的归一签名 (op, 目标种类, 目标键, 值)。

    只用于「是否在复读」的比较，不参与任何判定：真正执行前，目标仍要按名称在
    最新快照里重新定位、重新走 op 白名单与身份校验。
    """
    if not isinstance(step, dict):
        return "", "", "", None
    op = _norm_text(step.get("op"))
    if "|" in op:
        op = next((p.strip() for p in op.split("|") if p.strip()), "")
    kind, key = target_key(step.get("target"))
    value = step.get("value")
    value = None if value in (None, "null", "") else _norm_text(value)
    return op, kind, key, value


def segment_signature(steps: Sequence[Dict]) -> Tuple[Tuple, ...]:
    """整段的动作签名序列，用于跨段比对是否复读。"""
    return tuple(action_signature(s) for s in (steps or []))


def has_index_target(steps: Sequence[Dict]) -> bool:
    """整段是否含编号定位。含编号的段不参与「复读」判定（见 is_no_progress）。"""
    return any(action_signature(s)[1] == "idx" for s in (steps or []))


def is_no_progress(prev: Sequence[Tuple], cur: Sequence[Tuple]) -> bool:
    """本段动作是否与上一段完全相同（= 原地打转）。

    含编号定位时不判：两段各自的 #3 可能指向完全不同的控件，按编号判「复读」会
    误杀正常任务；宁可多跑一段，也不误终止一条本来能走下去的链。
    """
    if not prev or not cur:
        return False
    if len(prev) != len(cur):
        return False
    if any(sig[1] == "idx" for sig in cur):
        return False
    return tuple(prev) == tuple(cur)


def repeats_recent(step: Dict, history: Sequence[Tuple],
                   window: int = SEG_REPEAT_WINDOW) -> Optional[Tuple]:
    """本步是否在复读最近 window 个已执行动作；是则返回被复读的那条签名。

    编号型目标不判（同上），空 op 不判（那是解析层该拦的）。
    """
    sig = action_signature(step)
    if not sig[0] or sig[1] in ("", "idx"):
        return None
    tail = list(history or [])[-max(1, int(window)):]
    for old in tail:
        if old == sig:
            return old
    return None


def parse_segment(obj: Optional[Dict]) -> Tuple[List[Dict], bool, str]:
    """解析一次「段决策」。返回 (steps, done, 错误原因)。

    合同时刻只有两种合法形态：
      - {"steps": [...1~4 步...]}         继续做
      - {"done": true}                     认为目标已达成
    任何第三种形态（done 与 steps 并存、空 steps 又不声明 done、超步数）都判不合规，
    由上层带重试预算重问一次，绝不静默取一半执行。
    """
    if obj is None:
        return [], False, "模型输出无法解析为 JSON"
    if not isinstance(obj, dict):
        return [], False, f"模型输出不是对象（{type(obj).__name__}）"

    done = as_bool(obj.get("done"))
    raw_steps = obj.get("steps")

    if done:
        if isinstance(raw_steps, list) and raw_steps:
            return [], False, (f"done 与本段 steps（{len(raw_steps)} 步）同时给出，"
                               f"自相矛盾，无法判定该做还是该停")
        if raw_steps not in (None, [], ()):
            return [], False, f"done 与非空 steps 同时给出（steps={type(raw_steps).__name__}）"
        return [], True, ""

    if raw_steps is None:
        if "op" in obj:
            steps: List[Dict] = [obj]
        else:
            return [], False, "模型输出既无 steps 也无 done，无法判定下一步做什么"
    elif not isinstance(raw_steps, list):
        return [], False, f"steps 不是数组（{type(raw_steps).__name__}）"
    elif not raw_steps:
        return [], False, "steps 为空且未声明 done：要么给动作，要么明说已完成"
    else:
        steps = list(raw_steps)

    if len(steps) > SEG_MAX_STEPS:
        return [], False, (f"本段 {len(steps)} 步超过段上限 {SEG_MAX_STEPS}："
                           f"请拆成更短的一段，不要一次给长计划")
    for i, s in enumerate(steps, 1):
        if not isinstance(s, dict):
            return [], False, f"本段第 {i} 步不是对象（{type(s).__name__}）"
    return steps, False, ""


def done_verdict(done: bool, steps_total: int, steps_in_segment: int) -> Tuple[bool, str]:
    """done 是否可接受。

    只拦一种情况：全程一步都没做就宣布完成——那不是完成，是模型没看懂界面。
    反过来，做过动作之后某一段没有任何新动作、只声明 done，是正常收尾：模型看了
    新快照后判断目标已经达成。
    """
    if not done:
        return False, ""
    if steps_total <= 0:
        return False, "全程未执行任何动作即宣布完成，不接受（判定为模型未看懂界面）"
    if steps_in_segment <= 0:
        return True, f"第 {steps_total} 步后看新快照判断目标已达成"
    return True, f"本段 {steps_in_segment} 步执行后声明完成"


def segment_budget(segments_done: int, steps_done: int,
                   max_segments: int = SEG_MAX_SEGMENTS,
                   step_limit: int = SEG_TOTAL_STEP_LIMIT) -> Dict:
    """当前切分进度与剩余预算。"""
    seg = max(0, int(segments_done))
    steps = max(0, int(steps_done))
    max_seg = max(1, int(max_segments))
    limit = max(1, int(step_limit))
    return {
        "segments_done": seg,
        "max_segments": max_seg,
        "segments_left": max(0, max_seg - seg),
        "segment_step_limit": SEG_MAX_STEPS,
        "steps_done": steps,
        "step_limit": limit,
        "steps_left": max(0, limit - steps),
        # 还能撑几段（按每段满编 4 步算），用于提前向用户提示「预算不够做完这事」
        "segments_affordable": (max(0, limit - steps) + SEG_MAX_STEPS - 1) // SEG_MAX_STEPS,
    }


def should_stop(segments_done: int, steps_done: int,
                max_segments: int = SEG_MAX_SEGMENTS,
                step_limit: int = SEG_TOTAL_STEP_LIMIT) -> Optional[str]:
    """预算是否已耗尽；耗尽返回终止原因，未耗尽返回 None。

    先判步数再判段数：步数是真实风险面，段数只是节奏。
    """
    if max(0, int(steps_done)) >= max(1, int(step_limit)):
        return STOP_STEP_LIMIT
    if max(0, int(segments_done)) >= max(1, int(max_segments)):
        return STOP_SEGMENT_LIMIT
    return None


def render_progress(records: Sequence[Dict], max_items: int = 6,
                    with_header: bool = True) -> str:
    """把已执行动作渲染成给下一轮决策看的紧凑清单。

    只描述「已经做了什么、什么结果」，不下「禁止重复」之类祈使指令：真机实测靠
    提示词约束复读没有效果，复读靠 is_no_progress / repeats_recent 在机制上拦。
    """
    items = list(records or [])
    if not items:
        return "（尚未执行任何动作）" if with_header else ""
    shown = items[-max(1, int(max_items)):]
    lines = []
    for r in shown:
        seg = r.get("segment", "?")
        step = r.get("step", "?")
        op = r.get("op") or "?"
        target = r.get("target") or "?"
        value = r.get("value")
        decision = r.get("decision") or "?"
        val = f"=\"{value}\"" if value not in (None, "") else ""
        lines.append(f"- [{seg}-{step}] {op} \"{target}\"{val} -> {decision}")
    body = "\n".join(lines)
    if not with_header:
        return body
    more = "" if len(items) <= len(shown) else f"（共 {len(items)} 条，仅列最近 {len(shown)} 条）"
    return f"已完成动作{more}：\n{body}"


def segment_prompt(task: str, progress: Sequence[Dict], segments_done: int,
                   steps_done: int, max_segments: int = SEG_MAX_SEGMENTS,
                   step_limit: int = SEG_TOTAL_STEP_LIMIT) -> str:
    """拼出本轮段决策的任务描述。

    只做三件事：重申目标、给出已完成动作、明确本次只允许给 ≤4 步或 done。
    不加入任何放宽判定的暗示（比如「可以猜一个」），保持与单步路径同一套语义。
    """
    budget = segment_budget(segments_done, steps_done, max_segments, step_limit)
    return (
        f"总目标：{task}\n"
        f"{render_progress(progress)}\n"
        f"进度：已执行 {budget['steps_done']}/{budget['step_limit']} 步，"
        f"已用 {budget['segments_done']}/{budget['max_segments']} 段。\n"
        f"本次只输出接下来最多 {SEG_MAX_STEPS} 步（steps），"
        f"若从当前界面判断总目标已经达成，则输出 {{\"done\": true}}。"
    )

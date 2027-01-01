"""confirm_token 审批机制：作用域令牌的签发 / 消费 / 吊销。

本模块是 P16 阶段的**纯新增**能力：不改变 Guard 任何现有行为，也不被 Guard
导入（P17 才接入）。设计依据见 `output/confirm_token_design.md`。

为什么单独成一个模块而不是塞进 confirm.py
------------------------------------------
`confirm.py` 的职责是"向人要一个答复"，`TokenStore` 的职责是"管理一份已给出的
授权凭证"——前者是交互，后者是状态机。混在一起后 P18 的 deferred 模式会让
confirm.py 同时持有阻塞等待与异步队列两套生命周期，测试边界会糊掉。

核心约束（任何一条失守都等同提权漏洞）
--------------------------------------
1. **签发权只在人工通道**。`issue()` 内部硬校验 ``human_source``，非人工来源
   一律返回 None；模型中侧不存在签发与续期入口。
2. **HIGH 永不可 token 化**。`consume()` 在资格校验之前先做风险硬闸，HIGH 直接
   返回 False，且不消耗任何计数。
3. **双绑定**。``scope`` 定"哪类动作"，``fingerprint`` 定"这批目标"；两者都对
   上才放行，防同作用域换危险目标蹭批准。
4. **不可续期、不可跨会话**。``session_id`` 不匹配一律不认；纯内存态，进程退出
   即全失效，不做任何落盘持久化。
5. **全局阻断优先级最高**。killswitch 激活或全局熔断打开时 ``consume()`` 第一
   步即拒，与令牌是否存在无关。

时钟与外部状态一律注入
----------------------
本模块不直接读 ``time.monotonic()``、不直接查 killswitch / breaker，全部由调用方
注入。原因有两个：过期类测试不必靠 ``sleep`` 拖慢全量用例（现网已有 1020 个），
以及判定层与执行层解耦——TokenStore 不知道自己跑在哪个后端里。

仅依赖标准库。
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Deque, Dict, List, Literal, Optional, Tuple

from .models import Action, ActionType, Decision, GuardDecision, RiskLevel

TokenMode = Literal["single", "lease"]

# 签发额度事件的回调：由集成方注入（通常是 AuditLogger 的写入口）
EventCallback = Callable[[Dict[str, Any]], None]
Clock = Callable[[], float]

# 出现即禁止签发 token 的 metadata 标记。
# 这份集合与 guard._session_approval_blocker 的判定项**必须完全一致**——
# 两套机制对"这个动作能不能被复用批准"的答案一旦不同，就凭空多出一条
# 绕过路径（白名单拦住、token 放行）。
TOKEN_FORBIDDEN_FLAGS: Tuple[str, ...] = (
    "require_second_confirm",
    "exfil",
    "drop_file",
    "obfuscated",
    "decoded_command",
)


# ---------------------------------------------------------------- 策略

# 会话时间桶的软上限。只用于触发空桶清理，不是硬性限制：真正生效的是
# consume_window 的时间窗口，过期桶本来就会被裁掉，这里只防字典无界膨胀。
_SESSION_BUCKET_MAX = 512


@dataclass
class TokenPolicy:
    """令牌策略。默认关闭，P17 灰度时由集成方显式打开。"""

    enabled: bool = False
    mode: str = "sync"                    # sync / token / deferred
    token_ttl: float = 300.0              # lease 寿命（秒）
    token_single_ttl: float = 60.0        # single 寿命，够用即止
    token_max_uses: int = 10              # lease 最大使用次数
    token_store_max: int = 64             # 存量令牌上限，超出按最早过期淘汰
    consume_window: float = 300.0         # 消费速率窗口
    consume_window_max: int = 30          # 窗口内消费上限；<=0 表示不限制
    consume_session_window_max: int = 30  # 单会话窗口内消费上限；<=0 表示不限制
    drift_tolerance_px: int = 24          # GUI 控件矩形漂移容差

    @classmethod
    def disabled(cls) -> "TokenPolicy":
        """显式"关闭"策略，用于灰度期回滚。"""
        return cls(enabled=False)


# ---------------------------------------------------------------- 令牌

@dataclass
class ConfirmToken:
    """一张人工签发的授权凭证。

    ``risk_cap`` 在构造期被硬编码为 MEDIUM：HIGH 动作从 ``token_eligible`` 就被
    拦死，这里再留一道，防止将来有人把 HIGH 塞进 token 时静默生效。
    """

    token_id: str
    scope: str
    fingerprint: str
    mode: TokenMode
    max_uses: int
    expires_at: float
    session_id: str
    risk_cap: RiskLevel = RiskLevel.MEDIUM
    uses: int = 0
    issued_at: float = 0.0
    last_used_at: float = 0.0
    issuer: str = ""
    human_source: bool = False
    revoked: bool = False
    revoke_reason: str = ""
    # 签发时的 GUI 几何快照，用于执行时的漂移校验（pid 变化 / 控件挪位）
    geometry: Dict[str, Any] = field(default_factory=dict)

    @property
    def uses_left(self) -> int:
        return max(0, int(self.max_uses) - int(self.uses))

    def alive(self, now: float) -> bool:
        """是否仍可消费。"""
        return (not self.revoked
                and self.uses < self.max_uses
                and now < self.expires_at)


# ---------------------------------------------------------------- 身份计算

_EPOCH_TS_RE = re.compile(r"\b\d{13}\b|\b\d{10}\b")
_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\b")
_WS_RE = re.compile(r"\s+")


def normalize_command(command: str) -> str:
    """命令归一化，**仅用于计算作用域**，不用于执行。

    刻意只做最小归一并解释：把时间戳这类"每次必然不同"的片段抹平，否则
    shell 动作的作用域每次都变、令牌永远命中不了。但绝不进一步归一化参数顺序、
    路径片段或引号形式——作用域越宽，一张令牌能覆盖的动作越多，那就是提权。

    已知局限：命令里若含随机文件名（``out_$(date +%s).log`` 展开后已是具体串），
    作用域仍会漂移、令牌不命中。这是 fail-closed 方向，宁可多问一次。
    """
    text = _WS_RE.sub(" ", (command or "").strip())
    text = _ISO_TS_RE.sub("<ts>", text)
    text = _EPOCH_TS_RE.sub("<ts>", text)
    return text


def _action_identity(action: Action) -> str:
    """复用 Guard 的动作身份算法。

    延迟导入而非模块级导入：P17 会让 ``guard.py`` 导入本模块，若这里再模块级
    反向导入就成环。放在函数内，两条 import 链路各自安全。
    """
    from .guard import action_identity

    return action_identity(action)


def scope_identity(action: Action) -> str:
    """令牌作用域：比 ``action_identity`` 更严，缺判别信息一律不给签。

    相对原算法的两处收紧：

    - **GUI**：原算法在 ``op`` 与 ``ui_name`` 都为空时只剩 ``gui:{pid}:{ctype}``，
      过于宽泛（同一进程的任意同类控件都算同一身份）。此处直接判定不可签发。
      若 metadata 带 ``ui_exe``（窗口所属可执行文件名），并入作用域，防止 pid
      复用场景下把另一个应用的批准蹭过来。
    - **SHELL**：命令原文并入归一化版本，避免带时间戳的命令每次都换身份。

    返回空串表示该动作没有可用于令牌的稳定身份，调用方不得签发。
    """
    ident = _action_identity(action)
    if not ident:
        return ""
    meta = action.metadata or {}
    if action.type == ActionType.GUI:
        op = str(meta.get("op") or "").strip()
        name = str(meta.get("ui_name") or "").strip()
        if not op and not name:
            return ""
        exe = str(meta.get("ui_exe") or "").strip().lower()
        return f"{ident}|exe:{exe}" if exe else ident
    if action.type == ActionType.SHELL:
        # base 身份里夹着命令原文：``action_identity`` 对无 paths 的 SHELL 返回
        # ``shell:cmd:{命令原文}``，命令含时间戳时原文每次都变，后面再缀一个归一化
        # 版本也救不回来——作用域照样漂移，令牌永远不命中（P16 已知局限）。
        # 这里在 base 就是"纯命令"形态时，直接把原文段整体换成归一化结果；带 paths
        # 的 SHELL 由路径摘要定身份，原文段本就稳定，保留原样并附归一化命令作为
        # 附加约束（多一道"命令必须同源"的限制，只会更严不会更松）。
        if ident.startswith("shell:cmd:"):
            return "shell:norm:" + normalize_command(action.command)
        return f"{ident}|norm:{normalize_command(action.command)}"
    return ident


def _sha1_16(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8")).hexdigest()[:16]


def target_fingerprint(action: Action) -> str:
    """目标指纹：绑定"这批具体目标"，防同作用域换目标。

    GUI 动作刻意**不绑定** ``ui_runtime_id``：控件每次重扫都会拿到新的
    runtime_id，绑上去等于租约一用即废。GUI 的目标约束改由作用域里的
    pid + 控件类型 + 名称，以及执行时的几何漂移校验共同承担。

    全空动作返回空串；空指纹 == 空指纹 视为匹配，因此这里的安全性完全依赖
    ``scope_identity`` 已经足够精确（GUI 场景即 pid+ctype+op+name）。

    注意 GUI 动作若带 ``paths``（例如"点保存后写入哪个文件"），paths 仍照常参与
    指纹计算，不因动作类型而豁免——GUI 外壳下夹带文件目标正是典型的绕过路径。
    """
    parts: List[str] = []
    paths = [p for p in (action.paths or []) if p]
    if paths:
        norm = sorted(os.path.normcase(os.path.abspath(p)) for p in paths)
        parts.append("paths:" + _sha1_16("\x00".join(norm)))
    if action.command:
        parts.append("cmd:" + _sha1_16(normalize_command(action.command)))
    if action.target:
        parts.append("tgt:" + _sha1_16(action.target.strip()))
    return "|".join(parts)


def geometry_snapshot(action: Action) -> Dict[str, Any]:
    """签发时冻结的 GUI 几何，供执行时漂移校验。"""
    meta = action.metadata or {}
    if action.type != ActionType.GUI:
        return {}
    snap: Dict[str, Any] = {}
    if meta.get("ui_pid") is not None:
        snap["ui_pid"] = meta.get("ui_pid")
    if meta.get("ui_rect_ltbr"):
        snap["ui_rect_ltbr"] = list(meta.get("ui_rect_ltbr"))
    if meta.get("ui_control_type"):
        snap["ui_control_type"] = meta.get("ui_control_type")
    return snap


def gui_drift_ok(action: Action, expected: Dict[str, Any],
                 tolerance_px: int = 24) -> bool:
    """执行时的界面漂移校验，返回 True 表示"还是当初那个控件"。

    两条硬规则：

    - ``ui_pid`` 变化一律判漂移。应用重启后同名按钮换了承载体，旧批准不应继续
      有效；宁可多问一次，这是 fail-closed 方向。
    - 控件矩形相对签发时偏移超过 ``tolerance_px`` 判漂移。界面换页、列表滚动后
      同一个"名称"很可能落在另一个控件上，此时放行等于点错地方。

    ``expected`` 为空（非 GUI 动作或签发时无几何信息）时返回 True——无从校验不等于
    有证据表明漂移。
    """
    if not expected:
        return True
    meta = action.metadata or {}
    if "ui_pid" in expected and meta.get("ui_pid") != expected.get("ui_pid"):
        return False
    exp = expected.get("ui_rect_ltbr")
    cur = meta.get("ui_rect_ltbr")
    if exp and cur and len(exp) == len(cur):
        tol = max(0, int(tolerance_px))
        for a, b in zip(exp, cur):
            try:
                if abs(float(a) - float(b)) > tol:
                    return False
            except (TypeError, ValueError):
                return False
    return True


def approval_blockers(action: Action, decision: GuardDecision, *,
                      strict: bool = False, context: str = "token") -> str:
    """判定动作能否拿到长期授权（令牌 / 会话白名单），空串表示可以。

    P16 遗留问题：``guard._session_approval_blocker``（会话白名单）与本模块
    ``token_eligible``（令牌）各写一份判定，任一侧新增禁项时另一侧不会同步，
    出现"白名单拦了、令牌放行"的裂缝。这里收口为唯一实现，两侧都调用它。

    ``context`` 只影响文案（``token`` = 令牌、``whitelist`` = 会话白名单），
    判定项完全相同：strict / require_second_confirm / ``TOKEN_FORBIDDEN_FLAGS``
    / wildcard_count。禁项集合只由 ``TOKEN_FORBIDDEN_FLAGS`` 一处定义。
    """
    meta = action.metadata or {}
    if context == "whitelist":
        if strict:
            return "二次确认类动作不进入会话白名单"
        if meta.get("require_second_confirm"):
            return "需二次确认的动作不进入会话白名单"
        if any(meta.get(f) for f in TOKEN_FORBIDDEN_FLAGS):
            return "含外发/落地/编码特征的动作不进入会话白名单"
        if decision.wildcard_count:
            return "通配/批量目标动作不进入会话白名单"
        return ""

    if strict:
        return "二次确认类动作不可令牌化"
    for flag in TOKEN_FORBIDDEN_FLAGS:
        if meta.get(flag):
            return f"含 {flag} 标记的动作不可令牌化"
    if decision.wildcard_count:
        return "通配/批量目标动作不可令牌化"
    return ""


def token_eligible(action: Action, decision: GuardDecision) -> Tuple[bool, str]:
    """该动作能否被令牌化；第二项为不可行的原因（可行时为空串）。

    判定项集中在 ``approval_blockers``，与 ``guard._session_approval_blocker``
    同源（P17 收口，P16 时两侧各写一份）。
    """
    if decision.risk == RiskLevel.HIGH:
        return False, "HIGH 动作不可令牌化（必须每次人工二次确认）"
    why = approval_blockers(action, decision, context="token")
    if why:
        return False, why
    if not scope_identity(action):
        return False, "动作缺少稳定身份，不可签发令牌"
    return True, ""


# ---------------------------------------------------------------- 令牌库

class TokenStore:
    """内存态令牌库：签发 / 消费 / 吊销 / 统计。

    纯内存是刻意设计。落盘会形成跨会话、跨进程的持久授权，等于把"本会话一次性
    意图"升格成"长期通行证"，与 fail-closed 定位冲突。
    """

    def __init__(self, policy: Optional[TokenPolicy] = None, *,
                 clock: Optional[Clock] = None,
                 on_event: Optional[EventCallback] = None):
        self.policy = policy or TokenPolicy()
        self._clock: Clock = clock or time.monotonic
        self.on_event = on_event
        self._tokens: Dict[str, ConfirmToken] = {}
        self._by_scope: Dict[str, List[str]] = {}
        self._consume_times: Deque[float] = deque()
        # 按会话的消费时刻（key=session_id）。全局队列仍是总闸，会话桶只回答
        # "这个会话自己刷得有多密"，用于把会话级过密与整体过密分开处置。
        self._consume_by_session: Dict[str, Deque[float]] = {}
        self._stats: Dict[str, int] = {
            "issued": 0, "consumed": 0, "revoked": 0, "hits": 0, "misses": 0,
        }
        # 最近一次签发失败的原因，供调用方写进审计文案
        self.last_issue_error = ""

    # ---------------- 内部工具 ----------------

    def _now(self) -> float:
        return float(self._clock())

    def _emit(self, event: str, payload: Dict[str, Any]) -> None:
        if self.on_event is None:
            return
        rec = {"event": event}
        rec.update(payload)
        self.on_event(rec)

    def _index(self, tok: ConfirmToken) -> None:
        self._by_scope.setdefault(tok.scope, []).append(tok.token_id)

    def _unindex(self, tok: ConfirmToken) -> None:
        ids = self._by_scope.get(tok.scope)
        if not ids:
            return
        if tok.token_id in ids:
            ids.remove(tok.token_id)
        if not ids:
            self._by_scope.pop(tok.scope, None)

    def _evict_if_needed(self) -> None:
        """超出存量上限时淘汰：先丢已失效/已吊销的，再丢最早过期的。"""
        limit = int(self.policy.token_store_max)
        if limit < 0 or len(self._tokens) < limit:
            return
        now = self._now()
        # 第一轮：死令牌
        for tid, tok in list(self._tokens.items()):
            if not tok.alive(now):
                self._tokens.pop(tid, None)
                self._unindex(tok)
        # 第二轮：按过期时间先后淘汰
        while len(self._tokens) >= limit and self._tokens:
            oldest = min(self._tokens.values(), key=lambda t: t.expires_at)
            self._tokens.pop(oldest.token_id, None)
            self._unindex(oldest)
            self._stats["revoked"] += 1
            self._emit("token_revoked", {
                "token_id": oldest.token_id, "scope": oldest.scope,
                "reason": "evicted", "uses": oldest.uses,
            })

    def _record_consume_rate(self, now: float, session_id: str = "") -> Tuple[int, int]:
        """记一次消费，返回 ``(全局窗口计数, 本会话窗口计数)``。

        两层口径：

        - **全局队列**是总闸，语义与改造前完全一致——达 ``consume_window_max``
          就 ``revoke_all``，不因会话化而放宽。
        - **会话队列**只用于判断"某个会话自己刷得太密"。这样单个会话失控时
          只吊销该会话的令牌，不连带吊销其他会话（改造前是全局桶一刀切）。

        ``session_id`` 为空视为无会话调用，只计全局、不建会话桶，保持旧行为。
        """
        window = float(self.policy.consume_window)
        self._consume_times.append(now)
        while self._consume_times and now - self._consume_times[0] > window:
            self._consume_times.popleft()
        global_count = len(self._consume_times)
        if not session_id:
            return global_count, 0
        bucket = self._consume_by_session.setdefault(session_id, deque())
        bucket.append(now)
        while bucket and now - bucket[0] > window:
            bucket.popleft()
        if not bucket:
            self._consume_by_session.pop(session_id, None)
            return global_count, 0
        # 长跑场景下会话数会缓慢增长，顺手丢掉已空的时间桶，避免字典无界膨胀
        if len(self._consume_by_session) > _SESSION_BUCKET_MAX:
            for sid in [k for k, v in self._consume_by_session.items() if not v]:
                self._consume_by_session.pop(sid, None)
        return global_count, len(bucket)

    # ---------------- 签发 ----------------

    def issue(self, action: Action, decision: GuardDecision, *,
              mode: TokenMode = "single",
              session_id: str = "",
              issuer: str = "",
              human_source: bool = False,
              ttl: Optional[float] = None,
              max_uses: Optional[int] = None) -> Optional[ConfirmToken]:
        """签发一张令牌；不满足条件时返回 None 并写 ``last_issue_error``。

        ``human_source`` 是硬闸：脚本 / 自动化回调拿不到真人自证时，这里直接
        拒绝签发。调用方若想"降级为单次批准"，应自己改传 ``mode="single"``，
        而**不是**把 human_source 置 True。
        """
        self.last_issue_error = ""
        if not self.policy.enabled:
            self.last_issue_error = "令牌策略未启用"
            return None
        if not human_source:
            self.last_issue_error = "非人工来源不可签发令牌"
            return None
        ok, why = token_eligible(action, decision)
        if not ok:
            self.last_issue_error = why
            return None
        if mode not in ("single", "lease"):
            self.last_issue_error = f"未知令牌模式: {mode}"
            return None

        scope = scope_identity(action)
        if not scope:
            self.last_issue_error = "动作缺少稳定身份，不可签发令牌"
            return None

        now = self._now()
        if ttl is None:
            ttl = (self.policy.token_single_ttl if mode == "single"
                   else self.policy.token_ttl)
        if mode == "single":
            uses_cap = 1
        else:
            uses_cap = int(self.policy.token_max_uses if max_uses is None else max_uses)
            if uses_cap <= 0:
                self.last_issue_error = "租约次数上限必须为正整数"
                return None

        self._evict_if_needed()
        tok = ConfirmToken(
            token_id="ct_" + secrets.token_hex(8),
            scope=scope,
            fingerprint=target_fingerprint(action),
            mode=mode,
            max_uses=uses_cap,
            expires_at=now + max(0.0, float(ttl)),
            session_id=session_id,
            risk_cap=RiskLevel.MEDIUM,
            issued_at=now,
            issuer=issuer,
            human_source=True,
            geometry=geometry_snapshot(action),
        )
        self._tokens[tok.token_id] = tok
        self._index(tok)
        self._stats["issued"] += 1
        self._emit("token_issued", {
            "token_id": tok.token_id, "scope": tok.scope, "mode": tok.mode,
            "max_uses": tok.max_uses, "ttl": float(ttl),
            "issuer": tok.issuer, "risk": decision.risk.value,
            "action_type": action.type.value,
            "session_id": tok.session_id,
        })
        return tok

    # ---------------- 消费 ----------------

    def consume(self, action: Action, risk: RiskLevel, *,
                decision: Optional[GuardDecision] = None,
                session_id: str = "",
                drift_ok: Optional[bool] = None,
                killswitch_active: bool = False,
                global_breaker_open: bool = False
                ) -> Tuple[bool, str, str]:
        """执行前校验，返回 ``(是否放行, token_id, 原因)``。

        校验顺序不可调整：

        1. 全局阻断（killswitch / 全局熔断）——绝对优先级，与令牌无关；
        2. 风险硬闸（HIGH）——在资格校验之前，保证 HIGH 永不被后续分支顺手放行；
        3. 资格硬闸——与签发同一套判定；
        4. 作用域命中；
        5. 逐个令牌校验：会话 / 吊销 / 过期 / 耗尽 / 指纹 / 漂移。

        ``drift_ok`` 传 None 时由本方法按令牌里冻结的几何自行校验；调用方若已
        单独做过校验可显式传入结果。

        ``decision`` 可选：调用方传入完整裁定结果时，用它复检资格（尤其是
        ``wildcard_count``），且最终风险取 ``risk`` 与 ``decision.risk`` 中更高者
        ——参数互相矛盾时按更严的处理，不给"传低一档风险蒙混"留口子。
        """
        now = self._now()
        check = decision if decision is not None else GuardDecision(
            Decision.CONFIRM, risk, "")
        if check.risk == RiskLevel.HIGH or risk == RiskLevel.HIGH:
            risk = RiskLevel.HIGH

        # 1. 全局阻断
        if killswitch_active:
            self._stats["misses"] += 1
            return False, "", "killswitch 激活，全部令牌失效"
        if global_breaker_open:
            self._stats["misses"] += 1
            return False, "", "全局熔断中，全部令牌失效"

        # 2. 风险硬闸（不消耗任何计数）
        if risk == RiskLevel.HIGH:
            self._stats["misses"] += 1
            return False, "", "HIGH 动作不可使用令牌，必须人工二次确认"

        # 3. 资格硬闸
        ok, why = token_eligible(action, check)
        if not ok:
            self._stats["misses"] += 1
            return False, "", why

        # 4. 作用域命中
        scope = scope_identity(action)
        ids = list(self._by_scope.get(scope, []))
        if not ids:
            self._stats["misses"] += 1
            return False, "", "无同作用域令牌"

        # 5. 逐个校验
        fp = target_fingerprint(action)
        for tid in ids:
            tok = self._tokens.get(tid)
            if tok is None:
                continue
            if tok.session_id != session_id:
                continue
            if tok.revoked:
                continue
            if now >= tok.expires_at:
                self.revoke(tid, "expired")
                continue
            if tok.uses >= tok.max_uses:
                self.revoke(tid, "exhausted")
                continue
            if tok.fingerprint != fp:
                continue
            effective_drift = (gui_drift_ok(action, tok.geometry,
                                           self.policy.drift_tolerance_px)
                               if drift_ok is None else bool(drift_ok))
            if not effective_drift:
                continue
            if risk == RiskLevel.HIGH:      # 双保险，理论上不可达
                self._stats["misses"] += 1
                return False, "", "HIGH 不可使用令牌"

            tok.uses += 1
            tok.last_used_at = now
            self._stats["consumed"] += 1
            self._stats["hits"] += 1
            reason = f"令牌命中（{tok.mode}，剩余 {tok.uses_left} 次）"
            self._emit("token_consumed", {
                "token_id": tok.token_id, "scope": tok.scope, "mode": tok.mode,
                "uses": tok.uses, "uses_left": tok.uses_left,
                "target": action.target or "",
                "action_type": action.type.value,
            })
            if tok.mode == "single":
                self.revoke(tok.token_id, "consumed")
            elif tok.uses >= tok.max_uses:
                self.revoke(tok.token_id, "exhausted")

            # 消费速率：全局总闸优先（语义与改造前一致），其次按会话隔离。
            # 会话级过密只吊销本会话令牌——改造前是全局桶一刀切，一个会话刷爆
            # 会把其他会话已批准的动作一起废掉。
            global_count, session_count = self._record_consume_rate(now, session_id)
            if (self.policy.consume_window_max > 0
                    and global_count >= self.policy.consume_window_max):
                self.revoke_all("consume_rate_exceeded")
            elif (self.policy.consume_session_window_max > 0
                    and session_count >= self.policy.consume_session_window_max):
                self.revoke_session(session_id, "consume_rate_exceeded_session")
            return True, tok.token_id, reason

        self._stats["misses"] += 1
        return False, "", "作用域命中但无可用令牌（过期/耗尽/指纹不符/漂移/跨会话）"

    # ---------------- 吊销 ----------------

    def revoke(self, token_id: str, reason: str = "manual") -> bool:
        """吊销单张令牌；返回是否真的改变了状态。"""
        tok = self._tokens.get(token_id)
        if tok is None or tok.revoked:
            return False
        tok.revoked = True
        tok.revoke_reason = reason
        self._unindex(tok)
        self._stats["revoked"] += 1
        self._emit("token_revoked", {
            "token_id": tok.token_id, "scope": tok.scope,
            "reason": reason, "uses": tok.uses,
        })
        return True

    def revoke_all(self, reason: str = "manual") -> int:
        """吊销全部令牌，返回被吊销数量。

        killswitch 触发、全局熔断、会话结束时必须调用：否则存量令牌会绕过
        "全局暂停"的语义，等于熔断期还能继续执行已批准的同类动作。
        """
        count = 0
        for tid in list(self._tokens.keys()):
            if self.revoke(tid, reason):
                count += 1
        return count

    def revoke_session(self, session_id: str, reason: str = "manual") -> int:
        """只吊销属于某个会话的令牌，返回被吊销数量。

        会话级限流专用：某个会话刷得太密，不该连带废掉其他会话已批准的令牌。
        ``session_id`` 为空时一律不吊销（空会话不是一个可识别的作用域，
        若把它当会话处理，等于给"没带会话标识的调用"开一条批量吊销旁路）。
        """
        if not session_id:
            return 0
        count = 0
        for tid in list(self._tokens.keys()):
            tok = self._tokens.get(tid)
            if tok is None or tok.session_id != session_id:
                continue
            if self.revoke(tid, reason):
                count += 1
        return count

    # ---------------- 查询 ----------------

    def get(self, token_id: str) -> Optional[ConfirmToken]:
        return self._tokens.get(token_id)

    def active_tokens(self) -> List[ConfirmToken]:
        now = self._now()
        return [t for t in self._tokens.values() if t.alive(now)]

    def active_count(self) -> int:
        return len(self.active_tokens())

    def stats(self) -> Dict[str, int]:
        """签发/消费/吊销统计。接 P19 的 token_hit_ratio 报表。"""
        out = dict(self._stats)
        out["active"] = len(self.active_tokens())
        out["consume_window_count"] = len(self._consume_times)
        out["consume_session_buckets"] = len(self._consume_by_session)
        return out

    def consume_rate_count(self, session_id: Optional[str] = None) -> int:
        """当前消费窗口内的次数（只读，顺带清理过期时刻）。

        不传 ``session_id`` 返回全局计数（与改造前口径一致，既有调用不受影响）；
        传入则返回该会话自己的窗口计数。
        """
        now = self._now()
        window = float(self.policy.consume_window)
        while self._consume_times and now - self._consume_times[0] > window:
            self._consume_times.popleft()
        if not session_id:
            return len(self._consume_times)
        bucket = self._consume_by_session.get(session_id)
        if not bucket:
            return 0
        while bucket and now - bucket[0] > window:
            bucket.popleft()
        return len(bucket)

    def __len__(self) -> int:
        return len(self._tokens)

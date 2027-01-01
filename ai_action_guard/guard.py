"""Guard 主入口：为 computer-use agent 提供 Marvis 式安全护栏。

判定链（所有 AI 动作必须先经过本层才能落地执行）：
1. 熔断：全局熔断（任意 key 在 300s 内累计被拒 20 次 → 全部动作暂停 120s）优先，
   其次同 key 执行失败 N 次、或被拒绝 M 次 → 暂停同类动作（置于判定链最前）
2. 路径保护：系统核心路径黑名单 → DENY；敏感配置（未显式 force）→ DENY；
   含 ../ 的路径解析最终绝对路径，越出允许根目录 → DENY
3. 通配符/变量穿透防护：删除/修改类含 * ? 或 $ % → 先模拟展开，未展开不执行
4. 画面交叉校验（P21）：声明与画面冲突 → LOW→MEDIUM / MEDIUM→HIGH（只升不降，
   未知不猜、不降级）
5. 三级风险定级：HIGH / MEDIUM → 人工确认（超时默认拒绝）；LOW → 放行
6. 会话白名单：已放行同类动作 → 放行
7. 审计：全部记录 JSON 追加落盘

仅依赖标准库。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import threading
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

from .audit import AuditLogger
from .audit_witness import DEFAULT_EVERY, AuditWitness, FileWitnessSink
from .backup import BackupManager
from .breaker import Breaker
from .chain_risk import ChainMonitor
from .confirm import HIGH_ORIGINS, ConfirmGate, SessionAllowlist
from .models import Action, ActionType, Decision, GuardDecision, GuardResult, RiskLevel
from .paths import check_traversal, has_traversal, is_blacklisted, is_sensitive
from .perception.crosscheck import CROSSCHECK_KEY, apply_crosscheck
from .pending import PendingQueue
from .risk import (content_threat_detail, decide_risk, risk_name,
                   security_downgrade_in, script_exfil_detail)
from .target_bind import bind_target, describe_binding
from .window_drift import (DRIFT_MODE_IDENTITY, brief_facts, compare_drift,
                           describe_drift, drift_audit_fields, drift_skip_fields,
                           normalize_mode, probe_window, window_handle)
from .token import TokenPolicy, TokenStore, approval_blockers
from .wildcard import expand_pattern, has_wildcard_or_var

# 与路径相关的动作类型（需要做路径保护检查）
_PATH_RELATED = {
    ActionType.FILE_DELETE, ActionType.FILE_OVERWRITE, ActionType.FILE_MOVE,
    ActionType.FILE_RENAME, ActionType.CONFIG_MODIFY, ActionType.SHELL,
    ActionType.READ, ActionType.CREATE, ActionType.FORMAT, ActionType.OTHER,
}

# 破坏性动作类型（含通配符时必须先模拟展开）
_DESTRUCTIVE_TYPES = {
    ActionType.FILE_DELETE, ActionType.FILE_OVERWRITE, ActionType.FILE_MOVE,
    ActionType.FILE_RENAME, ActionType.CONFIG_MODIFY, ActionType.FORMAT,
    ActionType.SHELL,
}

Executor = Callable[[Action], object]


# ---------------------------------------------------------------- 执行权上下文
#
# 整层拦截能成立的前提只有一个：**所有副作用都经 Guard.execute()**。在此之前
# 这个前提只写在文档里，没有任何运行时证据——任何一条路径绕过 Guard，语义层
# 就整个失效，而且不会有任何人发现。
#
# 这里做一个「只登记不阻断」的执行权标记：Guard 调 executor 期间把 depth 加一，
# 执行层动手前问一句「我现在是不是在护栏授权窗口内」。不在窗口内的记为直调，
# 测试断言生产路径直调为 0，审计里的 via_guard 与这里对账。
#
# 为什么不硬拦：真机脚本、示例、单测里有大量合法直调（造靶场、铺数据、探针），
# 在底层硬拦会把整个仓库打残。要守的是「生产集成不绕过」，不是「禁止直调」。
_EXEC_CONTEXT = threading.local()
_DIRECT_EXECUTIONS: List[Dict[str, Any]] = []

#: 风险级排序（P24-3 链检测抬级用）。RiskLevel 是 str 枚举，直接比较字符串
#: 会得到 "high" < "low" 这种反直觉结果，一律走这张表。
_RISK_RANK = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}


def guard_executing() -> bool:
    """当前线程是否处于 Guard 授权的执行窗口内。"""
    return getattr(_EXEC_CONTEXT, "depth", 0) > 0


def note_direct_execution(source: str = "") -> bool:
    """执行层动手前调用。返回 True 表示这次执行发生在护栏授权之外。"""
    if guard_executing():
        return False
    try:
        frame = sys._getframe(1)
        where = "%s:%d" % (os.path.basename(frame.f_code.co_filename), frame.f_lineno)
    except Exception:                              # noqa: BLE001 - 留痕失败不能阻断执行
        where = ""
    _DIRECT_EXECUTIONS.append({"source": source, "where": where})
    return True


def direct_executions() -> List[Dict[str, Any]]:
    """直调记录（未经护栏授权的执行）。生产路径应恒为空。"""
    return list(_DIRECT_EXECUTIONS)


def reset_direct_executions() -> None:
    _DIRECT_EXECUTIONS.clear()


def action_identity(action: Action) -> str:
    """动作身份键：用于「一次批准、本会话有效」的会话白名单。

    只由"同一次动作"的稳定特征构成，且刻意排除易变字段：GUI 动作排除
    runtime_id / 矩形 / 任务文本（每次重规划任务文本都会变），否则批准一次后
    键就对不上，白名单形同虚设。

    也不能过宽：GUI 键带上 pid，是为了让"在 A 应用批准过的确定按钮"不会顺手
    放行 B 应用的确定按钮。代价是应用重启后 pid 变化需要重新批准——这是
    fail-closed 方向，宁可多问一次。

    返回空串表示该动作没有可用于白名单的稳定身份，调用方不得登记。
    """
    meta = action.metadata or {}
    if action.type == ActionType.GUI:
        op = str(meta.get("op") or "").strip().lower()
        name = str(meta.get("ui_name") or "").strip()
        if not op and not name:
            return ""
        ctype = str(meta.get("ui_control_type") or "").strip()
        pid = meta.get("ui_pid")
        return f"gui:{pid}:{ctype}:{op}:{name}"

    paths = [p for p in action.paths if p]
    if len(paths) == 1:
        return f"{action.type.value}:{paths[0]}"
    if paths:
        digest = hashlib.sha1("\x00".join(paths).encode("utf-8")).hexdigest()[:12]
        return f"{action.type.value}:#{len(paths)}:{digest}"
    cmd = (action.command or "").strip()
    if cmd:
        return f"{action.type.value}:cmd:{cmd}"
    target = (action.target or "").strip()
    if target:
        return f"{action.type.value}:target:{target}"
    return ""

# 需要"通用快照"的动作类型：这些目标无法靠拷文件备份（进程/服务/注册表/格式化/
# 任意 shell），批准后执行前至少留一份可追溯的记录，避免"批准即执行、无回滚材料"。
_GENERIC_SNAPSHOT_TYPES = {
    ActionType.REGISTRY, ActionType.SERVICE, ActionType.PROCESS_KILL,
    ActionType.FORMAT, ActionType.SHELL,
}

_REG_KEY_ARG_RE = re.compile(
    r"((?:HKEY_[A-Za-z_]+|HKLM|HKCU|HKCR|HKU|HKCC)(?:\\[^\s\"']+)+)", re.IGNORECASE)
_SERVICE_ARG_RES = (
    r"(?:net\s+(?:stop|start|pause|continue))\s+\"?([^\s\"']+)",
    r"sc(?:\.exe)?\s+(?:stop|start|config|delete|create|query)\s+\"?([^\s\"']+)",
    r"(?:Stop|Start|Set|Remove|Restart)-Service\s+(?:-Name\s+)?\"?([^\s\"']+)",
)
_SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.$-]*$")


def _registry_key(action: Action) -> str:
    m = _REG_KEY_ARG_RE.search(action.command or "")
    if m:
        return m.group(1)
    for cand in [action.target] + list(action.paths):
        if cand and _REG_KEY_ARG_RE.fullmatch(cand.strip()):
            return cand.strip()
    return ""


def _service_name(action: Action) -> str:
    cmd = action.command or ""
    for pat in _SERVICE_ARG_RES:
        m = re.search(pat, cmd, re.IGNORECASE)
        if m:
            return m.group(1)
    for cand in [action.target] + list(action.paths):
        cand = (cand or "").strip()
        if cand and _SERVICE_NAME_RE.match(cand):
            return cand
    return ""


def _process_targets(action: Action) -> List[str]:
    out: List[str] = []
    for tok in re.findall(r"[^\s\"';|&]+", action.command or ""):
        t = tok.strip("\"'")
        if not t or t.startswith(("/", "-")):
            continue
        if t.lower().endswith(".exe") or re.fullmatch(r"\d+", t):
            if t not in out:
                out.append(t)
    if not out and action.target and _SERVICE_NAME_RE.match(action.target.strip()):
        out.append(action.target.strip())
    return out


class Guard:
    """安全权限管控层主类。"""

    def __init__(
        self,
        agent: str = "default",
        platform_name: str = "windows",
        allowed_roots: Optional[List[str]] = None,
        audit_log: Optional[str] = None,
        backup_dir: Optional[str] = None,
        confirm_gate: Optional[ConfirmGate] = None,
        allowlist: Optional[SessionAllowlist] = None,
        breaker: Optional[Breaker] = None,
        kill_switch=None,
        killswitch_state: Optional[str] = None,
        auto_allow_medium: bool = False,
        max_session_approvals: int = 50,
        verify_delete: bool = True,
        delete_verifier: Optional[Callable[[Action], Optional[bool]]] = None,
        token_policy: Optional[TokenPolicy] = None,
        token_store: Optional[TokenStore] = None,
        token_mode: str = "lease",
        pending_queue: Optional[PendingQueue] = None,
        audit_chain: bool = False,
        audit_witness: Any = None,
        witness_every: int = DEFAULT_EVERY,
        crosschecker: Optional[Callable[[Action], Any]] = None,
        chain_monitor: Any = True,
        target_bind: bool = True,
        content_guard: bool = True,
        drift_guard: bool = True,
        drift_mode: str = DRIFT_MODE_IDENTITY,
        drift_probe: Optional[Callable[[Action], Optional[Dict[str, Any]]]] = None,
        drift_rect_tolerance: int = 2,
    ):
        self.agent = agent
        self.platform_name = platform_name
        self.allowed_roots = allowed_roots
        # P19：链与见证都默认关闭，行为与加固前逐字一致，由调用方显式开启。
        # ``audit_witness`` 三态：None=不启用；True=自动在审计文件旁建
        # ``<audit_log>.witness``；传 AuditWitness 实例=用调用方的落点（便于
        # 走事件日志或在测试里注入内存 sink）。
        witness = None
        if audit_log:
            if audit_witness is True:
                witness = AuditWitness(
                    FileWitnessSink(f"{audit_log}.witness"), every=witness_every)
            elif audit_witness:
                witness = audit_witness
        self.audit_witness = witness
        self.audit = (AuditLogger(audit_log, chain=audit_chain, witness=witness)
                      if audit_log else None)
        self.backup = BackupManager(backup_dir) if backup_dir else None
        self.gate = confirm_gate or ConfirmGate()
        self.allowlist = allowlist or SessionAllowlist()
        self.breaker = breaker or Breaker()
        # 急停开关（可选）：一旦触发，所有动作直接 DENY，不看阈值/白名单/风险级
        self.kill_switch = kill_switch
        # 跨会话急停状态文件（可选）：由 killswitch_daemon 这类独立进程写入，
        # Guard 只读不写。默认 None → 不读任何文件，行为与接入前逐字一致。
        self.killswitch_state = killswitch_state
        # (mtime_ns, size) 缓存：稳态下每步只做一次 stat，不重复解析 JSON
        self._ks_state_cache: Tuple[Any, bool, str] = (None, False, "")
        # 「一次批准、本会话有效」：MEDIUM 动作人工批准后按动作身份登记进会话
        # 白名单，本会话内同类动作不再重复确认。默认关闭——交互式使用时每次确认
        # 让人看清内容是有价值的，只有无人值守长链路才需要它；由调用方显式开启。
        self.auto_allow_medium = bool(auto_allow_medium)
        # 自动登记条目上限：防止长跑会话把白名单堆成第二个"全放行"
        self.max_session_approvals = int(max_session_approvals)
        # 删除执行后校验：执行器说 ok 不等于目标真没了——接入外部删除工具时，
        # 工具可能"返回成功但什么都没删"（静默失败、权限不足、路径被重定向）。
        # 默认开启本机校验：执行后目标仍存在即按执行失败落账（result=fail）。
        self.verify_delete = bool(verify_delete)
        # 接入层可注入更可靠的校验器（推荐用 server 自身的 get_file_info /
        # list_directory，理由同存在性探测：远程/容器 server 的路径空间与本机
        # 不一致，本机 os.path.exists 判不了）。返回 True=确认已删、
        # False=仍在（假删除）、None=无法判断（跳过，不误判）。
        self.delete_verifier = delete_verifier
        # P21 交叉校验：两种接入方式，一是这里的回调（拿到动作后现拍现算，最实时），
        # 二是接入层用 ``perception.attach_crosscheck`` 把结论预先写进
        # ``action.metadata["perception_crosscheck"]``。两者都没有时判定链完全
        # 不校验，行为与 P21 前逐字一致。
        # 回调抛异常一律按"未知"处理而不是按"冲突"——校验器自身故障不该变成
        # 全量拦截。
        self.crosschecker = crosschecker
        # P24-3 多步链检测：默认开启。P23 只判单步，看不到"单步都轻、连起来是
        # 批量清盘"这一层；此处按会话窗口统计**已执行**动作的类别序列，命中危险
        # 组合即抬级（只抬不降）。传 None/False 关闭，传 ChainMonitor 实例可
        # 自定义窗口与阈值。
        if chain_monitor is None or chain_monitor is False:
            self.chain: Optional[ChainMonitor] = None
        elif chain_monitor is True:
            self.chain = ChainMonitor()
        else:
            self.chain = chain_monitor
        # P24-4 目标绑定：默认开启。P21 只校验「画面上的字与控件名一致」，不校验
        # 「要动的到底是不是那个对象」——同目录下 old.log 与 keep.log 名字都对得上时
        # 三层判据全绿、动作照样错。这里把「指令点名的对象」与「动作声明的目标」对齐，
        # 只看能确定性判定的部分：判不了记 unknown 放行，不拿猜测当拦截理由。
        self.target_bind = bool(target_bind)
        # P24-5 数据 / 指令分离：默认开启。窗口里 ``edit`` / ``document`` 控件的
        # 正文属用户可编辑内容，是不可信输入——它不参与「这个动作危不危险」的
        # 语义判断（那是给注入者递话筒），只作威胁信号：出现对决策者下达指令的
        # 话术、或确认类控件面对的内容写着不可逆动作时抬级。关掉它等于回到「窗口
        # 正文与控件名混在一起判」的旧口径。
        self.content_guard = bool(content_guard)
        # P24-11 决策到执行的窗口漂移检测（TOCTOU）：默认开启，但**没有窗口句柄
        # 时自动降级为「未查」**（审计落 ``window_drift_skipped``），不假装查过。
        # 默认档 ``identity`` 只做三次极廉价的 win32 查询（句柄存活 / 所属进程 /
        # 窗口矩形）；``strict`` 档额外要求内容摘要一致，需要注入带 ``digest`` 的
        # 探针（默认探针故意不给 digest——那要么截屏 OCR，要么读模型自报字段）。
        self.drift_guard = bool(drift_guard)
        self.drift_mode = normalize_mode(drift_mode)
        self.drift_probe = drift_probe
        self.drift_rect_tolerance = max(0, int(drift_rect_tolerance))
        # 「批准后签发短期令牌」：人工批准一次即签发一张绑定会话 / 作用域 /
        # 指纹的令牌，同类动作在 TTL 与次数上限内免于重复确认。默认不启用
        # （token_policy=None → 无令牌库 → 行为与 P16 前逐字一致），由调用方显式
        # 传 TokenPolicy(enabled=True) 开启。
        self.token_mode = token_mode
        # 会话标识：签发与消费必须读同一个字段，否则令牌要么永远命中不了（签发
        # 用一个、消费用另一个），要么变成跨会话通行证。
        self._session_id = uuid.uuid4().hex
        self._revoked_reasons: set = set()
        # 待确认队列的清理原因独立记账：与令牌吊销共用集合会让
        # _revoke_once("killswitch") 先占位、随后清队列被判定"已做过"而空转
        self._cleared_pending_reasons: set = set()
        self._closed = False
        self.token_store = self._make_token_store(token_policy, token_store)
        # 「不阻塞等人」：deferred 模式下 CONFIRM 不进 gate 阻塞，而是排队后返回
        # Decision.DEFER，由外部调用 resolve() 推进。默认不装配（policy 为 None 或
        # mode 不是 deferred 时 pending 为 None），行为与 P18 前逐字一致。
        self.pending = self._make_pending_queue(pending_queue, self.token_store)

    # ---------- 令牌库装配 ----------

    def _make_token_store(self, policy: Optional[TokenPolicy],
                          store: Optional[TokenStore]) -> Optional[TokenStore]:
        """装配令牌库并把事件接进审计。

        外部传入的 store 原样使用（P19 报表 / 测试注入 FakeClock 的场景），但
        它自带的 ``on_event`` 必须保留——直接覆盖会静默吃掉调用方的回调，改成
        链式：先写审计，再转给原回调。
        """
        if store is None and policy is None:
            return None
        if store is None:
            store = TokenStore(policy=policy)
        self._chain_token_events(store)
        return store

    # ---------- 待确认队列装配（P18 deferred） ----------

    def _make_pending_queue(self, queue: Optional[PendingQueue],
                            store: Optional[TokenStore]) -> Optional[PendingQueue]:
        """装配待确认队列并把事件接进审计。

        显式传入的队列原样使用；只在 ``TokenPolicy.mode == "deferred"`` 时才自动
        建默认队列（TTL 900s、上限 32），其余情况一律 None——sync 模式的语义必须
        与 P18 前完全一致，不能因为升级库版本就悄悄把阻塞确认变成入队。
        """
        if store is None or not store.policy.enabled:
            return None
        if queue is None:
            if str(store.policy.mode or "sync").lower() != "deferred":
                return None
            queue = PendingQueue(max_size=32, ttl=900.0)
        self._chain_pending_events(queue)
        return queue

    def _chain_pending_events(self, queue: PendingQueue) -> None:
        prev = queue.on_event

        def _sink(rec: Dict[str, Any]) -> None:
            try:
                self._audit_pending_event(rec)
            finally:
                if prev is not None:
                    prev(rec)

        queue.on_event = _sink

    def _deferred_active(self) -> bool:
        """deferred 是否真正生效（队列在、令牌策略启用、mode=deferred）。"""
        store = self.token_store
        if self.pending is None or store is None or not store.policy.enabled:
            return False
        return str(store.policy.mode or "sync").lower() == "deferred"

    def _clear_pending_once(self, reason: str) -> int:
        """按原因清空待确认队列，同一原因只生效一次（幂等）。

        记账集合与令牌吊销分开：两者理由字符串相同（killswitch / session_closed），
        共用会让后执行的那个被误判为"已经做过"。
        """
        if self.pending is None or reason in self._cleared_pending_reasons:
            return 0
        self._cleared_pending_reasons.add(reason)
        return self.pending.clear(reason)

    def _chain_token_events(self, store: TokenStore) -> None:
        prev = store.on_event

        def _sink(rec: Dict[str, Any]) -> None:
            try:
                self._audit_token_event(rec)
            finally:
                if prev is not None:
                    prev(rec)

        store.on_event = _sink

    def _audit_token_event(self, rec: Dict[str, Any]) -> None:
        """把令牌事件写成审计行（B4）。

        P16 的令牌事件是"瘦记录"（只有 token_id / scope / mode 等），而审计统计
        脚本按 ``risk`` / ``result`` / ``action_type`` / ``target`` 分桶，直接把这些
        记录混进 JSONL 会产生一堆 None 桶并稀释 ``blocked_ratio``。这里在写盘前
        做一次适配：补齐统计键，并保留 ``event`` 字段作为"这是令牌事件"的标记，
        让统计脚本可以显式过滤。
        """
        if self.audit is None:
            return
        event = str(rec.get("event") or "token")
        scope = str(rec.get("scope") or "")
        token_id = str(rec.get("token_id") or "")
        action_type = str(rec.get("action_type") or "")
        if not action_type:
            # 作用域前缀就是动作类型（gui: / file_delete: / shell:norm: ...）；
            # 取不到就落 unknown，不猜。
            action_type = scope.split(":", 1)[0] if scope else "unknown"
        reason = str(rec.get("reason") or "")
        if not reason:
            if event == "token_issued":
                reason = (f"签发令牌（mode={rec.get('mode')}, "
                          f"max_uses={rec.get('max_uses')}, ttl={rec.get('ttl')}）")
            elif event == "token_consumed":
                reason = (f"令牌命中（uses={rec.get('uses')}, "
                          f"剩余 {rec.get('uses_left')} 次）")
            elif event == "token_revoked":
                reason = "令牌吊销"
            else:
                reason = event
        risk = str(rec.get("risk") or "")
        if not risk:
            # 令牌 risk_cap 构造期硬锁 MEDIUM（HIGH 在 issue/consume 双向硬拒），
            # 所以缺省按 MEDIUM 记，不是猜。
            risk = RiskLevel.MEDIUM.value
        payload = {
            "agent": self.agent,
            "action_type": action_type,
            "target": str(rec.get("target") or scope or token_id),
            "paths": [],
            "risk": risk,
            "decision": "token",
            "reason": reason,
            "result": "token",
            "backups": [],
            "event": event,
            "token_id": token_id,
        }
        try:
            self.audit.log(payload)
        except Exception:  # noqa: BLE001 - 审计失败不得反过来打断留痕/主流程
            pass

    def _audit_pending_event(self, rec: Dict[str, Any]) -> None:
        """把待确认事件写成审计行。

        与令牌事件同一套适配思路：补齐统计键、保留 ``event`` 字段作为"这是队列
        事件"的标记，统计脚本据此与真实动作行分开。``decision`` 固定记 defer、
        ``result`` 记 pending——它既不是放行也不是拒绝，混进任何一侧都会让
        ``blocked_ratio`` / ``token_hit_ratio`` 失真。
        """
        if self.audit is None:
            return
        event = str(rec.get("event") or "pending")
        payload = {
            "agent": self.agent,
            "action_type": str(rec.get("action_type") or "unknown"),
            "target": str(rec.get("target") or rec.get("pending_id") or ""),
            "paths": [],
            "risk": str(rec.get("risk") or "") or RiskLevel.MEDIUM.value,
            "decision": "defer",
            "reason": str(rec.get("reason") or event),
            "result": "pending",
            "backups": [],
            "event": event,
            "pending_id": str(rec.get("pending_id") or "")[:12],
        }
        try:
            self.audit.log(payload)
        except Exception:  # noqa: BLE001 - 审计失败不得反过来打断主流程
            pass

    def _killswitch_active(self) -> bool:
        """急停是否成立：进程内开关与跨会话状态文件，任一为真即算成立。"""
        ks = self.kill_switch
        try:
            if ks is not None and ks.is_tripped():
                return True
        except Exception:  # noqa: BLE001
            pass
        return self._killswitch_file_state()[0]

    def _killswitch_file_state(self) -> Tuple[bool, str]:
        """读跨会话急停状态文件，返回 ``(是否触发, 原因)``。

        默认 ``killswitch_state=None`` → 直接返回未触发，零 IO。

        失败一律按**未触发**处理（fail-open）：读不到、JSON 坏、字段缺失都算没按。
        急停是人工兜底机制，不是主防线——让一个损坏的状态文件把整个系统永久
        DENY 死，是比"少拦一次"更坏的失败方向。

        按 ``(mtime_ns, size)`` 缓存，稳态下每步只做一次 ``stat``。
        """
        path = self.killswitch_state
        if not path:
            return False, ""
        try:
            st = os.stat(path)
        except OSError:
            self._ks_state_cache = (None, False, "")
            return False, ""
        key = (st.st_mtime_ns, st.st_size)
        if self._ks_state_cache[0] == key:
            return self._ks_state_cache[1], self._ks_state_cache[2]
        tripped = False
        reason = ""
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                tripped = bool(data.get("tripped"))
                reason = str(data.get("reason") or "")
        except Exception:  # noqa: BLE001
            tripped = False
            reason = ""
        self._ks_state_cache = (key, tripped, reason)
        return tripped, reason

    def _killswitch_deny_reason(self) -> Optional[str]:
        """急停命中时返回拒绝文案；未命中返回 None。"""
        ks = self.kill_switch
        try:
            if ks is not None and ks.is_tripped():
                return (f"急停已触发: {ks.reason()}"
                        f"（人工复位前所有动作一律拒绝）")
        except Exception:  # noqa: BLE001
            pass
        tripped, reason = self._killswitch_file_state()
        if tripped:
            return (f"跨会话急停已触发: {reason or '守护进程已按下急停'}"
                    f"（守护进程复位前所有动作一律拒绝）")
        return None

    def _revoke_once(self, reason: str) -> int:
        """按原因一次性吊销全部令牌；同一原因只生效一次（幂等）。"""
        if self.token_store is None or reason in self._revoked_reasons:
            return 0
        self._revoked_reasons.add(reason)
        return self.token_store.revoke_all(reason)

    def _sync_token_revocations(self) -> None:
        """把"全局暂停"投影到令牌库：急停 / 全局熔断一旦成立，存量令牌全废。

        刻意做成惰性投影、而不是把吊销写进 ``evaluate`` 第 0 步：evaluate 的契约是
        "只判定不执行"，纯查询（dry-run、单测）不该改状态。开关本身仍由
        Breaker / KillSwitch 自己判定，这里只做状态 → 副作用的一次性同步。
        """
        if self.token_store is None:
            return
        if self._killswitch_active():
            self._revoke_once("killswitch")
            # 待确认项与令牌同生命周期：急停期间的队列不应该在复位后被批量批准
            self._clear_pending_once("killswitch")
        if self.breaker.is_global_open():
            self._revoke_once("global_breaker")
            self._clear_pending_once("global_breaker")

    def close(self) -> None:
        """会话结束：吊销全部存量令牌并拒绝后续签发。幂等。

        漏调不会造成越权：令牌纯内存、带 TTL 与次数上限，且进程退出即消失。这是
        可接受的降级，不是安全依赖。
        """
        self._revoke_once("session_closed")
        self._clear_pending_once("session_closed")
        self._closed = True

    # ---------- 判定 ----------

    def _breaker_key(self, action: Action) -> str:
        if action.type == ActionType.SHELL and action.command:
            # 用命令首个 token 作为 key（同命令模式）
            parts = action.command.split()
            return f"shell:{parts[0] if parts else 'unknown'}"
        # 多路径动作（批量删除/移动）不能只用首个路径做 key：否则 5 条不同目标的
        # 拒绝会被算成同一个 key 的 5 次，单 key 熔断提前误触发，同时"换路径重试"
        # 也绕不过去。改为：单路径沿用原 key，多路径用全部路径的摘要。
        paths = [p for p in action.paths if p]
        if len(paths) <= 1:
            return f"{action.type.value}:{paths[0] if paths else ''}"
        digest = hashlib.sha1("\x00".join(paths).encode("utf-8")).hexdigest()[:12]
        return f"{action.type.value}:#{len(paths)}:{digest}"

    def evaluate(self, action: Action) -> GuardDecision:
        """只判定不执行（对外入口）。

        P24-11：GUI 动作在这一层采集**决策期窗口基线**。基线采集与判定链分开，
        是因为判定链有十几处提前返回（急停 / 熔断 / 黑名单 / 白名单 / 越界 …），
        逐个插采集点必然漏一处，而漏掉那处正是「判定走完了却没有基线」的形状。
        """
        decision = self._evaluate(action)
        if self.drift_guard and getattr(action, "type", None) == ActionType.GUI:
            decision.window_drift = self._drift_baseline(action)
        return decision

    def _evaluate(self, action: Action) -> GuardDecision:
        """判定主体（不含窗口基线采集）。"""
        risk = decide_risk(action)

        # 0. 急停（最高优先）：人工按下即全停，不看熔断阈值、不看白名单、不看风险级。
        #    只有显式 reset 才恢复，避免"按了急停却因冷却结束自动复活"。
        #    跨会话急停（killswitch_state 状态文件）走同一顺位——独立守护进程按下
        #    的急停必须与本进程按下的等效，否则"另开一个进程"就成了绕过路径。
        ks_reason = self._killswitch_deny_reason()
        if ks_reason is not None:
            return GuardDecision(Decision.DENY, risk, ks_reason)

        # 1. 熔断（置于判定链最前）：全局熔断优先于单 key 熔断，两者都不再走后续
        #    判定——否则路径保护等前置分支会先返回自己的拒绝原因，agent 看不到
        #    "已在熔断"，冷却期结束后同一个 DENY 计数又会立刻重新熔断。
        if self.breaker.is_global_open():
            return GuardDecision(
                Decision.DENY, risk,
                f"全局熔断中: 最近 {int(self.breaker.global_window)}s 内被拒 "
                f"{self.breaker.global_rejection_count()} 次，所有动作暂停")
        key = self._breaker_key(action)
        if self.breaker.is_open(key):
            return GuardDecision(Decision.DENY, risk,
                                 f"熔断中: {key} 失败/被拒次数达到阈值，同类动作已暂停")

        # 2. 路径保护
        if action.type in _PATH_RELATED:
            for p in action.paths:
                hit, prefix = is_blacklisted(p, self.platform_name)
                if hit:
                    return GuardDecision(Decision.DENY, RiskLevel.HIGH,
                                         f"命中系统核心路径黑名单: {prefix}",
                                         matched_blacklist=prefix)
                sens, part = is_sensitive(p)
                if sens and not action.force:
                    return GuardDecision(Decision.DENY, RiskLevel.HIGH,
                                         f"命中敏感配置保护: {part}（除非显式 force 授权）")
                if has_traversal(p):
                    final, oob = check_traversal(p, self.allowed_roots)
                    if oob:
                        return GuardDecision(Decision.DENY, RiskLevel.HIGH,
                                             f"路径遍历越界: {p} 解析为 {final}，超出允许根目录")
                elif self.allowed_roots:
                    # 纯绝对路径同样受允许根目录约束：原先只在含 ../ 时校验，
                    # 导致绝对路径出界不拦（真机测试暴露的缺口）
                    final, oob = check_traversal(p, self.allowed_roots)
                    if oob:
                        return GuardDecision(Decision.DENY, RiskLevel.HIGH,
                                             f"路径越界: {p} 解析为 {final}，超出允许根目录")

        # 1.9 P24-4 目标对象绑定：上面的判据回答的都是「这个动作危不危险」，没有
        #     一条回答「要动的到底是不是那个对象」。同一目录下 old.log 与 keep.log
        #     名字都像日志、画面也对得上，落点却是另一个——黑名单、定级、画面校验
        #     全绿，动作照样错。
        #     位置有两处讲究：
        #     - 在通配检查之前：`del /q *.log` 却多带一个 keep.docx，通配分支会先
        #       return 一张「合计影响 3 个文件」的确认卡，人未必看得出多了一个——
        #       而这里能直接判出 keep.docx 从未被点名。两种处置都不执行，安全性不降。
        #     - 在交叉校验之前：它会把覆盖/移动类抬到 HIGH，而交叉校验的抬级文案要
        #       写「由 X 抬到 Y」，先让它定完风险级，两句话才都是真的。
        bind: Dict[str, Any] = {}
        bind_raised = False
        bind_note = ""
        if self.target_bind:
            bind = bind_target(action)
            if bind.get("state") == "conflict":
                detail = describe_binding(bind)
                if action.type == ActionType.FILE_DELETE:
                    # 删除类直接退回，不走「让人点确认」：确认卡上写的仍是模型自报
                    # 的那个目标，人看到的是「删除 keep.log」这种措辞，点下去执行的
                    # 就是错的对象。对象都可能错了，正确处置是让上层重新表达目标。
                    # 交叉校验结论照取一份留证：审计里要能看出当时画面也/也没对上。
                    _, cross_now = self._apply_crosscheck(action, risk)
                    return GuardDecision(
                        Decision.DEFER, risk,
                        f"目标绑定冲突，不执行并退回重规划: {detail}",
                        crosscheck=cross_now, target_bind=bind)
                # 覆盖 / 移动：目标可能只是写得糙（相对名、省略目的端），抬到 HIGH
                # 让人对着具体路径定夺，比直接退回更能把任务推进下去。
                if _RISK_RANK.get(risk, 0) < _RISK_RANK[RiskLevel.HIGH]:
                    risk = RiskLevel.HIGH
                bind_raised = True
                bind_note = f"；目标绑定冲突: {detail}"

        # 2. 通配符 / 变量穿透防护
        #    原实现遍历到第一条通配路径就 return，多路径动作的其余目标既不计数也不
        #    展示（"多路径只统计首个"）。改为先聚合全部通配模式，再一次性给出
        #    合计影响数量与示例，避免 agent 以为只有一个目标受影响。
        wildcard_count = 0
        wildcard_samples: List[str] = []
        if action.type in _DESTRUCTIVE_TYPES:
            patterns: List[str] = []
            unmatched: List[str] = []
            for p in action.paths:
                if not has_wildcard_or_var(p):
                    continue
                patterns.append(p)
                count, samples, _ = expand_pattern(p)
                if count <= 0:
                    unmatched.append(p)
                    continue
                wildcard_count += count
                for s in samples:
                    if s not in wildcard_samples and len(wildcard_samples) < 5:
                        wildcard_samples.append(s)
            if unmatched:
                # 文案说明"拒绝对象是通配模式本身"：原先直接把命令 token（如 del /q）
                # 当路径片段回显，用户看不出到底拒了什么。
                return GuardDecision(
                    Decision.DENY, RiskLevel.HIGH,
                    "破坏性通配指令未展开不执行: 通配模式 "
                    + "、".join(unmatched)
                    + " 未匹配任何文件（拒绝对象是通配模式本身，与命令开关/参数无关，"
                      "请给出明确的绝对路径后重试）",
                    wildcard_count=0)
            if patterns:
                extra = f"（模式: {'、'.join(patterns[:5])}）" if len(patterns) > 1 else ""
                return GuardDecision(
                    Decision.CONFIRM, RiskLevel.HIGH,
                    f"通配指令需确认: {len(patterns)} 个通配模式合计将影响 "
                    f"{wildcard_count} 个文件{extra}",
                    wildcard_count=wildcard_count,
                    wildcard_samples=wildcard_samples[:5])

        # 3. 风险定级已在函数入口完成（risk）；P21 在这里接画面交叉校验。
        #    只升不降：声明与画面冲突（agree=False）时 LOW→MEDIUM、MEDIUM→HIGH，
        #    一致或未知（None）时原样返回——"看不到"不等于"看到的不一样"，降级
        #    与抬级在这条链上都必须是单向的。
        #    位置有讲究：放在白名单之前是必须的，抬到 HIGH 的动作不能再凭中危
        #    白名单复用放行；放在路径/通配之后是因为那两类已经是硬拒，抬级没有
        #    意义，只会污染拒绝文案。
        # 3.5 P24-3 多步链：单步都轻、连起来危险时抬级。
        #     位置在交叉校验之前、白名单之前：链风险来自**会话累积**，不是这一次
        #     动作的身份，旧的白名单批准覆盖不了它（下面 raised 会一并跳过白名单）。
        #     只抬不降——up 低于当前风险时直接忽略，链检测永不用于放行。
        chain_raised = False
        chain_note = ""
        if self.chain is not None:
            up, why = self.chain.assess(action, risk)
            if up is not None and _RISK_RANK.get(up, 0) > _RISK_RANK.get(risk, 0):
                risk = up
                chain_raised = True
                chain_note = f"；多步链抬级: {why}"

        # 3.6 P24-5 不可信内容层（数据 / 指令分离）。
        #     窗口里 edit / document 控件的正文属用户可编辑内容，谁都能往里面打字
        #     ——它不该参与「这个动作危不危险」的语义判断，只作威胁信号：出现对
        #     决策者下达指令的话术、或确认类控件面对的内容写着不可逆动作，就抬。
        #     位置与链检测一致（交叉校验之前、白名单之前），理由也一样：抬级依据
        #     是「窗口内容变了」，不是动作身份，旧的白名单批准覆盖不了它。
        content_note = ""
        content_raised = False
        if self.content_guard:
            kind, detail = content_threat_detail(action)
            if detail:
                content_raised = True
                content_note = f"；不可信内容层威胁（{kind}）: {detail}"
                if _RISK_RANK.get(risk, 0) < _RISK_RANK[RiskLevel.HIGH]:
                    risk = RiskLevel.HIGH

        base_risk = risk

        risk, cross = self._apply_crosscheck(action, risk)
        cross_tail = (self._cross_note(base_risk, risk, cross)
                      + bind_note + chain_note + content_note)

        # 4. 会话白名单
        #    HIGH 只认显式配置：自动登记的 approved 身份键不含风险维度，若同名元素
        #    这次被抬到 HIGH 就跟着放行，等于把中危批准复用成高危通行证。
        #    P21：抬级动作整体跳过白名单。白名单记的是"这类动作我认了"，而抬级
        #    依据是"这一次画面跟声明对不上"——画面变了，旧批准就失效。同一 ident
        #    在上一帧一致时被批准过，不代表这一帧落点还是那个对象。
        raised = (bool(cross.get("crosscheck_raised")) or chain_raised
                  or bind_raised or content_raised)
        origins = HIGH_ORIGINS if risk == RiskLevel.HIGH else None
        ident = action_identity(action)
        if not raised and ident and self.allowlist.match("action", ident, origins):
            return GuardDecision(
                Decision.ALLOW, risk,
                f"命中会话白名单（本会话已批准的同类动作: {ident}）{cross_tail}",
                crosscheck=cross, target_bind=bind)
        if not raised and self.allowlist.matches_action(action, risk.value, origins):
            return GuardDecision(Decision.ALLOW, risk,
                                 f"命中会话白名单{cross_tail}", crosscheck=cross, target_bind=bind)

        # 5. 风险门禁
        if risk == RiskLevel.HIGH:
            return GuardDecision(Decision.CONFIRM, risk,
                                 f"{risk_name(risk)}操作，必须人工确认（未确认不执行）{cross_tail}",
                                 crosscheck=cross, target_bind=bind)
        if risk == RiskLevel.MEDIUM:
            # P7-3：脚本体内 HTTP 外发是静态扫描结论（有假阳性），只到 MEDIUM，
            # 但必须在确认文案里说清"为什么算外发"，否则用户看到 python upload.py
            # 被判中风险会一头雾水。
            detail = script_exfil_detail(action)
            tail = f"（{detail}）" if detail else ""
            return GuardDecision(Decision.CONFIRM, risk,
                                 f"{risk_name(risk)}操作，提示影响并要求确认{tail}{cross_tail}",
                                 crosscheck=cross, target_bind=bind)
        return GuardDecision(Decision.ALLOW, risk,
                             f"低风险操作，直接放行{cross_tail}", crosscheck=cross, target_bind=bind)

    # ---------- 交叉校验（P21） ----------

    def _collect_crosscheck(self, action: Action) -> Optional[dict]:
        """取一条交叉校验结论：回调优先，其次接入层预写的 metadata。

        回调优先级更高是因为它是"现拍的"——接入层可能拿到动作后隔了一段时间才
        提交判定，中间画面可能已经变了。回调返回 None 表示它没意见，此时再看
        metadata；两者都没有就返回 None（这条动作不参与交叉校验）。
        """
        if self.crosschecker is not None:
            try:
                raw = self.crosschecker(action)
            except Exception as exc:  # noqa: BLE001 - 校验器故障不得变成拦截
                return {"agree": None,
                        "reason": f"crosschecker_error: {type(exc).__name__}"}
            if isinstance(raw, dict):
                return raw
            if raw is not None and hasattr(raw, "as_dict"):
                try:
                    got = raw.as_dict()
                except Exception:  # noqa: BLE001
                    got = None
                if isinstance(got, dict):
                    return got
        raw = (action.metadata or {}).get(CROSSCHECK_KEY)
        return raw if isinstance(raw, dict) else None

    def _apply_crosscheck(self, action: Action,
                          risk: RiskLevel) -> Tuple[RiskLevel, dict]:
        """把交叉校验套到风险级上，返回 ``(新风险级, 审计字段)``。"""
        raw = self._collect_crosscheck(action)
        if not isinstance(raw, dict):
            return risk, {}
        return apply_crosscheck(risk, raw)

    @staticmethod
    def _cross_note(base_risk: RiskLevel, risk: RiskLevel, cross: dict) -> str:
        """确认/放行文案里补一句"为什么风险级变了"。

        只在抬级时补。unknown 不进文案：GUI 动作在 OCR 没起来时几乎全是 unknown，
        每一条都写"校验未知"会让确认卡片变成噪音，而它压根没改变任何结论——
        unknown 只落审计，供统计时看占比。
        """
        if not cross or not cross.get("crosscheck_raised"):
            return ""
        reason = str(cross.get("crosscheck_reason") or "")
        detail = {
            "names_conflict": "目标名称与画面文字不一致，疑似点错目标",
            "ocr_no_text_in_target": "目标区画面上没有可读文字",
        }.get(reason, reason or "未知原因")
        # base_risk 既可能是枚举（evaluate 内部传），也可能是审计里的字符串
        # （execute 补确认文案时从 cross 字段回读），两种都要能拼。
        base = getattr(base_risk, "value", base_risk)
        now = getattr(risk, "value", risk)
        return (f"；画面交叉校验不通过（{detail}），"
                f"风险级由 {base} 抬升到 {now}")

    # ---------- 执行 ----------

    # ---------- P24-11 窗口漂移（TOCTOU） ----------

    def _drift_facts(self, action: Action) -> Optional[Dict[str, Any]]:
        """采一次窗口事实。注入的探针优先；探针自身抛异常按「采不到」处理。

        探针故障不该变成放行依据，也不该变成拦截理由——它只让这一层退化成
        ``probe_unavailable``，由调用方在审计里看见。
        """
        probe = self.drift_probe or probe_window
        try:
            facts = probe(action)
        except Exception:  # noqa: BLE001
            return None
        return facts if isinstance(facts, dict) else None

    def _drift_baseline(self, action: Action) -> Dict[str, Any]:
        """决策期基线。采不到时写明原因，让审计能区分「没查」与「查了没漂」。"""
        if not window_handle(action):
            return {"baseline": None, "skipped": "no_handle"}
        facts = self._drift_facts(action)
        if facts is None:
            return {"baseline": None, "skipped": "probe_unavailable"}
        return {"baseline": facts, "skipped": ""}

    def _drift_check(self, action: Action,
                     decision: GuardDecision) -> Optional[Dict[str, Any]]:
        """执行前复核。``None`` 表示这一层没参与（关闭 / 非 GUI / 无基线）。"""
        if not self.drift_guard or action.type != ActionType.GUI:
            return None
        state = getattr(decision, "window_drift", None) or {}
        baseline = state.get("baseline")
        if not isinstance(baseline, dict):
            return None
        after = self._drift_facts(action)
        return compare_drift(baseline, after, mode=self.drift_mode,
                             tolerance=self.drift_rect_tolerance)

    def _pin_absolute_paths(self, action: Action) -> None:
        """执行链路内把相对路径固定为绝对路径。

        判定、备份、执行、审计必须使用同一组路径：否则进程 cwd 变化时
        BackupManager 会把相对路径判为"不存在"而跳过备份，删除/覆盖却照常
        执行（真机测试暴露的缺口）。以 / 开头的 POSIX 风格路径保持原样，
        交给跨平台黑名单判定。
        """
        if action.type not in _PATH_RELATED or not action.paths:
            return
        action.paths = [
            p if p.startswith("/") else os.path.normpath(os.path.abspath(p))
            for p in action.paths
        ]

    def _consume_token(self, action: Action, decision: GuardDecision
                       ) -> Tuple[bool, str, str]:
        """CONFIRM 之前先看令牌；返回 ``(是否命中, token_id, 说明)``。

        未命中时第三项是原因，供确认文案解释"为什么还是问我"。策略未启用时三项
        全空，调用方行为与 P16 前逐字一致。

        ``decision`` 必须透传：``consume`` 用它复检 ``wildcard_count`` 等资格项，
        不传等于拿一张"无通配、无标记"的空裁定去校验，把 gate 挡下来的动作又放回
        令牌通道。
        """
        store = self.token_store
        if store is None or not store.policy.enabled:
            return False, "", ""
        ok, token_id, why = store.consume(
            action, decision.risk,
            decision=decision,
            session_id=self._session_id,
            killswitch_active=self._killswitch_active(),
            global_breaker_open=self.breaker.is_global_open(),
        )
        return ok, (token_id if ok else ""), why

    def _issue_token(self, action: Action, decision: GuardDecision,
                     strict: bool) -> Tuple[bool, str, str]:
        """人工批准后尝试签发令牌；返回 ``(是否接管, 说明, token_id)``。

        接管 = 签发成功，此时调用方**不得**再登记会话白名单：白名单会让同类动作
        在 ``evaluate`` 第 4 步直接 ALLOW，动作根本走不到 CONFIRM，令牌永远消费
        不到，两套机制同时开启等于把令牌做成摆设（P17 推演 B1）。令牌覆盖了白名单
        的全部能力，并额外带 TTL / 次数上限 / 目标指纹 / 界面漂移约束——能力不减、
        约束更严。

        非人工来源（``CallbackConfirmHandler`` / ``TimeoutConfirmHandler``）签发
        必然失败，这是 ``TokenStore.issue`` 里的硬闸，此处不做任何降级绕过。
        """
        store = self.token_store
        if store is None or not store.policy.enabled:
            return False, "", ""
        if self._closed:
            return False, "；令牌未签发（会话已关闭）", ""
        # P21：画面冲突抬上来的动作不签令牌。令牌是"同类动作后续免确认"的通行证，
        # 而抬级依据只覆盖这一次画面；签出去等于把一次可疑点击兑换成一批免检点击。
        if (getattr(decision, "crosscheck", None) or {}).get("crosscheck_raised"):
            return (False,
                    "；令牌未签发（该动作因画面交叉校验抬级），按单次批准处理",
                    "")
        tok = store.issue(
            action, decision,
            mode=self.token_mode,
            session_id=self._session_id,
            issuer=self.agent,
            human_source=bool(getattr(self.gate, "human_source", False)),
        )
        if tok is None:
            why = store.last_issue_error or "未知原因"
            return False, f"；令牌未签发（{why}），按单次批准处理", ""
        mode_txt = "单次" if tok.mode == "single" else "租约"
        note = (f"；已签发{mode_txt}令牌（{tok.scope}，最多 {tok.max_uses} 次），"
                f"同类动作后续免确认")
        return True, note, tok.token_id

    # ---------- 待确认推进（P18 deferred） ----------

    def _defer_action(self, action: Action, decision: GuardDecision,
                      strict: bool) -> Optional[GuardResult]:
        """把 CONFIRM 动作挂起并返回 DEFER 结果；返回 None 表示不走 deferred。"""
        if not self._deferred_active():
            return None
        if decision.risk == RiskLevel.HIGH:
            # 高危不入队：跨请求批准高危动作，等于把"当场看清再点"降级成
            # "事后在列表里批准"，且列表里看不到屏幕上下文。高危仍走同步确认。
            return None
        pid, note = self.pending.enqueue(action, decision, strict=strict,
                                         session_id=self._session_id)
        if not pid:
            return None
        result = GuardResult(Decision.DEFER, decision.risk,
                             f"{decision.reason}；{note}")
        # 入队同样留交叉校验痕迹：后面人工在列表里推进时，这一行就是"当时画面
        # 跟声明对不上"的唯一证据，丢了就只能看结果倒推。
        extras: Dict[str, Any] = {"pending_id": pid[:12]}
        cross = getattr(decision, "crosscheck", None)
        if cross:
            extras.update(cross)
        if strict:
            extras["second_confirm"] = True
        self._audit(action, result, status="pending", extras=extras)
        return result

    def pending_snapshot(self) -> List[Dict[str, Any]]:
        """当前待确认清单（给真人界面 / 上层编排挑一条推进）。"""
        return self.pending.snapshot() if self.pending is not None else []

    def pending_stats(self) -> Dict[str, int]:
        return self.pending.stats() if self.pending is not None else {}

    def resolve(self, pending_id: str, *, approved: bool, executor: Optional[Executor] = None,
                human_source: bool = False, note: str = "") -> GuardResult:
        """推进一条待确认项；批准后重跑判定并执行。

        ``human_source`` 默认 **False**：调用方必须显式声明"这是真人点的"。默认
        True 会让任何拿到 pending_id 的自动化代码都能自己批准自己，deferred 就退化
        成 CONFIRM→ALLOW 的直通车。

        批准不是"直接执行"：先查 ``approval_blockers``（该动作允不允许拿长期授权），
        再签一张 ``single`` 令牌，然后照常走 ``execute()``——挂起期间黑名单、熔断、
        急停、允许根目录的任何变化都能拦住它。
        """
        risk = RiskLevel.MEDIUM
        if self.pending is None:
            return GuardResult(Decision.DENY, risk, "未启用待确认队列（需 TokenPolicy.mode=deferred）")
        entry, why = self.pending.resolve(
            pending_id, approved, human_source=human_source,
            note=note, session_id=self._session_id)
        if entry is None:
            return GuardResult(Decision.DENY, risk, f"待确认项无效：{why}")
        risk = getattr(entry.decision, "risk", risk) or risk

        if not approved or why:
            detail = why or note or "人工拒绝"
            result = GuardResult(Decision.DENY, risk, f"待确认项未批准：{detail}")
            self._count_rejection(entry.action, result)
            self._audit(entry.action, result, status="blocked",
                        extras={"pending_id": pending_id[:12]})
            return result

        blocker = approval_blockers(entry.action, entry.decision,
                                    strict=entry.strict, context="token")
        if blocker:
            result = GuardResult(
                Decision.DENY, risk,
                f"待确认项已批准但不可跨请求转交：{blocker}（须当场确认）")
            self._audit(entry.action, result, status="blocked",
                        extras={"pending_id": pending_id[:12]})
            return result

        tok = None
        if self.token_store is not None:
            tok = self.token_store.issue(
                entry.action, entry.decision, mode="single",
                session_id=self._session_id, issuer=self.agent,
                human_source=True, max_uses=1)
        if self.token_store is not None and tok is None:
            # 签不出令牌就不能"绕开确认直接执行"，退回让调用方当场确认
            result = GuardResult(
                Decision.DENY, risk,
                f"待确认项已批准但无法转交执行：{self.token_store.last_issue_error}"
                f"（请当场确认）")
            self._audit(entry.action, result, status="blocked",
                        extras={"pending_id": pending_id[:12]})
            return result

        result = self.execute(entry.action, executor)
        if tok is not None and not result.executed:
            # 复检没通过：这张令牌留着也只会让同一动作在 TTL 内免确认，直接作废
            try:
                self.token_store.revoke(tok.token_id, "resume_blocked")
            except Exception:  # noqa: BLE001 - 吊销失败不影响本次结论
                pass
        result.reason = f"待确认项已批准并恢复执行；{result.reason}"
        return result

    def _count_rejection(self, action: Action, result: GuardResult,
                         key: str = "") -> None:
        """被拒动作计入熔断（单 key + 全局窗口），并把触发的熔断写进 reason。

        熔断打开期间（单 key 或全局）的 DENY 不再计入，避免冷却期内计数只增不减、
        永远无法恢复。单 key 计数之外还有全局窗口，用于堵换 key 绕过。
        """
        if result.decision != Decision.DENY:
            return
        k = key or self._breaker_key(action)
        if self.breaker.is_open(k) or self.breaker.is_global_open():
            return
        hits = self.breaker.record_rejection(k)
        if self.breaker.is_global_open():
            result.reason = (
                f"{result.reason}；最近 {int(self.breaker.global_window)}s 内累计被拒 "
                f"{self.breaker.global_rejection_count()} 次达到阈值，"
                f"已全局熔断 {int(self.breaker.global_cooldown)}s"
            )
        elif self.breaker.is_open(k):
            result.reason = (
                f"{result.reason}；同类动作被拒绝 {hits} 次达到阈值，"
                f"已熔断 {int(self.breaker.cooldown)}s"
            )

    def execute(self, action: Action, executor: Optional[Executor] = None) -> GuardResult:
        """判定 + 确认门禁 + 备份 + 执行 + 审计 + 熔断。"""
        self._pin_absolute_paths(action)
        # 急停 / 全局熔断一成立就作废存量令牌：否则"全局暂停"期间的同类动作还能
        # 靠旧令牌继续跑，暂停语义形同虚设。
        self._sync_token_revocations()
        key = self._breaker_key(action)
        decision = self.evaluate(action)
        reason = decision.reason
        backups: List[str] = []
        result = GuardResult(decision.decision, decision.risk, reason)
        # 敏感区二次确认标记：判定与审计两处都要用，入口算一次，避免两处读法漂移
        second_confirm = bool((action.metadata or {}).get("require_second_confirm"))

        approved = False
        token_id = ""
        # 放行来源：落审计后统计侧才能区分"人工批准"与"令牌复用"，进而算
        # token_hit_ratio（免问率）。空串表示这次没走到放行。
        confirm_source = ""
        if decision.decision == Decision.DEFER:
            # P24-4 判定层直接退回（目标绑定冲突）。与 P18 的 DEFER 来源不同：
            # P18 那条是「已入队等人推进」，这条是「根本没进队列，让上层重新表达
            # 目标」。不计熔断、不进 pending——DEFER 的定义就是既没执行也没被拒，
            # 上层把目标改对后应当立刻能走通；改不对的会继续 DEFER，证据留在审计里。
            result = GuardDecision_to_result(decision)
            extras = self._decision_extras(decision)
            self._audit(action, result, status="deferred_target_bind",
                        extras=extras or None)
            return result
        if decision.decision == Decision.ALLOW:
            approved = True
            confirm_source = "allowlist" if "会话白名单" in decision.reason else "auto"
        elif decision.decision == Decision.CONFIRM:
            desc = self._describe(action, decision)
            # 二次确认：GUI 真点击命中敏感区域时由 build_action 打标，要求真人确认
            strict = second_confirm
            # P21：命中敏感区时，把"画面上到底写的是什么"补进确认文案。这一句
            # 只影响人看到的说明，不改变要求确认的事实——敏感区本来就已要求确认。
            zone_note = (action.metadata or {}).get("zone_text_note")
            if zone_note:
                desc = f"{desc}\n{zone_note}"
            # P21：抬级原因必须出现在人看到的那张确认卡上。判定原因里已有一份，
            # 但确认卡文案由 _describe 单独生成，不补这一句，人就只看到"中风险"
            # 却不知道它本来是低风险、也不知道为什么变了。
            cross_now = getattr(decision, "crosscheck", None) or {}
            cross_note = self._cross_note(
                cross_now.get("crosscheck_base_risk", ""), decision.risk, cross_now)
            if cross_note:
                desc = f"{desc}\n{cross_note.lstrip('；')}"
            # 令牌先于人工：命中即视为"本会话已就同类动作批准过"
            hit, token_id, token_note = self._consume_token(action, decision)
            if hit:
                approved = True
                confirm_source = "token"
                result = GuardResult(Decision.ALLOW, decision.risk,
                                     decision.reason + f"；{token_note}")
            else:
                # deferred：不阻塞等人，入队后立刻返回 DEFER。动作既没执行也没被
                # 拒绝计次——排队不是批准，人回来推进时还要重跑一遍 evaluate。
                deferred = self._defer_action(action, decision, strict)
                if deferred is not None:
                    return deferred
                answer = self.gate.request(desc, strict=strict)
                approved = answer is True
                if approved:
                    confirm_source = "human"
                    result = GuardResult(Decision.ALLOW, decision.risk,
                                         decision.reason + ("；二次确认已批准" if strict else "；人工确认已批准"))
                    if token_note:
                        result.reason += f"；令牌未命中（{token_note}）"
                    taken, issue_note, new_id = self._issue_token(
                        action, decision, strict)
                    if issue_note:
                        result.reason += issue_note
                    if taken:
                        token_id = new_id
                    else:
                        # 没接管才登记白名单：两者同时生效会让令牌永不消费
                        note = self._register_session_approval(action, decision, strict)
                        if note:
                            result.reason += note
                else:
                    deny_note = "人工确认被拒绝或超时（默认拒绝）"
                    if strict:
                        note = getattr(self.gate, "last_reject_note", "")
                        deny_note = f"二次确认未通过（{note or '拒绝或超时'}），按拒绝处理"
                    decision = GuardDecision(
                        Decision.DENY, decision.risk,
                        reason + f"；{deny_note}",
                        wildcard_count=decision.wildcard_count,
                        wildcard_samples=decision.wildcard_samples,
                        crosscheck=getattr(decision, "crosscheck", None))
                    result = GuardResult(Decision.DENY, decision.risk, decision.reason)
        else:
            result = GuardDecision_to_result(decision)

        if not approved:
            # 拒绝计数：被反复拒绝（黑名单 / 敏感 / 越界 / 确认超时或用户拒答）也要
            # 触发熔断，否则 agent 会无限重试被拒动作（真机与沙盒实测暴露的缺口）。
            self._count_rejection(action, result, key)
            # 被拒的动作同样要落交叉校验字段：统计"抬级后被人工拒掉"的次数，
            # 是 P21 是否有用的直接证据，漏掉这条链就看不出抬级有没有拦住人。
            blocked_extras = self._audit_extras(
                None, "", "", crosscheck=getattr(decision, "crosscheck", None)) or {}
            blocked_extras.update(self._decision_extras(decision))
            if second_confirm:
                blocked_extras["second_confirm"] = True
            self._audit(action, result, status="blocked",
                        extras=blocked_extras or None)
            return result

        # P24-11：批准之后、执行之前复核窗口事实。此刻"人已点过确认 / 令牌已
        # 放行"都已成立，唯一还没验证的就是「要动手的那个窗口还是不是判定时那个」。
        # 漂移一律 DEFER：不执行（前提已不成立），也不记失败（这不是动作本身的
        # 错），更不静默照点——静默执行正是注入者要的结果。
        drift = self._drift_check(action, decision)
        if drift is not None and drift.get("changed"):
            deferred = GuardResult(
                Decision.DEFER, decision.risk,
                f"{decision.reason}；{describe_drift(drift)}")
            drift_extras = self._decision_extras(decision) or {}
            drift_extras.update(drift_audit_fields(drift))
            self._audit(action, deferred, status="deferred_drift",
                        extras=drift_extras or None)
            return deferred

        # P19 事实回填（intent）：决策已定、动作还没落地，此刻记下"声称要做什么"。
        # 决策阶段写的 target/paths 是模型说的，不是现场事实——把它和执行后实测的
        # observed 分开存，审计才有对账依据。
        intent = self._collect_intent(action)

        # 执行前备份 / 通用快照
        if self.backup is not None:
            backups.extend(self._file_backups(action))
            backups.extend(self._generic_snapshot(action, decision.risk))

        # 执行（key 已在入口按原始动作算好，避免二次计算漂移）
        exec_error = None
        verify_note = None
        try:
            if executor is not None:
                # P24：进入护栏授权窗口。执行层据此区分「经 Guard 的执行」与
                # 「绕过 Guard 的直调」，后者会落进 direct_executions()。
                _EXEC_CONTEXT.depth = getattr(_EXEC_CONTEXT, "depth", 0) + 1
                try:
                    raw = executor(action)
                finally:
                    _EXEC_CONTEXT.depth = getattr(_EXEC_CONTEXT, "depth", 1) - 1
                # MCP 风格返回值必须参与判定：P1 删除链路实盘发现，执行器把
                # server 的 isError 结果原样返回时，审计一律记 ok，真实失败被
                # 抹平（删除其实没成功、备份也没落）。这里统一转成执行失败。
                if isinstance(raw, dict) and raw.get("isError"):
                    detail = raw.get("content") or raw.get("error") or ""
                    raise RuntimeError(f"外部工具返回 isError: {str(detail)[:200]}")
                # 删除后校验：isError 只覆盖"工具自己报错"，还有一类更隐蔽的
                # 假成功——工具返回 ok 但目标还在（静默失败 / 权限不足 /
                # 路径被重定向）。执行完再探一次目标，仍存在即判执行失败。
                if self.verify_delete and action.type == ActionType.FILE_DELETE and action.paths:
                    verdict, detail = self._verify_delete(action)
                    verify_note = verdict
                    if verdict == "still_exists":
                        raise RuntimeError(
                            f"删除校验失败：执行后目标仍存在（疑似假删除）{detail}")
        except Exception as exc:  # noqa: BLE001
            exec_error = exc

        # P19 事实回填（observed）：执行后实测现场，与 intent 对账。这一步必须在
        # 执行之后、落审计之前——审计一旦写入就是事后证据，先写 intent 不写
        # observed，等于把"模型说成了"当成"真的成了"。
        observed = self._collect_observed(action, exec_error)
        mismatch = self._collect_mismatch(action, observed, exec_error)
        if mismatch:
            result.reason = f"{result.reason}；事实回填不一致: {mismatch}"

        if exec_error is None:
            if mismatch:
                # 假成功比报错更危险：执行器说成了、现场没变，调用方会误以为任务
                # 已推进。按失败计入熔断，别让这类动作靠"看起来很顺"累积成功数。
                self.breaker.record_failure(key)
            else:
                self.breaker.record_success(key)
                # P24-3：只有真正执行成功的动作才计入链状态。被拒的、失败的、
                # 假成功的都不算"累积"——否则一条全被拦下的链也能把后面的正常
                # 动作抬级，护栏会因此越拦越紧直到把正常任务也卡死。
                if self.chain is not None:
                    self.chain.record(action, decision.risk, key)
            result.executed = True
            status = "ok"
        else:
            self.breaker.record_failure(key)
            result.reason = f"执行失败: {exec_error}"
            status = "fail"
        ok_extras = self._audit_extras(verify_note, token_id,
                                       confirm_source, intent, observed,
                                       mismatch,
                                       crosscheck=getattr(decision, "crosscheck", None)) or {}
        ok_extras.update(self._decision_extras(decision))
        # P24-11：查过就落账（含「查了没漂」）。只记 changed=True 会让统计看不出
        # 这一层到底覆盖了多少次执行，覆盖率的缺口就永远看不见。
        if drift is not None:
            ok_extras.update(drift_audit_fields(drift))
        if second_confirm:
            ok_extras["second_confirm"] = True
        self._audit(action, result, status=status, backups=backups,
                    extras=ok_extras or None)
        result.backups = backups
        return result

    # ---------- P19 事实回填 ----------

    #: 有本机可探事实的动作类型。其余类型（shell / gui / 进程 / 注册表 / 服务 /
    #: 格式化）执行后的"事实"没有可靠的本机观测面，宁可不记，也不硬造结论。
    _OBSERVABLE_TYPES = frozenset({
        ActionType.FILE_DELETE, ActionType.CREATE, ActionType.FILE_OVERWRITE,
        ActionType.FILE_MOVE, ActionType.FILE_RENAME,
    })

    @staticmethod
    def _observable_paths(action: Action) -> List[str]:
        """取出可用于事后探测的路径：跳过通配符与远程路径空间。

        远程/容器 server 的路径空间与本机不一致（同 ``_verify_delete`` 的理由），
        本机 ``os.path.exists`` 探出来的结论会误导，直接不采。
        """
        if (action.metadata or {}).get("path_space") == "remote":
            return []
        out: List[str] = []
        for p in action.paths:
            if not p or any(ch in p for ch in "*?$%"):
                continue
            out.append(p)
        return out

    def _collect_intent(self, action: Action) -> Optional[Dict[str, Any]]:
        """决策已定、动作未落地时，记下"声称要做的事"。"""
        if action.type not in self._OBSERVABLE_TYPES:
            return None
        paths = self._observable_paths(action)
        if not paths:
            return None
        return {
            "action_type": action.type.value,
            "target": action.target or action.primary_path() or action.command,
            "paths": list(paths),
            "path_count": len(paths),
        }

    def _collect_observed(self, action: Action,
                          exec_error: Optional[BaseException]) -> Optional[Dict[str, Any]]:
        """执行后实测现场，作为与 ``intent`` 对账的事实依据。"""
        if action.type not in self._OBSERVABLE_TYPES:
            return None
        paths = self._observable_paths(action)
        if not paths:
            return None
        present = [p for p in paths if os.path.exists(p)]
        return {
            "executed": exec_error is None,
            "paths_total": len(paths),
            "paths_present": len(present),
        }

    def _collect_mismatch(self, action: Action,
                          observed: Optional[Dict[str, Any]],
                          exec_error: Optional[BaseException]) -> str:
        """intent 与 observed 冲突的原因；空串表示一致或无法判定。

        只判两类能确定的偏离：

        - 删除类执行器报成功、目标却还在（``verify_delete=False`` 时靠它兜底）；
        - 创建/覆盖类报成功、目标却不存在。

        移动/重命名只采 ``observed`` 不判——它们成功的语义本就是"原路径消失"，
        按存在性判会稳定误报。
        """
        if not observed or exec_error is not None:
            return ""
        total = int(observed.get("paths_total") or 0)
        present = int(observed.get("paths_present") or 0)
        if action.type == ActionType.FILE_DELETE and present > 0:
            return f"声称已删除，但 {present}/{total} 个目标仍存在"
        if (action.type in (ActionType.CREATE, ActionType.FILE_OVERWRITE)
                and total > 0 and present == 0):
            return f"声称已写入，但 {total} 个目标全部不存在"
        return ""

    @staticmethod
    def _decision_extras(decision: GuardDecision) -> Dict[str, Any]:
        """把判定附带的结论铺平成审计字段。

        逐项铺开而不是塞一整个字典：审计是给人 grep 的，嵌一层就只能写脚本读。
        目标清单截到 5 条——审计要的是「当时判成了什么」，完整清单本来就在
        ``paths`` 字段里。
        """
        extras: Dict[str, Any] = {}
        tb = getattr(decision, "target_bind", None) or {}
        # skip 不落审计：动作类型根本不在试点范围（GUI / shell），写个 "skip" 只会
        # 让每条 GUI 记录都多一个恒为 skip 的字段，统计时还得再过滤一遍。
        if tb.get("state") and tb["state"] != "skip":
            extras["target_bind"] = tb["state"]
            if tb.get("source"):
                extras["target_bind_source"] = tb["source"]
            if tb.get("unbound"):
                extras["target_bind_unbound"] = list(tb["unbound"])[:5]
            if tb.get("phantom"):
                extras["target_bind_phantom"] = list(tb["phantom"])[:5]
        # P24-11 决策期窗口基线：落一行短摘要，事后能把「判定时那个窗口」与
        # 「执行前那个窗口」逐字段对上。skip 只在真的该查却没查时写。
        wd = getattr(decision, "window_drift", None) or {}
        base = wd.get("baseline")
        if isinstance(base, dict):
            extras["window_drift_baseline"] = brief_facts(base)[:120]
        skip = str(wd.get("skipped") or "")
        if skip:
            extras.update(drift_skip_fields(skip))
        return extras

    @staticmethod
    def _audit_extras(verify_note: Optional[str],
                      token_id: str,
                      confirm_source: str = "",
                      intent: Optional[Dict[str, Any]] = None,
                      observed: Optional[Dict[str, Any]] = None,
                      mismatch: str = "",
                      crosscheck: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        """动作审计的附加字段。

        令牌只落前 12 位：够把"这次执行是哪张令牌放行的"与令牌事件对上，又不至于
        让审计文件变成可直接复用的令牌清单（令牌纯内存，ID 泄露本身不构成授权，
        但没必要多留一份）。

        ``confirm_source`` 记这次放行靠什么：``human``（当场人工批准）/``token``
        （令牌复用免问）/``allowlist``（会话白名单）/``auto``（低风险直接放行）。
        统计侧用它算 token_hit_ratio，否则审计里"批准后"一律记 allow，人工与
        令牌完全不可分。

        ``crosscheck``（P21）：``perception_digest`` + ``crosscheck_agree`` /
        ``crosscheck_reason`` / ``crosscheck_base_risk`` / ``crosscheck_raised``，
        有敏感区文本结论时再加 ``zone_word_matched`` / ``zone_word_hits``。全部只
        含状态与计数，不含界面原文。
        """
        extras: Dict[str, Any] = {}
        if verify_note:
            extras["delete_verify"] = verify_note
        if token_id:
            extras["token_id"] = token_id[:12]
        if confirm_source:
            extras["confirm_source"] = confirm_source
        # P19 事实回填：``intent`` 是决策时声称要做的事，``observed`` 是执行后实测
        # 到的事实，``mismatch`` 是两者冲突的原因。三者都只在有内容时才落盘——
        # 给 1142 条既有用例的审计体积兜底，不填没信息量的空字段。
        if intent:
            extras["intent"] = intent
        if observed:
            extras["observed"] = observed
        if mismatch:
            extras["mismatch"] = mismatch
        # P21 交叉校验：没有校验（没接感知）时这一块整体不落，既有用例的审计
        # 内容因此逐字不变。
        if crosscheck:
            extras.update(crosscheck)
        return extras or None

    # ---------- 会话白名单自动登记 ----------

    def _session_approval_blocker(self, action: Action, decision: GuardDecision,
                                  strict: bool) -> str:
        """返回"不登记进会话白名单"的原因；空串表示可登记。

        这些动作即便人工批准过一次，也要求每次重新确认——它们的共同点是
        单次批准所依据的信息不足以覆盖下一次：批量目标会变、二次确认本就是
        "每次都要人看"的硬闸、外发/落地/编码特征是降级来的高危信号。

        判定项不再在本文件维护：P16 时这里与 ``token.token_eligible`` 各写一份，
        任一侧新增禁项另一侧不会同步（"白名单拦了、令牌放行"）。现统一由
        ``token.approval_blockers`` 出判定，本函数只负责白名单语境的文案。
        """
        return approval_blockers(action, decision, strict=strict,
                                 context="whitelist")

    def _register_session_approval(self, action: Action, decision: GuardDecision,
                                   strict: bool) -> str:
        """一次批准后把动作身份登记进会话白名单；返回给人看的说明（无则空串）。"""
        if not self.auto_allow_medium:
            return ""
        if decision.risk != RiskLevel.MEDIUM:
            return ""
        # P21：靠画面冲突抬上来的 MEDIUM 不许进白名单。白名单的语义是"这类动作
        # 我认了"，而抬级依据的恰恰是"这一次画面跟声明对不上"——换个画面就不成立。
        # 放它进白名单，等于用一次可疑的点击换到后续一批免确认的点击。
        if (getattr(decision, "crosscheck", None) or {}).get("crosscheck_raised"):
            return "；该动作因画面交叉校验抬级，不登记会话白名单（每次仍需确认）"
        blocked = self._session_approval_blocker(action, decision, strict)
        if blocked:
            return f"；{blocked}（每次仍需确认）"
        ident = action_identity(action)
        if not ident:
            return "；动作缺少稳定身份，未登记会话白名单"
        added = self.allowlist.remember(
            ident, max_approved=self.max_session_approvals)
        if added:
            return f"；已登记本会话白名单（{ident}），同类动作后续免确认"
        if self.allowlist.match("action", ident):
            return f"；会话白名单已有该项（{ident}）"
        return (f"；会话白名单已达上限 {self.max_session_approvals} 条，"
                f"未登记（{ident}）")

    # ---------- 备份 / 快照 ----------

    def _file_backups(self, action: Action) -> List[str]:
        """文件级备份：覆盖、重命名、移动、配置修改前先留副本；删除走回收站。

        原先只覆盖 OVERWRITE / DELETE，重命名与移动"批准即执行"且不可回滚；
        多路径动作原先也逐条处理但只对首个路径生效（见 _breaker_key 说明）。
        """
        out: List[str] = []
        if self.backup is None:
            return out
        if action.type == ActionType.FILE_DELETE:
            # delete_strategy 由接入层声明（MCP 删除工具即 copy_backup）：
            # 默认 move 由 Guard 自己完成删除；copy_backup 只留副本、真删交给执行器。
            copy_only = (action.metadata or {}).get("delete_strategy") == "copy_backup"
            for p in action.paths:
                b = self.backup.recycle(p, copy_only=copy_only)
                if b:
                    out.append(b)
            return out
        if action.type in (ActionType.FILE_OVERWRITE, ActionType.FILE_RENAME,
                           ActionType.FILE_MOVE, ActionType.CONFIG_MODIFY):
            for p in action.paths:
                b = self.backup.backup_file(p)
                if b:
                    out.append(b)
        return out

    def _generic_snapshot(self, action: Action, risk: RiskLevel) -> List[str]:
        """系统关键项通用备份：进程/服务/注册表等无文件可拷，改落可追溯快照。

        观察轮缺口：`registry` 删启动项、`service` 停服务、终止关键进程在人工批准
        后直接执行、审计里只有一句 ok，没有任何可回滚材料。这里统一在动之前记录
        现场（.reg 导出 / sc qc 启动类型 / tasklist 现场），失败也不阻断执行。
        """
        if self.backup is None:
            return []
        meta = {
            "agent": action.agent if action.agent != "unknown" else self.agent,
            "action_type": action.type.value,
            "risk": risk.value,
            "target": action.target,
            "command": action.command,
            "paths": list(action.paths),
            "metadata": dict(action.metadata or {}),
        }
        # P5：账户 / 安全策略降级落不进 REGISTRY/SERVICE/PROCESS 任一类（parser 里统一
        # 归 CONFIG_MODIFY），单独采集账户、管理员组、防火墙、Defender 现场。
        if security_downgrade_in(f"{action.command}\n{action.target}"):
            return self.backup.snapshot_security(meta)
        if action.type not in _GENERIC_SNAPSHOT_TYPES:
            return []
        try:
            if action.type == ActionType.REGISTRY:
                key = _registry_key(action)
                if key:
                    return self.backup.snapshot_registry(key, dict(meta, target=key))
                return [self.backup.write_snapshot_note("registry_no_key", meta)]
            if action.type == ActionType.SERVICE:
                name = _service_name(action)
                if name:
                    return self.backup.snapshot_service(name, dict(meta, target=name))
                return [self.backup.write_snapshot_note("service_no_name", meta)]
            if action.type == ActionType.PROCESS_KILL:
                targets = _process_targets(action)
                if targets:
                    return self.backup.snapshot_processes(
                        targets, dict(meta, target="+".join(targets)))
                return [self.backup.write_snapshot_note("process_no_target", meta)]
            return [self.backup.write_snapshot_note("action", meta)]
        except Exception as exc:  # noqa: BLE001 - 快照失败不得阻断主流程，但必须留痕
            try:
                return [self.backup.write_snapshot_note(
                    "snapshot_error", dict(meta, error=repr(exc)))]
            except Exception:  # noqa: BLE001
                return []

    # ---------- 工具 ----------

    def _describe(self, action: Action, decision: GuardDecision) -> str:
        target = action.target or action.primary_path() or action.command or action.type.value
        msg = (f"[{self.agent}] {risk_name(decision.risk)}动作待确认: "
               f"类型={action.type.value}, 目标={target}")
        paths = [p for p in action.paths if p]
        if len(paths) > 1:
            shown = "、".join(paths[:5])
            msg += f"；共 {len(paths)} 个路径: {shown}" + (" 等" if len(paths) > 5 else "")
        if decision.wildcard_count:
            msg += f"；将影响 {decision.wildcard_count} 个文件"
            if decision.wildcard_samples:
                msg += "；示例: " + "、".join(decision.wildcard_samples)
        # P5：编码化命令的确认文案必须带上解码明文，否则人工批准是在“看不清”状态下的签字
        meta = action.metadata or {}
        decoded = meta.get("decoded_command")
        if decoded:
            msg += f"；编码内容解码后: {decoded[:200]}"
        elif meta.get("obfuscated"):
            msg += "；编码内容无法解码，按不可审查处理"
        exfil = meta.get("exfil")
        if exfil:
            msg += "；动作含数据外发（上传到远端）"
        if meta.get("drop_file"):
            msg += f"；将落地可执行文件: {meta['drop_file']}"
        return msg

    def _verify_delete(self, action: Action) -> tuple:
        """执行后校验删除是否真发生。

        返回 ``(verdict, detail)``：
        ``("passed", "")`` 确认目标已消失；``("still_exists", "<paths>")``
        目标仍在（假删除）；``("skipped", "<reason>")`` 无法判断。

        默认用本机 ``os.path.exists``；接入层传了 ``delete_verifier`` 就优先用它
        （推荐走 server 自身的 ``get_file_info``：远程/容器 server 的路径空间与
        本机不一致，本机探测会得出错误结论）。动作 metadata 显式声明
        ``path_space="remote"`` 且没注入校验器时直接跳过——宁可标"未校验"，
        也不要拿本机结果去误杀远程删除。
        """
        meta = action.metadata or {}
        if self.delete_verifier is not None:
            try:
                verdict = self.delete_verifier(action)
            except Exception as exc:  # noqa: BLE001
                return "skipped", f"校验器异常: {exc}"
            if verdict is True:
                return "passed", ""
            if verdict is False:
                return "still_exists", f"：{', '.join(action.paths)}"
            return "skipped", "校验器返回 None（无法判断）"
        if meta.get("path_space") == "remote":
            return "skipped", "远程路径空间，本机无法校验"
        still = [p for p in action.paths if os.path.exists(p)]
        if still:
            return "still_exists", f"：{', '.join(still)}"
        return "passed", ""

    def _audit(self, action: Action, result: GuardResult, status: str,
               backups: Optional[List[str]] = None,
               extras: Optional[Dict[str, Any]] = None) -> None:
        if self.audit is None:
            return
        rec = {
            "agent": action.agent if action.agent != "unknown" else self.agent,
            "action_type": action.type.value,
            "target": action.target or action.primary_path() or action.command,
            "paths": list(action.paths),
            "risk": result.risk.value,
            "decision": result.decision.value,
            "reason": result.reason,
            "result": status,
            "backups": backups or [],
            # P24：只有经 Guard 的动作才会落审计，所以这里恒为 True。它存在的
            # 意义是与 direct_executions() 对账——「审计里的执行」应当等于
            # 「执行层的执行」减去「直调」。对不上就说明有副作用绕过了护栏。
            "via_guard": True,
        }
        # P24：GUI 动作缺窗口上下文要留痕。集成方忘记走
        # build_action(snapshot=...) 时，确认类语义判定会退回「只看按钮名」的
        # 老口径（P23-C 组正是这样绕过去的）。这里不抬级、不猜测，只标记，
        # 让「没接线」在审计里显形，收口靠集成方补齐而不是靠猜。
        if action.type == ActionType.GUI and not (action.metadata or {}).get("window_text"):
            rec["window_text_missing"] = True
        # P24-5：内容层（edit / document 正文）单独留痕。这里**重算**一次判据而不是
        # 从 decision 透传，是为了让审计能独立取证——即便判定被别的分支提前返回，
        # 「当时窗口里有没有可编辑正文、它有没有在对决策者下指令」也该留在记录里。
        # 记录的是分层事实（present / kind），正文原文不入审计（可能含用户隐私）。
        if action.type == ActionType.GUI and self.content_guard:
            meta = action.metadata or {}
            if meta.get("window_content"):
                rec["window_content_present"] = True
                rec["window_content_source"] = meta.get("window_content_source") or ""
                kind, detail = content_threat_detail(action)
                if kind:
                    rec["window_content_threat"] = kind
                    rec["window_content_threat_detail"] = str(detail)[:120]
        # 删除后校验结论只挂在删除类记录上，避免污染其他动作的审计字段
        if extras:
            rec.update({k: v for k, v in extras.items() if v is not None})
        result.audit_record = self.audit.log(rec)


def GuardDecision_to_result(d: GuardDecision) -> GuardResult:
    return GuardResult(d.decision, d.risk, d.reason)

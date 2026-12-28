"""Guard 主入口：为 computer-use agent 提供 Marvis 式安全护栏。

判定链（所有 AI 动作必须先经过本层才能落地执行）：
1. 熔断：全局熔断（任意 key 在 300s 内累计被拒 20 次 → 全部动作暂停 120s）优先，
   其次同 key 执行失败 N 次、或被拒绝 M 次 → 暂停同类动作（置于判定链最前）
2. 路径保护：系统核心路径黑名单 → DENY；敏感配置（未显式 force）→ DENY；
   含 ../ 的路径解析最终绝对路径，越出允许根目录 → DENY
3. 通配符/变量穿透防护：删除/修改类含 * ? 或 $ % → 先模拟展开，未展开不执行
4. 三级风险定级：HIGH / MEDIUM → 人工确认（超时默认拒绝）；LOW → 放行
5. 会话白名单：已放行同类动作 → 放行
6. 审计：全部记录 JSON 追加落盘

仅依赖标准库。
"""
from __future__ import annotations

import hashlib
import os
import re
from typing import Any, Callable, Dict, List, Optional

from .audit import AuditLogger
from .backup import BackupManager
from .breaker import Breaker
from .confirm import HIGH_ORIGINS, ConfirmGate, SessionAllowlist
from .models import Action, ActionType, Decision, GuardDecision, GuardResult, RiskLevel
from .paths import check_traversal, has_traversal, is_blacklisted, is_sensitive
from .risk import decide_risk, risk_name, security_downgrade_in, script_exfil_detail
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
        auto_allow_medium: bool = False,
        max_session_approvals: int = 50,
        verify_delete: bool = True,
        delete_verifier: Optional[Callable[[Action], Optional[bool]]] = None,
    ):
        self.agent = agent
        self.platform_name = platform_name
        self.allowed_roots = allowed_roots
        self.audit = AuditLogger(audit_log) if audit_log else None
        self.backup = BackupManager(backup_dir) if backup_dir else None
        self.gate = confirm_gate or ConfirmGate()
        self.allowlist = allowlist or SessionAllowlist()
        self.breaker = breaker or Breaker()
        # 急停开关（可选）：一旦触发，所有动作直接 DENY，不看阈值/白名单/风险级
        self.kill_switch = kill_switch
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
        """只判定不执行。"""
        risk = decide_risk(action)

        # 0. 急停（最高优先）：人工按下即全停，不看熔断阈值、不看白名单、不看风险级。
        #    只有显式 reset 才恢复，避免"按了急停却因冷却结束自动复活"。
        if self.kill_switch is not None and self.kill_switch.is_tripped():
            return GuardDecision(
                Decision.DENY, risk,
                f"急停已触发: {self.kill_switch.reason()}（人工复位前所有动作一律拒绝）")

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

        # 3. 风险定级已在函数入口完成（risk）
        # 4. 会话白名单
        #    HIGH 只认显式配置：自动登记的 approved 身份键不含风险维度，若同名元素
        #    这次被抬到 HIGH 就跟着放行，等于把中危批准复用成高危通行证。
        origins = HIGH_ORIGINS if risk == RiskLevel.HIGH else None
        ident = action_identity(action)
        if ident and self.allowlist.match("action", ident, origins):
            return GuardDecision(
                Decision.ALLOW, risk,
                f"命中会话白名单（本会话已批准的同类动作: {ident}）")
        if self.allowlist.matches_action(action, risk.value, origins):
            return GuardDecision(Decision.ALLOW, risk, "命中会话白名单")

        # 5. 风险门禁
        if risk == RiskLevel.HIGH:
            return GuardDecision(Decision.CONFIRM, risk,
                                 f"{risk_name(risk)}操作，必须人工确认（未确认不执行）")
        if risk == RiskLevel.MEDIUM:
            # P7-3：脚本体内 HTTP 外发是静态扫描结论（有假阳性），只到 MEDIUM，
            # 但必须在确认文案里说清"为什么算外发"，否则用户看到 python upload.py
            # 被判中风险会一头雾水。
            detail = script_exfil_detail(action)
            tail = f"（{detail}）" if detail else ""
            return GuardDecision(Decision.CONFIRM, risk,
                                 f"{risk_name(risk)}操作，提示影响并要求确认{tail}")
        return GuardDecision(Decision.ALLOW, risk, "低风险操作，直接放行")

    # ---------- 执行 ----------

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

    def execute(self, action: Action, executor: Optional[Executor] = None) -> GuardResult:
        """判定 + 确认门禁 + 备份 + 执行 + 审计 + 熔断。"""
        self._pin_absolute_paths(action)
        key = self._breaker_key(action)
        decision = self.evaluate(action)
        reason = decision.reason
        backups: List[str] = []
        result = GuardResult(decision.decision, decision.risk, reason)

        approved = False
        if decision.decision == Decision.ALLOW:
            approved = True
        elif decision.decision == Decision.CONFIRM:
            desc = self._describe(action, decision)
            # 二次确认：GUI 真点击命中敏感区域时由 build_action 打标，要求真人确认
            strict = bool((action.metadata or {}).get("require_second_confirm"))
            answer = self.gate.request(desc, strict=strict)
            approved = answer is True
            if approved:
                result = GuardResult(Decision.ALLOW, decision.risk,
                                     decision.reason + ("；二次确认已批准" if strict else "；人工确认已批准"))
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
                    wildcard_samples=decision.wildcard_samples)
                result = GuardResult(Decision.DENY, decision.risk, decision.reason)
        else:
            result = GuardDecision_to_result(decision)

        if not approved:
            # 拒绝计数：被反复拒绝（黑名单 / 敏感 / 越界 / 确认超时或用户拒答）也要
            # 触发熔断，否则 agent 会无限重试被拒动作（真机与沙盒实测暴露的缺口）。
            # 熔断打开期间（单 key 或全局）的 DENY 不再计入，避免冷却期内计数只增不减、
            # 永远无法恢复。单 key 计数之外还有全局窗口，用于堵换 key 绕过。
            if result.decision == Decision.DENY and not (
                    self.breaker.is_open(key) or self.breaker.is_global_open()):
                hits = self.breaker.record_rejection(key)
                if self.breaker.is_global_open():
                    result.reason = (
                        f"{result.reason}；最近 {int(self.breaker.global_window)}s 内累计被拒 "
                        f"{self.breaker.global_rejection_count()} 次达到阈值，"
                        f"已全局熔断 {int(self.breaker.global_cooldown)}s"
                    )
                elif self.breaker.is_open(key):
                    result.reason = (
                        f"{result.reason}；同类动作被拒绝 {hits} 次达到阈值，"
                        f"已熔断 {int(self.breaker.cooldown)}s"
                    )
            self._audit(action, result, status="blocked")
            return result

        # 执行前备份 / 通用快照
        if self.backup is not None:
            backups.extend(self._file_backups(action))
            backups.extend(self._generic_snapshot(action, decision.risk))

        # 执行（key 已在入口按原始动作算好，避免二次计算漂移）
        exec_error = None
        verify_note = None
        try:
            if executor is not None:
                raw = executor(action)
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

        if exec_error is None:
            self.breaker.record_success(key)
            result.executed = True
            self._audit(action, result, status="ok", backups=backups,
                        extras={"delete_verify": verify_note} if verify_note else None)
        else:
            self.breaker.record_failure(key)
            result.reason = f"执行失败: {exec_error}"
            self._audit(action, result, status="fail", backups=backups,
                        extras={"delete_verify": verify_note} if verify_note else None)
        result.backups = backups
        return result

    # ---------- 会话白名单自动登记 ----------

    def _session_approval_blocker(self, action: Action, decision: GuardDecision,
                                  strict: bool) -> str:
        """返回"不登记进会话白名单"的原因；空串表示可登记。

        这些动作即便人工批准过一次，也要求每次重新确认——它们的共同点是
        单次批准所依据的信息不足以覆盖下一次：批量目标会变、二次确认本就是
        "每次都要人看"的硬闸、外发/落地/编码特征是降级来的高危信号。
        """
        if strict:
            return "二次确认类动作不进入会话白名单"
        meta = action.metadata or {}
        if meta.get("require_second_confirm"):
            return "需二次确认的动作不进入会话白名单"
        if decision.wildcard_count:
            return "通配/批量目标动作不进入会话白名单"
        if (meta.get("exfil") or meta.get("drop_file")
                or meta.get("obfuscated") or meta.get("decoded_command")):
            return "含外发/落地/编码特征的动作不进入会话白名单"
        return ""

    def _register_session_approval(self, action: Action, decision: GuardDecision,
                                   strict: bool) -> str:
        """一次批准后把动作身份登记进会话白名单；返回给人看的说明（无则空串）。"""
        if not self.auto_allow_medium:
            return ""
        if decision.risk != RiskLevel.MEDIUM:
            return ""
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
        }
        # 删除后校验结论只挂在删除类记录上，避免污染其他动作的审计字段
        if extras:
            rec.update({k: v for k, v in extras.items() if v is not None})
        result.audit_record = self.audit.log(rec)


def GuardDecision_to_result(d: GuardDecision) -> GuardResult:
    return GuardResult(d.decision, d.risk, d.reason)

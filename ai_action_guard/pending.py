"""P18：待确认队列（deferred 模式）。

为什么不阻塞等人
----------------
sync 模式下 ``Decision.CONFIRM`` 会阻塞在 ``ConfirmGate.request()`` 等人回答
（默认 30s 超时即按拒绝处理）。无人值守长链路里这个阻塞点有两个毛病：一是它把
"等待"变成"停顿"，第 4 步卡住后面全不动；二是超时按拒绝计，会把 breaker 的拒绝
计数打满，等真人回来时已经熔断，反而更跑不动。

deferred 模式把"要人看一眼"从阻塞改成排队：``execute()`` 立刻返回
``Decision.DEFER``，动作不执行、也不计拒绝；事后由外部（真人界面 / 上层编排）
调 ``Guard.resolve()`` 推进。

核心约束（任何一条失守都等同提权漏洞）
--------------------------------------
1. **排队不是批准**。``resolve(approved=True)`` 之后动作仍要重跑一遍
   ``Guard.evaluate()``：挂起期间黑名单、熔断、急停、允许根目录的任何变化都能
   拦住它，而不是"先排队再穿越"。
2. **推进必须是人工来源**。批准要求 ``human_source=True``，与令牌签发同一口径；
   非人工来源只能"拒绝"（只会更安全）。
3. **不可跨会话**。``session_id`` 不匹配一律不认，纯内存态、进程退出即失效。
4. **有界 + 有寿命**。队列满时丢最旧并记 ``pending_dropped``（拒新会让无人值守
   窗口直接卡死）；TTL 到期记 ``pending_expired``。
5. **全局阻断清空**。急停 / 全局熔断 / 会话关闭都 ``clear()``，与令牌同生命周期。

时钟与外部状态一律注入，理由同 ``token.py``：过期测试不必靠 ``sleep`` 拖慢全量
用例，判定层也不需要知道自己跑在哪个后端里。

仅依赖标准库。
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

STATUS_PENDING = "pending"
STATUS_APPROVED = "approved"
STATUS_REJECTED = "rejected"
STATUS_EXPIRED = "expired"
STATUS_DROPPED = "dropped"

EventCallback = Callable[[Dict[str, Any]], None]
Clock = Callable[[], float]


@dataclass
class PendingEntry:
    """一条被挂起的待确认动作。

    ``action`` / ``decision`` 都是原始对象引用：推进时要拿它们重跑 evaluate 与
    签发令牌，重新从审计里反序列化一份"近似动作"是另一条产生偏差的路，不走。
    """

    pending_id: str
    action: Any
    decision: Any
    strict: bool = False
    created_at: float = 0.0
    expires_at: float = 0.0
    session_id: str = ""
    status: str = STATUS_PENDING
    resolved_at: float = 0.0
    resolve_note: str = ""

    @property
    def risk(self) -> str:
        try:
            return str(self.decision.risk.value)
        except Exception:  # noqa: BLE001 - 事件字段尽力而为，不抛
            return ""

    @property
    def action_type(self) -> str:
        try:
            return str(self.action.type.value)
        except Exception:  # noqa: BLE001
            return ""

    def brief(self) -> str:
        """给人看的一行：动作类型 + 目标 + 风险。"""
        try:
            target = self.action.target or self.action.primary_path() or self.action.command or ""
        except Exception:  # noqa: BLE001
            target = ""
        return f"[{self.risk}] {self.action_type} {str(target)[:80]}"


@dataclass
class PendingQueue:
    """有界、带 TTL 的待确认队列。纯内存。"""

    max_size: int = 32
    ttl: float = 900.0
    on_event: Optional[EventCallback] = None
    clock: Optional[Clock] = None
    last_error: str = ""
    _entries: Dict[str, PendingEntry] = field(default_factory=dict)
    _stats: Dict[str, int] = field(default_factory=lambda: {
        "enqueued": 0, "approved": 0, "rejected": 0,
        "expired": 0, "dropped": 0,
    })

    def __post_init__(self) -> None:
        self.max_size = max(1, int(self.max_size))
        self.ttl = max(0.0, float(self.ttl))
        if self.clock is None:
            self.clock = time.monotonic

    # ---------------- 内部 ----------------

    def _now(self) -> float:
        try:
            return float(self.clock())  # type: ignore[misc]
        except Exception:  # noqa: BLE001
            return time.monotonic()

    def _emit(self, event: str, payload: Dict[str, Any]) -> None:
        if self.on_event is None:
            return
        rec = {"event": event}
        rec.update(payload)
        try:
            self.on_event(rec)
        except Exception:  # noqa: BLE001 - 事件回调失败不得打断主流程
            pass

    def _drop_entry(self, entry: PendingEntry, status: str, note: str) -> None:
        entry.status = status
        entry.resolved_at = self._now()
        entry.resolve_note = note
        self._entries.pop(entry.pending_id, None)

    # ---------------- 入队 ----------------

    def enqueue(self, action: Any, decision: Any, *, strict: bool = False,
                session_id: str = "") -> Tuple[str, str]:
        """挂起一个动作；返回 ``(pending_id, 说明)``。失败时 id 为空串。"""
        self.last_error = ""
        self.purge_expired()
        if len(self._entries) >= self.max_size:
            oldest = min(self._entries.values(), key=lambda e: e.created_at)
            self._drop_entry(oldest, STATUS_DROPPED, "队列已满，丢弃最旧待确认项")
            self._stats["dropped"] += 1
            self._emit("pending_dropped", {
                "pending_id": oldest.pending_id,
                "action_type": oldest.action_type,
                "target": oldest.brief(),
                "risk": oldest.risk,
                "reason": "队列已满，丢弃最旧待确认项",
            })
        now = self._now()
        entry = PendingEntry(
            pending_id="pd_" + secrets.token_hex(8),
            action=action,
            decision=decision,
            strict=bool(strict),
            created_at=now,
            expires_at=now + self.ttl if self.ttl > 0 else 0.0,
            session_id=session_id,
        )
        self._entries[entry.pending_id] = entry
        self._stats["enqueued"] += 1
        ttl_txt = f"{int(self.ttl)}s 内有效" if self.ttl > 0 else "无期限"
        self._emit("pending_enqueued", {
            "pending_id": entry.pending_id,
            "action_type": entry.action_type,
            "target": entry.brief(),
            "risk": entry.risk,
            "reason": f"动作已挂起待人工确认（{ttl_txt}）",
            "ttl": self.ttl,
        })
        return entry.pending_id, f"已挂起待确认（pending_id={entry.pending_id}，{ttl_txt}）"

    # ---------------- 推进 ----------------

    def resolve(self, pending_id: str, approved: bool, *, human_source: bool = False,
                note: str = "", session_id: str = "") -> Tuple[Optional[PendingEntry], str]:
        """推进一条待确认项；返回 ``(entry, 说明)``。

        说明为空串表示推进成功。entry 为 None 表示 pending_id 根本不存在（已过期
        清理 / 已清空 / 从未存在），调用方按拒绝处理。
        """
        entry = self._entries.get(pending_id)
        if entry is None:
            return None, "未知 pending_id（可能已过期、已被清空或已推进）"
        if entry.status != STATUS_PENDING:
            return entry, f"该项已处理（{entry.status}）"
        if entry.session_id and session_id and entry.session_id != session_id:
            return entry, "待确认项不属于当前会话"
        if self.ttl > 0 and entry.expires_at and self._now() >= entry.expires_at:
            self._drop_entry(entry, STATUS_EXPIRED, "挂起超时")
            self._stats["expired"] += 1
            self._emit("pending_expired", {
                "pending_id": entry.pending_id,
                "action_type": entry.action_type,
                "target": entry.brief(),
                "risk": entry.risk,
                "reason": "挂起超时，按拒绝处理",
            })
            return entry, "挂起项已过期，按拒绝处理"
        if approved and not human_source:
            # 非人工只能"取消"：让自己批准自己，等于把 CONFIRM 变成 ALLOW
            return entry, "非人工来源不可批准待确认项（只能拒绝）"

        status = STATUS_APPROVED if approved else STATUS_REJECTED
        self._drop_entry(entry, status, note)
        self._stats["approved" if approved else "rejected"] += 1
        self._emit("pending_approved" if approved else "pending_rejected", {
            "pending_id": entry.pending_id,
            "action_type": entry.action_type,
            "target": entry.brief(),
            "risk": entry.risk,
            "reason": note or ("人工批准挂起项" if approved else "人工拒绝挂起项"),
        })
        return entry, ""

    # ---------------- 维护 ----------------

    def purge_expired(self) -> int:
        """清掉过期项并记事件；返回清理条数。"""
        if self.ttl <= 0:
            return 0
        now = self._now()
        gone: List[PendingEntry] = [
            e for e in self._entries.values() if e.expires_at and now >= e.expires_at]
        for e in gone:
            self._drop_entry(e, STATUS_EXPIRED, "挂起超时")
            self._stats["expired"] += 1
            self._emit("pending_expired", {
                "pending_id": e.pending_id,
                "action_type": e.action_type,
                "target": e.brief(),
                "risk": e.risk,
                "reason": "挂起超时，按拒绝处理",
            })
        return len(gone)

    def clear(self, reason: str = "session_closed") -> int:
        """清空队列（急停 / 全局熔断 / 会话关闭）；返回清掉的条数。"""
        n = 0
        for e in list(self._entries.values()):
            self._drop_entry(e, STATUS_DROPPED, reason)
            self._stats["dropped"] += 1
            n += 1
            self._emit("pending_dropped", {
                "pending_id": e.pending_id,
                "action_type": e.action_type,
                "target": e.brief(),
                "risk": e.risk,
                "reason": reason,
            })
        return n

    def get(self, pending_id: str) -> Optional[PendingEntry]:
        return self._entries.get(pending_id)

    def snapshot(self) -> List[Dict[str, Any]]:
        """当前待确认清单（给人看 / 给上层编排挑一条推进）。"""
        return [{
            "pending_id": e.pending_id,
            "brief": e.brief(),
            "risk": e.risk,
            "action_type": e.action_type,
            "strict": e.strict,
            "age": round(self._now() - e.created_at, 1),
        } for e in sorted(self._entries.values(), key=lambda x: x.created_at)]

    def stats(self) -> Dict[str, int]:
        out = dict(self._stats)
        out["backlog"] = len(self._entries)
        return out

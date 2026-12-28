"""熔断：同一动作连续失败 N 次（默认 3 次）或被拒绝 M 次（默认 5 次）自动暂停
后续同类动作并报警，防止 agent 循环卡死。仅依赖标准库。

失败计数与拒绝计数分开：
- 失败：动作已批准但执行抛异常（对应 record_failure）；
- 拒绝：动作在判定/确认门禁阶段被拦下（黑名单、敏感、越界、确认超时或用户拒答，
  对应 record_rejection）。二者任一达阈值即打开熔断。

两层拒绝熔断：
- 单 key（P2）：同一 key 累计拒绝达 max_rejections（默认 5）→ 只暂停该 key；
- 全局窗口（P2.5）：任意 key 在 global_window（默认 300s）滑动窗口内累计拒绝达
  global_max_rejections（默认 20）→ 全局熔断，所有动作一律暂停 global_cooldown
  （默认 120s）。用于堵"换路径/换命令就换了一把新 key"的广撒网式重试绕过。
"""
from __future__ import annotations

import time
from collections import deque
from typing import Callable, Deque, Dict, Optional

OnTripCallback = Callable[[str, int], None]


class Breaker:
    """按 key（动作类型 / 命令模式）计数的熔断器。

    连续失败 max_failures 次、或被拒绝 max_rejections 次 → 熔断打开（open），
    冷却 cooldown 秒；冷却期内同类动作被拒绝；冷却期后自动重置计数
    （半开-试探简化：直接恢复）。成功一次即重置两类计数。

    另有全局拒绝窗口：任意 key 在 global_window 秒内累计拒绝达
    global_max_rejections 次 → 全局熔断 global_cooldown 秒，期间任何 key 的动作
    都应暂停（由调用方用 is_global_open() 检查）。全局报警的 on_trip key 为
    ``GLOBAL_KEY``。
    """

    GLOBAL_KEY = "__global__"

    def __init__(self, max_failures: int = 3, cooldown: float = 60.0,
                 on_trip: Optional[OnTripCallback] = None,
                 max_rejections: int = 5,
                 global_max_rejections: int = 20,
                 global_window: float = 300.0,
                 global_cooldown: float = 120.0):
        self.max_failures = max_failures
        self.cooldown = cooldown
        self.on_trip = on_trip
        # <=0 表示关闭拒绝计数（只保留失败熔断），同时关闭全局拒绝窗口
        self.max_rejections = max_rejections
        # <=0 表示单独关闭全局拒绝窗口
        self.global_max_rejections = global_max_rejections
        self.global_window = global_window
        self.global_cooldown = global_cooldown
        self._fail: Dict[str, int] = {}
        self._reject: Dict[str, int] = {}
        self._open_until: Dict[str, float] = {}
        # 全局窗口：拒绝时刻（monotonic）队列 + 全局熔断截止时刻
        self._reject_times: Deque[float] = deque()
        self._global_open_until: float = 0.0

    def _is_open(self, key: str) -> bool:
        until = self._open_until.get(key, 0.0)
        return time.monotonic() < until

    def is_open(self, key: str) -> bool:
        """key 是否处于熔断状态（后续同类动作应暂停）。"""
        until = self._open_until.get(key, 0.0)
        if until > 0.0:
            if time.monotonic() < until:
                return True
            # 冷却期结束，自动恢复并清空计数
            self._open_until.pop(key, None)
            self._fail.pop(key, None)
            self._reject.pop(key, None)
        return False

    def _trip(self, key: str, hits: int) -> None:
        self._open_until[key] = time.monotonic() + self.cooldown
        if self.on_trip:
            self.on_trip(key, hits)

    def record_failure(self, key: str) -> None:
        """记录一次失败；达到阈值则触发熔断与报警。"""
        self._fail[key] = self._fail.get(key, 0) + 1
        if self._fail[key] >= self.max_failures and not self._is_open(key):
            self._trip(key, self._fail[key])

    def record_rejection(self, key: str) -> int:
        """记录一次被拒绝（判定 DENY / 确认未批准）。

        达到 max_rejections 则触发该 key 熔断与报警；同时把这次拒绝计入全局滑动
        窗口，窗口内累计达 global_max_rejections 则触发全局熔断。返回该 key 当前
        累计拒绝次数。调用方应避免把熔断自身产生的 DENY 再计入，否则计数只增不减。
        """
        if self.max_rejections <= 0:
            return 0
        self._reject[key] = self._reject.get(key, 0) + 1
        if self._reject[key] >= self.max_rejections and not self._is_open(key):
            self._trip(key, self._reject[key])
        self._record_global_rejection()
        return self._reject[key]

    def _record_global_rejection(self) -> None:
        """把一次拒绝计入全局窗口；达阈值则打开全局熔断并报警一次。"""
        if self.global_max_rejections <= 0 or self.is_global_open():
            return
        now = time.monotonic()
        self._reject_times.append(now)
        self._prune_reject_times(now)
        if len(self._reject_times) >= self.global_max_rejections:
            self._global_open_until = now + self.global_cooldown
            if self.on_trip:
                self.on_trip(self.GLOBAL_KEY, len(self._reject_times))

    def _prune_reject_times(self, now: Optional[float] = None) -> None:
        """丢弃滑出 global_window 的旧拒绝时刻。"""
        now = time.monotonic() if now is None else now
        while self._reject_times and now - self._reject_times[0] > self.global_window:
            self._reject_times.popleft()

    def is_global_open(self) -> bool:
        """是否处于全局熔断（任意 key 的动作都应暂停）。

        只读语义：冷却期结束时顺带清空全局窗口与截止时刻（同 is_open）。
        """
        if self._global_open_until <= 0.0:
            return False
        if time.monotonic() < self._global_open_until:
            return True
        self._global_open_until = 0.0
        self._reject_times.clear()
        return False

    def global_rejection_count(self) -> int:
        """当前窗口内累计拒绝次数（只读，会顺带清理过期时刻）。"""
        self._prune_reject_times()
        return len(self._reject_times)

    def rejection_count(self, key: str) -> int:
        """该 key 当前累计拒绝次数（只读，不清零）。"""
        return self._reject.get(key, 0)

    def failure_count(self, key: str) -> int:
        """该 key 当前累计失败次数（只读，不清零）。"""
        return self._fail.get(key, 0)

    def record_success(self, key: str) -> None:
        """清零该 key 的失败/拒绝/熔断状态。

        不触碰全局窗口：一次成功不应洗白窗口内其它 key 的多次拒绝。
        """
        self._fail.pop(key, None)
        self._reject.pop(key, None)
        self._open_until.pop(key, None)

    def reset(self, key: str | None = None) -> None:
        if key is None:
            self._fail.clear()
            self._reject.clear()
            self._open_until.clear()
            self._reject_times.clear()
            self._global_open_until = 0.0
        else:
            self._fail.pop(key, None)
            self._reject.pop(key, None)
            self._open_until.pop(key, None)

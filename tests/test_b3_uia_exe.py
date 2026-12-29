"""B3 补洞测试：``build_action`` 写入 ``ui_exe``，GUI 令牌作用域获得 exe 约束。

P17 推演时发现 ``scope_identity`` 会读 ``metadata["ui_exe"]``，但 ``build_action``
从不写该字段，全仓也没有第二个写入点——"防 pid 复用蹭批准"实际是死分支，
GUI 指纹只剩 pid + 控件类型 + 名称 + op。这里验证从构造层补齐后的四件事：

1. ``process_image_name`` 的取用、失败降级、缓存行为；
2. ``build_action`` 只在取到 exe 时写字段，取不到不写（不放宽、不报错）；
3. ``scope_identity`` 随 exe 分叉；
4. 端到端：同 pid 同控件但 exe 变化时，已有令牌不得命中。
"""
import pytest

from ai_action_guard import uia
from ai_action_guard.confirm import CallbackConfirmHandler, ConfirmGate
from ai_action_guard.guard import Guard
from ai_action_guard.models import Decision, RiskLevel
from ai_action_guard.token import TokenPolicy, TokenStore, scope_identity
from ai_action_guard.uia import ElementRef, build_action, process_image_name


# ---------------------------------------------------------------- 夹具

class FakeClock:
    def __init__(self, t: float = 1000.0):
        self.t = float(t)

    def __call__(self) -> float:
        return self.t

    def advance(self, dt: float) -> None:
        self.t += float(dt)


def edit_ref(pid=4321):
    """判级落到 MEDIUM 的控件：op=setvalue 时与元素名无关。"""
    return ElementRef(idx=1, name="输入框", control_type="Edit", pid=pid,
                      runtime_id=(42, 100, 4, 44), rect=(0, 0, 40, 40))


def medium_action(exe=None, task="测试"):
    a = build_action(task, "setvalue", edit_ref())
    assert a.metadata["risk_hint"] is RiskLevel.MEDIUM
    if exe is None:
        a.metadata.pop("ui_exe", None)
    else:
        a.metadata["ui_exe"] = exe
    return a


def counter_gate():
    calls = []

    def _cb(desc, strict=False):
        calls.append(strict)
        return True

    return ConfirmGate(CallbackConfirmHandler(_cb, human_source=True)), calls


def deny_gate():
    return ConfirmGate(CallbackConfirmHandler(lambda desc, strict=False: False))


def make_guard(gate):
    policy = TokenPolicy(enabled=True, mode="lease")
    store = TokenStore(policy=policy, clock=FakeClock())
    g = Guard(confirm_gate=gate, token_policy=policy, token_store=store,
              auto_allow_medium=True)
    return g, store


@pytest.fixture(autouse=True)
def clear_cache():
    uia._PROCESS_NAME_CACHE.clear()
    yield
    uia._PROCESS_NAME_CACHE.clear()


# ---------------------------------------------------------------- 进程名查询

class TestProcessImageName:
    def test_invalid_pid_returns_empty(self):
        assert process_image_name(0) == ""
        assert process_image_name(-1) == ""
        assert process_image_name(None) == ""
        assert process_image_name("abc") == ""

    def test_current_process_resolves_on_windows(self):
        import os
        import sys

        if os.name != "nt":
            pytest.skip("ui_exe 是 Windows 专有加固项")
        name = process_image_name(os.getpid())
        assert name.endswith(".exe")
        assert name == name.lower()
        assert "\\" not in name and "/" not in name
        assert process_image_name(os.getpid()) == name
        # 结果进缓存，不重复查系统
        assert uia._PROCESS_NAME_CACHE.get(os.getpid()) == name
        assert sys.version_info >= (3, 10)

    def test_dead_pid_falls_back_to_empty(self):
        """取不到就空串，绝不抛异常把执行链路带崩。"""
        assert process_image_name(999999999) == ""

    def test_cache_hit_skips_query(self, monkeypatch):
        hits = []

        def fake(pid):
            hits.append(pid)
            return "cached.exe"

        monkeypatch.setattr(uia, "_query_image_name", fake)
        assert process_image_name(111) == "cached.exe"
        assert process_image_name(111) == "cached.exe"
        assert hits == [111]

    def test_cache_overflow_resets(self, monkeypatch):
        monkeypatch.setattr(uia, "_query_image_name", lambda pid: f"p{pid}.exe")
        for i in range(uia._PROCESS_NAME_CACHE_MAX):
            process_image_name(i + 1)
        assert len(uia._PROCESS_NAME_CACHE) == uia._PROCESS_NAME_CACHE_MAX
        process_image_name(999)
        assert len(uia._PROCESS_NAME_CACHE) == 1
        assert uia._PROCESS_NAME_CACHE[999] == "p999.exe"

    def test_non_windows_returns_empty(self):
        """非 Windows 平台该加固项不适用，直接返回空串（不抛 NotImplemented）。"""
        if __import__("os").name == "nt":
            pytest.skip("仅在非 Windows 平台验证")
        assert uia._query_image_name(1234) == ""


# ---------------------------------------------------------------- build_action

class TestBuildActionWritesExe:
    def test_exe_written_when_resolved(self, monkeypatch):
        monkeypatch.setattr(uia, "process_image_name", lambda pid: "notepad.exe")
        a = build_action("测试", "setvalue", edit_ref())
        assert a.metadata["ui_exe"] == "notepad.exe"

    def test_exe_absent_when_unresolved(self, monkeypatch):
        monkeypatch.setattr(uia, "process_image_name", lambda pid: "")
        a = build_action("测试", "setvalue", edit_ref())
        assert "ui_exe" not in a.metadata

    def test_no_ref_has_no_exe(self, monkeypatch):
        monkeypatch.setattr(uia, "process_image_name", lambda pid: "notepad.exe")
        a = build_action("测试", "invoke", None)
        assert "ui_exe" not in a.metadata

    def test_extra_can_override(self, monkeypatch):
        """调用方显式给 exe（如非 Windows 场景自填）时以调用方为准。"""
        monkeypatch.setattr(uia, "process_image_name", lambda pid: "notepad.exe")
        a = build_action("测试", "setvalue", edit_ref(),
                         extra={"ui_exe": "custom.exe"})
        assert a.metadata["ui_exe"] == "custom.exe"


# ---------------------------------------------------------------- 作用域

class TestScopeIdentity:
    def test_scope_differs_by_exe(self):
        s1 = scope_identity(medium_action("app_a.exe"))
        s2 = scope_identity(medium_action("app_b.exe"))
        assert s1 != s2
        assert s1.endswith("|exe:app_a.exe")

    def test_scope_case_folded(self):
        assert scope_identity(medium_action("App_A.EXE")) == \
            scope_identity(medium_action("app_a.exe"))

    def test_no_exe_is_looser_but_not_empty(self):
        """缺 exe 只降级为无 exe 约束，仍保留 pid+控件身份，不会退化成不可签发。"""
        bare = scope_identity(medium_action(None))
        assert bare != ""
        assert "exe:" not in bare
        assert bare != scope_identity(medium_action("app_a.exe"))


# ---------------------------------------------------------------- 端到端

class TestGuardTokenWithExe:
    def test_token_not_reused_across_exe(self):
        """同 pid、同控件、同 op，仅 exe 不同 → 不得蹭到已有令牌。"""
        gate, calls = counter_gate()
        g, store = make_guard(gate)

        first = medium_action("app_a.exe")
        res = g.execute(first, executor=lambda x: None)
        assert res.executed is True
        assert len(calls) == 1
        assert store.stats()["issued"] == 1

        # 换 exe：门禁改成必拒，若仍命中就是漏洞
        g.gate = deny_gate()
        res2 = g.execute(medium_action("app_b.exe"), executor=lambda x: None)
        assert res2.executed is False
        assert store.stats()["consumed"] == 0

    def test_token_reused_for_same_exe(self):
        gate, calls = counter_gate()
        g, store = make_guard(gate)
        g.execute(medium_action("app_a.exe"), executor=lambda x: None)

        g.gate = deny_gate()
        res = g.execute(medium_action("app_a.exe"), executor=lambda x: None)
        assert res.executed is True
        assert store.stats()["consumed"] == 1
        assert len(calls) == 1

    def test_missing_exe_keeps_p17_behavior(self):
        """取不到 exe 时行为与 P17 一致：同 pid 同控件仍可复用令牌。"""
        gate, _ = counter_gate()
        g, store = make_guard(gate)
        g.execute(medium_action(None), executor=lambda x: None)

        g.gate = deny_gate()
        res = g.execute(medium_action(None), executor=lambda x: None)
        assert res.executed is True
        assert store.stats()["consumed"] == 1

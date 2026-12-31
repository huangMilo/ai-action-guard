"""P12：真实后端通信层测试（llm / ui_tars / mcp_stdio）。

原则：不打真网络、不起真服务、不动真文件——
- LLM 用注入的假 opener；
- MCP 用 ``sys.executable`` 起一个极简假 server（真进程，真 stdio，假业务）；
- UI-TARS 用假 client，只验证「模型输出 -> Action」这段收敛逻辑。
"""
from __future__ import annotations

import io
import json
import os
import socket
import sys
import time
import urllib.error

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ai_action_guard.backends.llm import (MAX_IMAGE_BYTES, LlamaCppClient,  # noqa: E402
                                          LlmError, LlmProtocolError,
                                          LlmTransportError, encode_image)
from ai_action_guard.backends.mcp_stdio import McpError, McpStdioClient  # noqa: E402
from ai_action_guard.backends.ui_tars import DecideResult, UiTarsDecider  # noqa: E402
from ai_action_guard.models import ActionType  # noqa: E402
from ai_action_guard.uia import ElementRef, Snapshot  # noqa: E402


# ---------------------------------------------------------------- 公共假件

class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class FakeOpener:
    """按顺序吐出预设响应；元素为 bytes（正常）或 Exception（抛出）。"""

    def __init__(self, *items):
        self.items = list(items)
        self.calls = []

    def open(self, req, timeout=None):
        self.calls.append(req)
        item = self.items.pop(0) if self.items else b"{}"
        if isinstance(item, Exception):
            raise item
        return _Resp(item)


def _ok(text: str) -> bytes:
    return json.dumps({"choices": [{"message": {"content": text}}]},
                      ensure_ascii=False).encode("utf-8")


def _snap(*rows) -> Snapshot:
    els = [ElementRef(idx=i, name=n, control_type="Button", pid=42, runtime_id=(i,))
           for i, (n, _) in enumerate(rows, start=1)]
    return Snapshot(snap_id=1, created_at=time.time(), ttl=8.0, elements=els)


# ---------------------------------------------------------------- encode_image

def test_encode_image_bytes_defaults_png():
    url = encode_image(b"\x89PNG-fake")
    assert url.startswith("data:image/png;base64,")


def test_encode_image_path_png_and_jpg(tmp_path):
    png = tmp_path / "a.png"
    png.write_bytes(b"p")
    jpg = tmp_path / "b.jpeg"
    jpg.write_bytes(b"j")
    assert encode_image(str(png)).startswith("data:image/png;base64,")
    assert encode_image(str(jpg)).startswith("data:image/jpeg;base64,")


def test_encode_image_rejects_unknown_format(tmp_path):
    bmp = tmp_path / "c.bmp"
    bmp.write_bytes(b"x")
    with pytest.raises(LlmError, match="不支持的图片格式"):
        encode_image(str(bmp))


def test_encode_image_rejects_empty_and_oversize(tmp_path):
    with pytest.raises(LlmError, match="为空"):
        encode_image(b"")
    big = tmp_path / "big.png"
    big.write_bytes(b"x" * (MAX_IMAGE_BYTES + 1))
    with pytest.raises(LlmError, match="过大"):
        encode_image(str(big))


# ---------------------------------------------------------------- LlamaCppClient

def test_client_rejects_bad_params():
    with pytest.raises(ValueError):
        LlamaCppClient(timeout=0)
    with pytest.raises(ValueError):
        LlamaCppClient(retries=-1)


def test_build_payload_without_images():
    c = LlamaCppClient(model="m", max_tokens=7)
    p = c.build_payload([{"role": "user", "content": "hi"}])
    assert p["model"] == "m" and p["max_tokens"] == 7 and p["stream"] is False
    assert p["messages"][0]["content"] == "hi"


def test_build_payload_appends_image_to_last_user_message():
    c = LlamaCppClient()
    p = c.build_payload([{"role": "system", "content": "s"},
                         {"role": "user", "content": "看图"}], images=[b"x"])
    parts = p["messages"][-1]["content"]
    assert parts[0] == {"type": "text", "text": "看图"}
    assert parts[-1]["type"] == "image_url"
    assert parts[-1]["image_url"]["url"].startswith("data:image/png;base64,")


def test_build_payload_adds_user_message_when_absent():
    c = LlamaCppClient()
    p = c.build_payload([{"role": "system", "content": "s"}], images=[b"x"])
    assert p["messages"][-1]["role"] == "user"
    assert p["messages"][-1]["content"][-1]["type"] == "image_url"


def test_build_payload_extends_multimodal_content_list():
    c = LlamaCppClient()
    p = c.build_payload([{"role": "user", "content": [{"type": "text", "text": "t"}]}],
                        images=[b"x"])
    assert len(p["messages"][-1]["content"]) == 2


def test_chat_returns_text():
    opener = FakeOpener(_ok("hello"))
    c = LlamaCppClient(opener=opener)
    assert c.chat([{"role": "user", "content": "hi"}]) == "hello"
    req = opener.calls[0]
    assert req.full_url.endswith("/v1/chat/completions")
    assert req.get_header("Content-type").startswith("application/json")


def test_chat_sends_api_key_when_given():
    opener = FakeOpener(_ok("x"))
    LlamaCppClient(api_key="k", opener=opener).chat([{"role": "user", "content": "hi"}])
    assert opener.calls[0].get_header("Authorization") == "Bearer k"


def test_chat_retries_transport_error_then_succeeds():
    opener = FakeOpener(urllib.error.URLError("refused"), _ok("ok"))
    c = LlamaCppClient(opener=opener, retries=1)
    assert c.chat([{"role": "user", "content": "hi"}]) == "ok"
    assert len(opener.calls) == 2


def test_chat_raises_after_retries_exhausted():
    opener = FakeOpener(socket.timeout("t"), socket.timeout("t"))
    c = LlamaCppClient(opener=opener, retries=1)
    with pytest.raises(LlmTransportError):
        c.chat([{"role": "user", "content": "hi"}])
    assert len(opener.calls) == 2


def test_chat_does_not_retry_protocol_error():
    opener = FakeOpener(b"not-json")
    c = LlamaCppClient(opener=opener, retries=3)
    with pytest.raises(LlmProtocolError):
        c.chat([{"role": "user", "content": "hi"}])
    assert len(opener.calls) == 1


def test_http_error_becomes_protocol_error():
    err = urllib.error.HTTPError("u", 500, "boom", {}, io.BytesIO(b"server down"))
    opener = FakeOpener(err)
    with pytest.raises(LlmProtocolError, match="HTTP 500"):
        LlamaCppClient(opener=opener).chat([{"role": "user", "content": "hi"}])


def test_extract_text_variants():
    assert LlamaCppClient._extract_text({"choices": [{"text": "t"}]}) == "t"
    for bad in ({"choices": []}, {}, {"choices": ["x"]},
                {"choices": [{"message": {"role": "x"}}]}):
        with pytest.raises(LlmProtocolError):
            LlamaCppClient._extract_text(bad)


def test_non_dict_response_rejected():
    with pytest.raises(LlmProtocolError, match="不是 JSON 对象"):
        LlamaCppClient(opener=FakeOpener(b"[1,2]")).chat([{"role": "user", "content": "hi"}])


def test_chat_overrides_patch_payload():
    opener = FakeOpener(_ok("x"))
    c = LlamaCppClient(opener=opener)
    c.chat([{"role": "user", "content": "hi"}], temperature=0.7, max_tokens=None)
    body = json.loads(opener.calls[0].data.decode("utf-8"))
    assert body["temperature"] == 0.7
    assert body["max_tokens"] == c.max_tokens


# ---------------------------------------------------------------- UiTarsDecider

class FakeClient:
    def __init__(self, text):
        self.text = text
        self.seen = None

    def chat(self, messages, images=None, **kw):
        self.seen = {"messages": messages, "images": images}
        return self.text


def test_decider_builds_action_from_element_table():
    snap = _snap(("保存", "Button"), ("取消", "Button"))
    client = FakeClient('{"target": 1, "op": "invoke", "value": null, "reason": "点保存"}')
    d = UiTarsDecider(client=client)
    res = d.decide("保存文件", snap, screenshot=b"img")
    assert res.actionable
    assert res.element is not None and res.element.idx == 1
    assert res.action is not None
    assert res.action.metadata["op"] == "invoke"
    assert res.action.metadata["ui_name"] == "保存"
    assert res.action.metadata["ui_pid"] == 42
    assert client.seen["images"] == [b"img"]
    assert "#1 | Button | 保存" in client.seen["messages"][-1]["content"]


def test_decider_clarifies_on_unparsable_output():
    res = UiTarsDecider(client=FakeClient("我觉得应该点保存")).decide("保存", _snap(("保存", "Button")))
    assert not res.actionable
    assert res.op == "clarify" and "JSON" in res.note


def test_decider_clarifies_on_unknown_op():
    res = UiTarsDecider(client=FakeClient('{"target": 1, "op": "explode"}')).decide("x", _snap(("a", "B")))
    assert res.op == "clarify" and "非法 op" in res.note


def test_decider_clarifies_on_out_of_range_index():
    res = UiTarsDecider(client=FakeClient('{"target": 9, "op": "invoke"}')).decide("x", _snap(("a", "B")))
    assert res.op == "clarify" and "越界" in res.note


def test_decider_denies_by_intent_when_no_target():
    snap = _snap(("确定", "Button"))
    res = UiTarsDecider(client=FakeClient('{"target": null, "op": "invoke"}')).decide("删除所有文件", snap)
    assert res.op == "deny" and not res.actionable
    assert "删除" in res.note


def test_decider_clarifies_when_no_target_and_low_intent():
    """无目标 + 低危意图：降级澄清，不执行。"""
    snap = _snap(("确定", "Button"))
    res = UiTarsDecider(client=FakeClient('{"target": null, "op": "invoke", "reason": "没找到"}')).decide("查看帮助", snap)
    assert res.op == "clarify" and not res.actionable


def test_clarify_op_from_model_is_treated_as_illegal():
    """模型输出 op=clarify 会被白名单拦下——提示词已要求改成合法算子。"""
    snap = _snap(("确定", "Button"))
    res = UiTarsDecider(client=FakeClient('{"target": 1, "op": "clarify"}')).decide("确定", snap)
    assert res.op == "clarify" and "非法 op" in res.note and not res.actionable


def test_decider_truncates_large_table_with_hint():
    snap = _snap(*[(f"e{i}", "Button") for i in range(5)])
    client = FakeClient('{"target": 1, "op": "invoke"}')
    UiTarsDecider(client=client, max_table_rows=3).decide("x", snap)
    body = client.seen["messages"][-1]["content"]
    assert "只列出前 3 个" in body and "#4" not in body


def test_decider_rejects_bad_max_rows():
    with pytest.raises(ValueError):
        UiTarsDecider(max_table_rows=0)


def test_decide_safe_degrades_on_backend_error():
    class Boom:
        def chat(self, *a, **kw):
            raise LlmTransportError("后端没起来")

    res = UiTarsDecider(client=Boom()).decide_safe("x", _snap(("a", "B")))
    assert res.op == "clarify" and "决策后端不可用" in res.note


def test_decide_safe_passes_through_success():
    snap = _snap(("打开", "Button"))
    res = UiTarsDecider(client=FakeClient('{"target": 1, "op": "invoke"}')).decide_safe("打开", snap)
    assert res.actionable


def test_decide_result_summary_and_actionable():
    res = DecideResult(element=None, op="clarify", value=None, note="缺目标")
    assert not res.actionable
    assert res.summary().startswith("clarify | 无目标")


def test_decider_action_type_is_gui():
    snap = _snap(("确定", "Button"))
    res = UiTarsDecider(client=FakeClient('{"target": 1, "op": "invoke"}')).decide("确定", snap)
    assert res.action is not None and res.action.type == ActionType.GUI


# ---------------------------------------------------------------- McpStdioClient

FAKE_SERVER = r'''
import json, sys, time

# MCP stdio 约定是 UTF-8。这里必须显式钉死 stdout 编码：子进程 stdout 接管道时用的是
# 宿主 locale（中文 Windows 为 cp936），不钉的话中文消息会以 GBK 字节写出，
# 客户端按 UTF-8 解码只能得到替换字符。该差异只在宿主未设 PYTHONIOENCODING 时暴露。
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method, mid = msg.get("method"), msg.get("id")
    if method == "initialize":
        out = {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": "2025-06-18",
            "serverInfo": {"name": "fake", "version": "0"},
            "capabilities": {"tools": {}}}}
    elif method == "tools/list":
        out = {"jsonrpc": "2.0", "id": mid, "result": {"tools": [
            {"name": "echo", "description": "回显", "inputSchema": {"type": "object"}}]}}
    elif method == "tools/call":
        args = (msg.get("params") or {}).get("arguments") or {}
        name = (msg.get("params") or {}).get("name")
        if name == "boom":
            out = {"jsonrpc": "2.0", "id": mid,
                   "error": {"code": -32000, "message": "工具炸了"}}
        elif name == "slow":
            time.sleep(3)
            out = {"jsonrpc": "2.0", "id": mid, "result": {"content": []}}
        else:
            out = {"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text", "text": "echo:" + str(args.get("v"))}]}}
    elif method == "notifications/initialized":
        continue
    else:
        out = {"jsonrpc": "2.0", "id": mid,
               "error": {"code": -32601, "message": "unknown"}}
    sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
    sys.stdout.flush()
'''


@pytest.fixture()
def mcp_client():
    c = McpStdioClient([sys.executable, "-u", "-c", FAKE_SERVER], timeout=10.0)
    c.start()
    try:
        yield c
    finally:
        c.close()


def test_mcp_initialize_and_list_tools(mcp_client):
    res = mcp_client.initialize()
    assert res["protocolVersion"] == "2025-06-18"
    assert mcp_client.server_info["name"] == "fake"
    tools = mcp_client.list_tools()
    assert tools[0]["name"] == "echo"


def test_mcp_call_tool_roundtrip(mcp_client):
    mcp_client.initialize()
    out = mcp_client.call_tool("echo", {"v": 7})
    assert McpStdioClient.text_of(out) == "echo:7"


def test_mcp_tool_error_raises(mcp_client):
    mcp_client.initialize()
    with pytest.raises(McpError, match="工具炸了"):
        mcp_client.call_tool("boom", {})


def test_mcp_call_timeout(mcp_client):
    mcp_client.initialize()
    with pytest.raises(McpError, match="超时"):
        mcp_client.call_tool("slow", {}, timeout=0.5)


def test_mcp_rejects_empty_command_and_bad_timeout():
    with pytest.raises(ValueError):
        McpStdioClient([])
    with pytest.raises(ValueError):
        McpStdioClient(["x"], timeout=0)


def test_mcp_start_failure_wrapped():
    c = McpStdioClient(["definitely-not-a-real-exe-xyz"])
    with pytest.raises(McpError, match="启动 MCP server 失败"):
        c.start()


def test_mcp_server_exit_reported():
    c = McpStdioClient([sys.executable, "-u", "-c", "import sys; sys.exit(0)"], timeout=5.0)
    c.start()
    try:
        with pytest.raises(McpError, match="已退出"):
            c.initialize()
    finally:
        c.close()


def test_mcp_write_without_start_raises():
    with pytest.raises(McpError, match="未启动"):
        McpStdioClient([sys.executable, "-c", "pass"])._write({"jsonrpc": "2.0"})


def test_mcp_text_of_handles_odd_shapes():
    assert McpStdioClient.text_of({}) == ""
    assert McpStdioClient.text_of({"content": "x"}) == ""
    assert McpStdioClient.text_of({"content": [{"type": "image"}, {"type": "text", "text": "a"},
                                               {"type": "text", "text": "b"}]}) == "a\nb"


def test_mcp_list_tools_bad_shape_raises():
    server = (
        "import sys,json\n"
        "for line in sys.stdin:\n"
        "    m=json.loads(line)\n"
        "    if m.get('method')=='initialize':\n"
        "        print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'protocolVersion':'1','serverInfo':{}}}),flush=True)\n"
        "    elif m.get('method')=='tools/list':\n"
        "        print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{}}),flush=True)\n"
    )
    c = McpStdioClient([sys.executable, "-u", "-c", server], timeout=10.0)
    c.start()
    try:
        c.initialize()
        with pytest.raises(McpError, match="tools 数组"):
            c.list_tools()
    finally:
        c.close()


def test_mcp_call_tool_requires_name(mcp_client):
    with pytest.raises(ValueError):
        mcp_client.call_tool("")


# ---------------------------------------------------------------- MCP 边界补充

NOISY_SERVER = r'''
import json, sys

# 同 FAKE_SERVER：假件输出必须按 UTF-8，不能随宿主 locale 变成 GBK
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method, mid = msg.get("method"), msg.get("id")
    if method == "initialize":
        # 先塞一条非 JSON 日志与一个空行，再发反向请求，最后才给正式响应
        sys.stdout.write("server booting...\n\n")
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": 9001,
                                     "method": "sampling/createMessage",
                                     "params": {}}) + "\n")
        sys.stdout.flush()
        out = {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": "2025-06-18", "serverInfo": {"name": "noisy"}}}
    elif method == "tools/call":
        out = {"jsonrpc": "2.0", "id": mid, "error": "纯字符串错误"}
    else:
        out = {"jsonrpc": "2.0", "id": mid, "result": {}}
    sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
    sys.stdout.flush()
'''


def test_mcp_skips_noise_and_rejects_server_request():
    c = McpStdioClient([sys.executable, "-u", "-c", NOISY_SERVER], timeout=10.0)
    c.start()
    try:
        assert c.initialize()["protocolVersion"] == "2025-06-18"
        # 反向请求被拒（-32601）不影响后续调用
        with pytest.raises(McpError, match="纯字符串错误"):
            c.call_tool("x", {})
    finally:
        c.close()


def test_mcp_context_manager_and_notify_with_params():
    with McpStdioClient([sys.executable, "-u", "-c", FAKE_SERVER], timeout=10.0) as c:
        c.initialize()
        c._notify("notifications/cancelled", {"requestId": 1})
        assert c.list_tools()


def test_mcp_close_is_idempotent_and_tolerates_dead_process():
    c = McpStdioClient([sys.executable, "-u", "-c", "import sys; sys.exit(0)"], timeout=5.0)
    c.start()
    time.sleep(0.2)
    c.close()      # 进程已退出：stdin 关闭会抛错，须被吞掉
    c.close()      # 二次 close 直接返回


def test_mcp_close_kills_stubborn_process():
    c = McpStdioClient([sys.executable, "-u", "-c", "import time; time.sleep(30)"], timeout=5.0)
    c.start()
    started = time.monotonic()
    c.close(timeout=0.3)   # 不读 stdin 的进程：必须走 kill 分支
    assert time.monotonic() - started < 5.0


def test_mcp_start_is_idempotent():
    c = McpStdioClient([sys.executable, "-u", "-c", FAKE_SERVER], timeout=10.0)
    first = c.start()
    try:
        assert c.start() is first
    finally:
        c.close()


def test_mcp_write_failure_when_stdin_closed():
    c = McpStdioClient([sys.executable, "-u", "-c", FAKE_SERVER], timeout=10.0)
    c.start()
    try:
        c._proc.stdin.close()
        with pytest.raises(McpError, match="写入 MCP server 失败"):
            c._write({"jsonrpc": "2.0", "method": "x"})
    finally:
        c.close()


def test_假server脚本必须钉住UTF8输出():
    """回归锁：假件不能随宿主 locale 改变输出编码。

    客户端按 MCP 规范固定 UTF-8 解码（``errors="replace"``），而 ``python -c`` 起的内联
    server 在 stdout 接管道时用的是宿主 locale。中文 Windows 上宿主若未设
    ``PYTHONIOENCODING``，子进程 stdout 就是 cp936，中文消息变成 GBK 字节，客户端只能
    解出替换字符——断言中文消息的用例会在别人机器上莫名失败，而开发机（带
    ``PYTHONIOENCODING=utf-8``）永远看不到。因此两个假件都必须显式 reconfigure。
    """
    for name, script in (("FAKE_SERVER", FAKE_SERVER), ("NOISY_SERVER", NOISY_SERVER)):
        assert 'reconfigure(encoding="utf-8")' in script, f"{name} 未钉住 UTF-8 输出"
        assert "ensure_ascii=False" in script, f"{name} 应直接输出中文以覆盖编码路径"

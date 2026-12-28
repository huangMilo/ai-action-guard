"""llama.cpp / OpenAI 兼容 HTTP 客户端（仅标准库）。

UI-TARS-1.5-7B（Q5_K_S）在本机以 ``llama-server`` 常驻，接口与 OpenAI
``/v1/chat/completions`` 兼容。本客户端只做三件事：拼请求、发请求、把
字符串回给调用方；不解析动作、不做判定。

- 图片以 ``data:image/png;base64,...`` 形式拼进最后一条 user 消息
  （OpenAI 多模态格式，llama.cpp 已支持）。
- 连接失败 / 超时归为 ``LlmTransportError``，HTTP 非 200 与响应
  结构不合规归为 ``LlmProtocolError``，便于上层区分「后端没起来」与
  「后端回了脏数据」。
- 重试只针对传输层错误，且默认只重试 1 次：决策链路上把超时当失败处理
  要比无限重试安全。
"""
from __future__ import annotations

import base64
import json
import os
import socket
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Union

DEFAULT_BASE_URL = "http://127.0.0.1:18080"
DEFAULT_MODEL = "ui-tars-1.5-7b"

# 单张截图的体积上限（base64 前）：超过直接拒绝，避免把 30MB 原图塞进 prompt。
MAX_IMAGE_BYTES = 12 * 1024 * 1024


class LlmError(RuntimeError):
    """LLM 后端相关错误基类。"""


class LlmTransportError(LlmError):
    """连不上、超时、连接被重置——后端没起来或负载过高。"""


class LlmProtocolError(LlmError):
    """HTTP 非 200，或响应不是预期的 OpenAI 兼容结构。"""


def encode_image(source: Union[str, bytes, bytearray]) -> str:
    """把图片路径或原始字节转成 ``data:image/png;base64,...``。

    只认 png/jpeg 两种 MIME：模型侧对这两种最稳，其他格式请调用方先转。
    """
    mime = "image/png"
    if isinstance(source, (bytes, bytearray)):
        raw = bytes(source)
    else:
        path = os.fspath(source)
        lower = path.lower()
        if lower.endswith((".jpg", ".jpeg")):
            mime = "image/jpeg"
        elif not lower.endswith(".png"):
            # 非 png/jpeg 不猜格式，让调用方明确转换
            raise LlmError(f"不支持的图片格式：{os.path.basename(path)}（只接受 png/jpeg）")
        with open(path, "rb") as fh:
            raw = fh.read()
    if not raw:
        raise LlmError("图片内容为空")
    if len(raw) > MAX_IMAGE_BYTES:
        raise LlmError(f"图片过大：{len(raw)} 字节 > {MAX_IMAGE_BYTES}")
    b64 = base64.b64encode(raw).decode("ascii")
    return f"data:{mime};base64,{b64}"


class LlamaCppClient:
    """极简 chat 客户端。线程内使用，不做连接池。"""

    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        model: str = DEFAULT_MODEL,
        timeout: float = 60.0,
        max_tokens: int = 512,
        temperature: float = 0.0,
        api_key: Optional[str] = None,
        retries: int = 1,
        opener: Optional[urllib.request.OpenerDirector] = None,
    ) -> None:
        if timeout <= 0:
            raise ValueError("timeout 必须为正数")
        if retries < 0:
            raise ValueError("retries 不能为负")
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = float(timeout)
        self.max_tokens = int(max_tokens)
        self.temperature = float(temperature)
        self.api_key = api_key
        self.retries = int(retries)
        # 允许注入 opener（测试里换成假后端），生产走默认
        self._opener = opener or urllib.request.build_opener()

    # ---------------------------------------------------------------- 请求构造

    def build_payload(
        self,
        messages: Sequence[Dict[str, Any]],
        images: Optional[Sequence[Union[str, bytes, bytearray]]] = None,
    ) -> Dict[str, Any]:
        """把文本消息 + 图片拼成 OpenAI 兼容请求体。"""
        msgs: List[Dict[str, Any]] = [dict(m) for m in messages]
        if images:
            urls = [{"type": "image_url", "image_url": {"url": encode_image(i)}} for i in images]
            # 图片挂到最后一条 user 消息上；没有 user 消息就补一条
            target = None
            for m in reversed(msgs):
                if m.get("role") == "user":
                    target = m
                    break
            if target is None:
                target = {"role": "user", "content": ""}
                msgs.append(target)
            content = target.get("content", "")
            if isinstance(content, str):
                parts: List[Dict[str, Any]] = [{"type": "text", "text": content}] if content else []
            else:
                parts = list(content)
            parts.extend(urls)
            target["content"] = parts
        return {
            "model": self.model,
            "messages": msgs,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "stream": False,
        }

    # ---------------------------------------------------------------- 传输

    def _post(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        url = f"{self.base_url}/v1/chat/completions"
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json; charset=utf-8"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                body = resp.read()
        except urllib.error.HTTPError as exc:  # 有响应但状态码不对
            detail = ""
            try:
                detail = exc.read().decode("utf-8", "replace")[:400]
            except Exception:  # pragma: no cover - 极端情况下 body 读不出来
                detail = ""
            raise LlmProtocolError(f"HTTP {exc.code}：{detail}") from exc
        except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError) as exc:
            raise LlmTransportError(f"连接后端失败：{exc}") from exc
        try:
            parsed = json.loads(body.decode("utf-8", "replace"))
        except json.JSONDecodeError as exc:
            raise LlmProtocolError(f"响应不是 JSON：{body[:200]!r}") from exc
        if not isinstance(parsed, dict):
            raise LlmProtocolError("响应不是 JSON 对象")
        return parsed

    def chat(
        self,
        messages: Sequence[Dict[str, Any]],
        images: Optional[Sequence[Union[str, bytes, bytearray]]] = None,
        **overrides: Any,
    ) -> str:
        """发一轮对话，返回模型输出的纯文本。"""
        payload = self.build_payload(messages, images)
        payload.update({k: v for k, v in overrides.items() if v is not None})
        last_exc: Optional[Exception] = None
        for attempt in range(self.retries + 1):
            try:
                parsed = self._post(payload)
                return self._extract_text(parsed)
            except LlmTransportError as exc:
                last_exc = exc
                if attempt >= self.retries:
                    raise
        raise LlmTransportError(f"重试耗尽：{last_exc}")  # pragma: no cover

    @staticmethod
    def _extract_text(parsed: Dict[str, Any]) -> str:
        choices = parsed.get("choices")
        if not isinstance(choices, list) or not choices:
            raise LlmProtocolError(f"响应缺少 choices：{list(parsed)[:5]}")
        first = choices[0]
        if not isinstance(first, dict):
            raise LlmProtocolError("choices[0] 不是对象")
        msg = first.get("message")
        if isinstance(msg, dict) and isinstance(msg.get("content"), str):
            return msg["content"]
        if isinstance(first.get("text"), str):  # 兼容 completions 风格
            return first["text"]
        raise LlmProtocolError("choices[0] 中找不到 message.content")

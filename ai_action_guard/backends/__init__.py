"""真实后端通信层（纯标准库，不引入第三方运行时依赖）。

本包只负责「和外部后端说话」，不负责判定、不负责落地执行：

- ``llm``：llama.cpp / OpenAI 兼容 HTTP 客户端（``/v1/chat/completions``），
  支持多模态图片（data URL），供 UI-TARS 类模型做动作决策。
- ``ui_tars``：把「截图 + 快照 + 任务」喂给模型，输出经
  ``uia.parse_model_output`` / ``uia.resolve_decision`` 收敛为
  ``(ElementRef, op, value)``，再 ``uia.build_action`` 成 Guard 可判定的
  ``Action``；不合规输出一律降级为澄清，不猜。
- ``mcp_stdio``：MCP stdio JSON-RPC 2.0 客户端（initialize / tools/list /
  tools/call），用于把真实 MCP server 的工具接到 Guard 的 execute 路径。

安全边界：本包不做任何真实动作执行。``Action`` 落地仍必须交给
``Guard.execute(action, executor=...)``，由护栏统一处理确认门禁、备份、
审计与熔断。默认不自动执行任何命令或文件操作。
"""
from .llm import (DEFAULT_BASE_URL, DEFAULT_MODEL, LlamaCppClient, LlmError,
                  LlmProtocolError, LlmTransportError, encode_image)
from .mcp_stdio import McpError, McpStdioClient
from .ui_tars import SYSTEM_PROMPT, DecideResult, UiTarsDecider

__all__ = [
    "DEFAULT_BASE_URL", "DEFAULT_MODEL", "LlamaCppClient", "LlmError",
    "LlmProtocolError", "LlmTransportError", "encode_image",
    "McpError", "McpStdioClient",
    "SYSTEM_PROMPT", "DecideResult", "UiTarsDecider",
]

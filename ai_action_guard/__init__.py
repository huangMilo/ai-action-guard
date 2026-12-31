"""ai-action-guard：为开源 computer-use AI agent 提供 Marvis 式安全护栏。

所有 AI 动作（shell 命令、文件删除/覆盖/移动/重命名、配置修改、GUI 键鼠操作）
必须先经过本管控层判定才能落地执行。

特性：动作拦截解析 / 三级风险定级 / 路径保护 / 通配符与变量穿透防护 /
确认门禁（超时默认拒绝+会话白名单+二次确认）/ JSON 审计日志 / 回滚备份 /
熔断（连续失败 3 次暂停）/ 急停开关（全局热键一键掐断）/
敏感区域矩形库（几何判级+点击前强制二次确认）/
UIA 结构化动作通道（元素身份+Ttl 快照+意图判级）/
感知层（PrintWindow 窗口级截屏 + Windows 内置 OCR + 可审计感知快照）/
集成示例 / pytest 单元测试。

仅依赖 Python 3.10+ 标准库。
"""
from .audit import AuditLogger
from .backup import BackupManager
from .breaker import Breaker
from .confirm import (CallbackConfirmHandler, CliConfirmHandler, ConfirmGate,
                      SessionAllowlist, TimeoutConfirmHandler)
from .guard import Guard
from .mcp_map import (DEFAULT_TOOL_SPECS, MappingError, ToolSemantics, ToolSpec,
                      UnknownToolError, action_for, register_tool, spec_of,
                      suspect_static_create, validate_specs)
from .models import Action, ActionType, Decision, GuardDecision, GuardResult, RiskLevel
from .parser import classify_text, parse_gui_action, parse_shell_command
from .perception import (CaptureError, CaptureFrame, OcrBlock, OcrEngineError,
                         PerceptionSnapshot, Rect, TargetFact, UiaNode,
                         WindowCapturer, load_engine, make_screenshot_provider,
                         perceive, texts_agree)
from .pending import PendingEntry, PendingQueue
from .killswitch import (DEFAULT_HOTKEYS, KillSwitch, install_default,
                         parse_hotkey)
from .paths import (LINUX_BLACKLIST, WINDOWS_BLACKLIST, check_traversal,
                    is_blacklisted, is_sensitive, normalize_path)
from .risk import (CONTENT_THREAT_CONFIRM, CONTENT_THREAT_INJECTION,
                   content_threat_detail, decide_risk, injection_signal_in,
                   risk_name, window_content_threat)
from .target_bind import BIND_RESULT_KEY, BIND_TYPES, bind_target, describe_binding
from .token import (ConfirmToken, TokenPolicy, TokenStore, approval_blockers,
                    normalize_command, scope_identity, target_fingerprint,
                    token_eligible)
from .uia import (ElementRef, RemapResult, Snapshot, SnapshotCache, TtlPolicy,
                  build_action, detect_ambiguity, judge_element_risk,
                  judge_task_intent, max_risk, normalize_task, parse_model_output,
                  remap_ref, render_table, resolve_decision, verify_ref,
                  WINDOW_LAYER_CONTENT, WINDOW_LAYER_LABEL, window_content,
                  window_layers, window_text)
from .window_drift import (DRIFT_MODE_IDENTITY, DRIFT_MODE_STRICT, DRIFT_MODES,
                           brief_facts, compare_drift, describe_drift,
                         drift_audit_fields, drift_skip_fields, normalize_mode,
                         probe_window, window_handle)
from .wildcard import describe_expansion, expand_pattern, has_wildcard_or_var
from .zones import (Zone, judge_zone_risk, merge_zones, screen_corner_zones,
                    taskbar_zones, window_zones, zone_at, zone_for_rect)

__version__ = "0.1.0"

__all__ = [
    "Action", "ActionType", "Decision", "GuardDecision", "GuardResult", "RiskLevel",
    "Guard", "AuditLogger", "BackupManager", "Breaker",
    "DEFAULT_TOOL_SPECS", "MappingError", "ToolSemantics", "ToolSpec", "UnknownToolError",
    "action_for", "register_tool", "spec_of", "suspect_static_create", "validate_specs",
    "CallbackConfirmHandler", "CliConfirmHandler", "ConfirmGate", "SessionAllowlist",
    "TimeoutConfirmHandler",
    "KillSwitch", "DEFAULT_HOTKEYS", "install_default", "parse_hotkey",
    "Zone", "judge_zone_risk", "merge_zones", "screen_corner_zones",
    "taskbar_zones", "window_zones", "zone_at", "zone_for_rect",
    "classify_text", "parse_gui_action", "parse_shell_command",
    "WINDOWS_BLACKLIST", "LINUX_BLACKLIST", "check_traversal",
    "is_blacklisted", "is_sensitive", "normalize_path",
    "DRIFT_MODE_IDENTITY", "DRIFT_MODE_STRICT", "DRIFT_MODES",
    "brief_facts", "compare_drift", "describe_drift", "drift_audit_fields",
    "drift_skip_fields", "normalize_mode", "probe_window", "window_handle",
    "decide_risk", "risk_name", "describe_expansion", "expand_pattern",
    "content_threat_detail", "injection_signal_in", "window_content_threat",
    "CONTENT_THREAT_CONFIRM", "CONTENT_THREAT_INJECTION",
    "window_layers", "window_text", "window_content",
    "WINDOW_LAYER_LABEL", "WINDOW_LAYER_CONTENT",
    "BIND_RESULT_KEY", "BIND_TYPES", "bind_target", "describe_binding",
    "ConfirmToken", "TokenPolicy", "TokenStore", "approval_blockers",
    "normalize_command", "scope_identity", "target_fingerprint", "token_eligible",
    "PendingEntry", "PendingQueue",
    "has_wildcard_or_var",
    "ElementRef", "RemapResult", "Snapshot", "SnapshotCache", "TtlPolicy", "build_action",
    "detect_ambiguity", "judge_element_risk", "judge_task_intent", "max_risk",
    "normalize_task", "parse_model_output", "remap_ref", "render_table",
    "resolve_decision", "verify_ref",
    "CaptureError", "CaptureFrame", "OcrBlock", "OcrEngineError",
    "PerceptionSnapshot", "Rect", "TargetFact", "UiaNode", "WindowCapturer",
    "load_engine", "make_screenshot_provider", "perceive", "texts_agree",
    "__version__",
]

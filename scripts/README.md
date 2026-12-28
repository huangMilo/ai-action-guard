# scripts/ — 真机 / 实盘验证脚本

这里放**需要真实外部进程**才能跑的证据脚本：真实 MCP server、真机后端等。它们不进
pytest（CI 里没有 Node 与真实 server），但**必须能被重新跑通**——报告里的数字都以这里
的脚本为准，`temp\` 下只留运行时产物。

## 前置条件

| 依赖 | 说明 |
|---|---|
| Python | 仓库本身无额外依赖；用项目解释器即可 |
| Node / npx | 需要能拉起 `@modelcontextprotocol/server-filesystem`（`-y` 会命中 npm 缓存） |

npx 定位顺序（见 `_live_env.py`）：

1. 环境变量 `AIAG_NPX` = npx 可执行文件完整路径；
2. 环境变量 `AIAG_NODE_DIR` = 含 `npx.cmd` 的 Node 目录（同时前插到子进程 `PATH`）；
3. 都没有则退回 `PATH` 查找。

```powershell
# 方式 A：Node 已在 PATH
python scripts\p1_probe.py

# 方式 B：显式指定 Node 目录
$env:AIAG_NODE_DIR = "D:\path\to\node\current"
python scripts\p1_mcp_live.py
```

定位不到 npx 时脚本打印排查提示并返回码 `2`，不会静默跳过。

## 脚本清单

| 脚本 | 用途 | 产物 |
|---|---|---|
| `p1_probe.py` | 握手探测：serverInfo、协议版本、工具清单与参数名 | 仅终端输出 |
| `p1_mcp_live.py` | **主实盘**：12 例工具调用接 Guard，A 组拒中危 / B 组批中危各跑一遍 | `temp\p1_mcp_live.json`、`temp\p1_live_audit_<ts>.jsonl` |
| `p1_overwrite_probe.py` | 覆盖语义探针：同一 `write_file` 分别映射 `CREATE` 与 `FILE_OVERWRITE` 的判定差异 | `temp\p1_overwrite_probe.json`、`temp\p1_probe_audit_*.jsonl` |
| `p1_audit_stat.py` | 审计日志统计：UTF-8 合法性、decision/risk/result 分布、阻塞原因 | 仅终端输出 |

## 预期结果（2026-12-28 实测基线）

`p1_probe.py`：`secure-filesystem-server` 0.2.0，协议 `2025-06-18`，14 个工具。

`p1_mcp_live.py`：

| 分组 | 确认弹窗 | 真实发往 server | 说明 |
|---|---|---|---|
| A 门禁拒绝 | 2 次 | 6 次 | C06/C07 中危被拒，10 次 blocked 一次 `tools/call` 都没发 |
| B 门禁批准 | 2 次 | 8 次 | C06/C07 放行；C09~C12 四级高危照旧 deny |

`p1_audit_stat.py`（24 条）：U+FFFD = 0，`allow 14 / deny 10`，
`low 12 / medium 4 / high 8`，`ok 14 / blocked 10`。

`p1_overwrite_probe.py`：

| 映射 | 风险 | 决策 | 备份 | 结论 |
|---|---|---|---|---|
| `CREATE` | low | allow | 0 | 覆盖被降级放行（缺陷证据） |
| `FILE_OVERWRITE` | medium | confirm | 1 | 正确接法 |

## 注意

- **`p1_mcp_live.py` 里的 `TOOL_ACTION` 是验证用静态表，不是接入层推荐写法。** 真实
  `write_file` 同时承担新建与覆盖，静态映射为 `CREATE` 会绕过中危确认与备份；接入请用
  `ai_action_guard/mcp_map.py` 的 `action_for()` 并传存在性探测回调。
- 所有写入都限制在 `temp\sandbox_p1\` 靶场内，脚本另有一道独立沙盒硬闸：Guard 若误放行
  越界动作，会被硬闸拦下并记 `guard_let_through`，不会真的写到系统目录。
- `temp\` 已被 `.gitignore` 忽略，产物不入库；需要留档的结论写进 `reports\`。
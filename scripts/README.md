---
AIGC:
    Label: "1"
    ContentProducer: 001191440300708461136T1XGW3
    ProduceID: 33099818a1c1624fb34e067184b99914_294396bd02d711f2b7a2525400f8a581
    ReservedCode1: CK30KajUARXUdGKP17seM3uzX8cbdhwn7wQHZnqStVfEt0CNLen9p57r0Jsnu80T6UZQK6HC0BnFl9ZMS22fgPghImTbSdoElFs1KiXcm05D1U9WH5tDf5uioUft1oClR65URvQTwoLigmqEf6KaXCc01Ewyd107y/5WVqcCORf0WWDgG4v7Ah+by0s=
    ContentPropagator: 001191440300708461136T1XGW3
    PropagateID: 33099818a1c1624fb34e067184b99914_294396bd02d711f2b7a2525400f8a581
    ReservedCode2: CK30KajUARXUdGKP17seM3uzX8cbdhwn7wQHZnqStVfEt0CNLen9p57r0Jsnu80T6UZQK6HC0BnFl9ZMS22fgPghImTbSdoElFs1KiXcm05D1U9WH5tDf5uioUft1oClR65URvQTwoLigmqEf6KaXCc01Ewyd107y/5WVqcCORf0WWDgG4v7Ah+by0s=
---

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
| `p1_delete_live.py` | **删除链路实盘**：9 例删除接 Guard，A 组拒高危 / B 组批高危 / C 组假删除执行器对照 / E 组系统回收站对照；走 `action_for()` 推荐写法 | `temp\p1_delete_live.json`、`temp\p1_delete_audit_<ts>.jsonl` |
| `fs_delete_server_probe.py` | 自建真实 MCP stdio server（7 工具，含 `delete_file` / `delete_path` 永久删除与 `delete_file_recycle` / `delete_path_recycle` 系统回收站删除），供上一条脚本拉起 | 无（被当作子进程） |
| `p2_segment_live.py` | **P2 靶场真机**（会拉起 PowerShell 靶场窗口并真实点击）：`s` 脚本三段 / `d` 挂起待确认（deferred 入队 + 人工推进） / `m`/`m2` 多步 / `t` 令牌接管 / `ta` 令牌 + 真实文件审计 | `temp\p2_segment_live.json`；`ta` 组另落 `temp\p2_segment_audit.jsonl`，`d` 组另落 `temp\p2_deferred_audit.jsonl` |

`p2_segment_live.py d`（P18 deferred）：填表动作先挂起（`decision=defer`、`executed=False`、
`confirm_calls=0`、输入框保持空），`resolve(approved=True, human_source=True)` 后复检放行并真实执行，
终态 `输入='' → '77'`，队列 `enqueued=1 / approved=1 / backlog=0`；配
`p1_audit_stat.py temp\p2_deferred_audit.jsonl` 输出 `pending_backlog = 1 - 1 = 0`、
`token_hit_ratio = 1/1`。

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

`p1_delete_live.py`：serverInfo `aiag-fs-delete-server 0.1.0`、协议 `2025-06-18`、7 工具。

| 分组 | 确认弹窗 | 真实发往 server | 说明 |
|---|---|---|---|
| A 拒绝高危 | 5 次 | 0 次 | D01/D02/D06/D07/D08 高危 `confirm` 未批准，D03/D04/D05/D09 越界/系统/敏感 `deny` |
| B 批准高危 | 5 次 | 5 次 | 4 例真删成功且各留 1 份内容正确的回收站副本、`delete_verify=passed`，D08 删不存在路径落 `fail` |
| C 假删除对照 | 2 次 | 2 次（仅探测） | 执行器回 `isError=False` 但不调 server，D06/D07 均判 `fail` + `delete_verify=still_exists`，目标仍在 |
| E 系统回收站（批准） | 3 次 | 3 次 | `*_recycle` 删文件/目录：`verify=passed` 且系统回收站查到条目（回收站=是）；`delete_file` 永久删除对照 `回收站=否` |
| E 系统回收站（未批准） | 1 次 | 0 次 | `delete_file_recycle` 被 `confirm` 拦下，0 执行、回收站无条目 |

审计（20 条）：`U+FFFD = 0`，`decision deny 13 / allow 7`，`result blocked 13 / ok 4 / fail 3`，
`delete_verify passed 4 / still_exists 2 / 缺省 14`。

E 组取证补充：`recycle_bin_contains()` 按「原位置 + 名称」匹配，且同时比对全名与去扩展名基名
（回收站里文件条目 `Name` 不带扩展名），靶子文件名带每轮时间戳以免与历史同名条目串案。

## 注意

- **`p1_delete_live.py` 必须用 `action_for()`，不要手写静态映射**：删除语义会被自动打上
  `delete_strategy="copy_backup"`，Guard 才只留副本、把真删交给外部工具。默认 `move` 语义下
  真删工具必然拿到已被移走的目标、返回 `isError`（详见 `reports/p1_delete_live.md`）。

- **`p1_mcp_live.py` 里的 `TOOL_ACTION` 是验证用静态表，不是接入层推荐写法。** 真实
  `write_file` 同时承担新建与覆盖，静态映射为 `CREATE` 会绕过中危确认与备份；接入请用
  `ai_action_guard/mcp_map.py` 的 `action_for()` 并传存在性探测回调。
- 所有写入都限制在 `temp\sandbox_p1\` 靶场内，脚本另有一道独立沙盒硬闸：Guard 若误放行
  越界动作，会被硬闸拦下并记 `guard_let_through`，不会真的写到系统目录。
- `temp\` 已被 `.gitignore` 忽略，产物不入库；需要留档的结论写进 `reports\`。
*（内容由AI生成，仅供参考）*

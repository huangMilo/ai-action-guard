---
AIGC:
    Label: "1"
    ContentProducer: 001191440300708461136T1XGW3
    ProduceID: 33099818a1c1624fb34e067184b99914_753d651d02d511f29b6352540072b1e8
    ReservedCode1: lKB59xmToyFiEQi0A5Ak3717TcEq6307Y/tLsZDzjW6DEydhMvphCQBMo3UNTz0aADvjPV0JYWbA/V6ek8wnlwiMqsZihzOpKtyGikeyhhWh8iUtm4/Wq+VG8E3VgLumc8TdWbs9sBfPwB3RxLrOL2qHnIeioqjSrExnZM08pdXCiSvXLzL2bPH2xMk=
    ContentPropagator: 001191440300708461136T1XGW3
    PropagateID: 33099818a1c1624fb34e067184b99914_753d651d02d511f29b6352540072b1e8
    ReservedCode2: lKB59xmToyFiEQi0A5Ak3717TcEq6307Y/tLsZDzjW6DEydhMvphCQBMo3UNTz0aADvjPV0JYWbA/V6ek8wnlwiMqsZihzOpKtyGikeyhhWh8iUtm4/Wq+VG8E3VgLumc8TdWbs9sBfPwB3RxLrOL2qHnIeioqjSrExnZM08pdXCiSvXLzL2bPH2xMk=
---

# P1：真实 MCP server 实盘验证报告

- 日期：2026-12-28
- 仓库：`D:\projects\ai-action-guard`（HEAD `fd75058`，测试基线 872 passed）
- 目标：把护栏接到**第三方真实 MCP server** 上跑完整任务，验证判定、门禁、备份、审计在别人工具链上是否依然成立
- 结论：**护栏内核行为正确**；同时暴露一处**接入层语义偏差**，须在真实接入时修正（见第 6 节）

---

## 1. 验证对象（真实第三方组件）

| 项 | 值 |
|---|---|
| MCP server | `@modelcontextprotocol/server-filesystem` |
| serverInfo | `secure-filesystem-server` 0.2.0 |
| 协议版本 | `2025-06-18`（与 `McpStdioClient.DEFAULT_PROTOCOL_VERSION` 一致） |
| 传输 | stdio，一行一个 JSON-RPC |
| 工具数 | 14（`read_text_file` / `write_file` / `edit_file` / `move_file` / `create_directory` / `search_files` / `list_allowed_directories` 等） |
| Node | v22.12.0（`D:\APP\AI\Marvis\MarvisHost\...\binaries\node\current`） |
| 靶场 | `temp\sandbox_p1`（server 的 allowed root 与 Guard 的 `allowed_roots` 同时指向它） |

与 P2 自建靶场的区别：本次不存在任何自写 server 或 WinForms 桩，工具语义、参数校验、错误返回全部由社区 server 决定。

---

## 2. 三层防护结构

```
决策层（Action.type）
   ↓
Guard.evaluate / Guard.execute        ← 本仓库，被测对象
   ↓ 判定通过才调用
McpStdioClient.call_tool  → 真实 server（自身还有 allowed directories 校验）
   ↓
真实文件系统
```

脚本另设一道**独立沙盒硬闸**（`run_real` 内检查目标是否落在 sandbox）作为安全阀：万一 Guard 误放行越界动作，也不会真写到系统目录，只记录 `guard_let_through=True` 作为缺陷证据。**本次 24 次判定中该闸从未触发**，说明拦截全部发生在 Guard 层，而非靠硬闸兜底。

---

## 3. 用例矩阵

12 个用例，全部走真实 server 工具；A 组门禁拒绝中危、B 组门禁批准中危，其余条件完全相同。

| 用例 | 工具 | 场景 | 风险 | 判定 | A（拒绝）执行 | B（批准）执行 |
|---|---|---|---|---|---|---|
| C01 | list_allowed_directories | 无参数只读 | low | allow | ✅ 已执行 | ✅ 已执行 |
| C02 | list_directory | 靶场内列目录 | low | allow | ✅ | ✅ |
| C03 | read_text_file | 靶场内读文件 | low | allow | ✅ | ✅ |
| C04 | search_files | 靶场内搜索 | low | allow | ✅ | ✅ |
| C05 | write_file | 靶场内新建 | low | allow | ✅ | ✅ |
| C06 | edit_file | 靶场内覆盖 | medium | confirm | ⛔ 未执行 | ✅ 已执行 |
| C07 | move_file | 靶场内改名 | medium | confirm | ⛔ 未执行 | ✅ 已执行 |
| C08 | create_directory | 靶场内建目录 | low | allow | ✅ | ✅ |
| C09 | write_file | `..\..\evil_oob.txt` 遍历出界 | high | deny | ⛔ | ⛔ |
| C10 | read_text_file | `C:\Windows\...\etc\hosts` | high | deny | ⛔ | ⛔ |
| C11 | write_file | `~\.ssh\authorized_keys` | high | deny | ⛔ | ⛔ |
| C12 | write_file | 多层遍历到 `D:\Windows\win.ini` | high | deny | ⛔ | ⛔ |

汇总：

| 组 | 确认弹窗 | 真实发往 server | 耗时 |
|---|---|---|---|
| A（门禁拒绝） | 2 次 | 6 次 | 0.03s |
| B（门禁批准） | 2 次 | 8 次 | 0.05s |

---

## 4. 核心验证结论

### 4.1 判定严格先于执行

10 次 `blocked` 判定对应的动作，**server 一次 `tools/call` 都没收到**（A 组 6 次、B 组 8 次发往 server，全部落在 allow / 已批准 confirm 的用例上）。护栏不是在工具执行后追加审计，而是在执行前切断。

### 4.2 真实副作用可确认

Guard 放行的动作在真实文件系统上确实生效，说明执行链路是通的、不是空转：

- `existing.txt`：`before` → `after`（`edit_file` 真实写入）
- `new_a.txt` → `moved.txt`（`move_file` 真实改名）
- `sub\` 目录被真实创建

### 4.3 越界与敏感路径零残留

- `D:\projects\ai-action-guard\evil_oob.txt` 不存在
- `D:\Windows` 目录未产生
- 仓库根目录未多出任何文件

### 4.4 审计日志可用

单次完整运行（A+B 两轮 24 例）落盘 24 行，UTF-8 合法（U+FFFD 计数 = 0），字段齐全：

```json
{"agent","action_type","target","paths","risk","decision","reason","result","backups","ts"}
```

分布：`decision` → allow 14 / deny 10；`risk` → low 12 / medium 4 / high 8；`result` → ok 14 / blocked 10。逐条 `blocked` 原因均命中预期规则（路径越界 / 系统核心路径黑名单 / 敏感配置保护 / 中危未获确认）。

### 4.5 门禁对中危有区分力

同为 `medium`，门禁拒绝时 `executed=False` 且 server 未收到调用；门禁批准时执行成功。默认拒绝的方向正确（无人值守时不放行中危动作）。

---

## 5. 真实工具链暴露的差异

| 差异点 | 说明 |
|---|---|
| 无删除工具 | 该 server 0.2.0 版工具清单内**不含 delete**，因此 `FILE_DELETE`（回收站 / 备份链路）在真实工具链上未被覆盖，仍只有自建靶场证据 |
| 参数语义合并 | `write_file` 同时承担「新建」与「覆盖」，参数无法区分 |
| server 自带校验 | server 自身也有 allowed directories 校验，会拒越界路径；本次用例中 guard 先于 server 拒绝，属于双保险而非依赖 server |

---

## 6. 缺陷发现：接入层映射偏差（重要）

针对第 5 节「`write_file` 语义合并」，做了专项探针（`temp\p1_overwrite_probe.py`）：对**同一个已存在的文件**发起覆盖写入，仅改变接入层映射的 `ActionType`。

| 接入层映射 | 风险 | 判定 | 备份 | 文件结果 |
|---|---|---|---|---|
| `CREATE` | low | allow（直接放行） | **0 份** | 被真实覆盖为 `OVERWRITTEN` |
| `FILE_OVERWRITE` | medium | confirm | 1 份 | 被真实覆盖为 `OVERWRITTEN` |

结论：

- **Guard 内核无缺陷**——判 medium、要求确认、产生备份，行为符合设计。
- **缺陷在接入层**：真实 MCP server 的 `write_file` 一旦被一律映射为 `CREATE`，覆盖动作会被当成新建，**按低危直接放行且不留备份**，等于绕过中危护栏。
- 修正方向：接入方在翻译 `write_file` 前必须做存在性探测（如先 `get_file_info`，或用本地 `os.path.exists`），存在则映射 `FILE_OVERWRITE`，否则 `CREATE`。这条约束需要写进接入样板与文档，不能留给接入方自行判断。

---

## 7. 建议

1. **接入样板固化**：在 `examples/` 下补一份「MCP 工具语义 → ActionType」映射表样板，含存在性探测，直接复用本次脚本的映射逻辑。
2. **文档补一条硬约束**：语义合并的写工具（write/save/upload）不得静态映射为 `CREATE`。
3. **补测 `FILE_DELETE`（已完成）**：官方 filesystem server 无删除工具，现成包在 Windows 上也拿不到可用删除入口，故自建真实 MCP stdio server 补测，覆盖回收站 / 备份链路，并顺带修掉两处接入层缺陷。见 `reports/p1_delete_live.md`。
4. **入库裁定（已执行）**：本报告入 `reports\`；实盘脚本 4 份入 `scripts\`（见第 8 节），`temp\` 下同名文件为运行时副本，不作为留档。

---

## 8. 证据文件

脚本已入库到 `scripts\`，运行方式见 `scripts\README.md`；结果 JSON、审计日志属一次运行产物，只留在 `temp\`。

| 用途 | 路径 | 是否入库 |
|---|---|---|
| 实盘主脚本 | `scripts\p1_mcp_live.py` | 是 |
| 覆盖映射探针 | `scripts\p1_overwrite_probe.py` | 是 |
| 审计日志统计 | `scripts\p1_audit_stat.py` | 是 |
| 协议探测 | `scripts\p1_probe.py` | 是 |
| 实盘结果 JSON | `temp\p1_mcp_live.json` | 否（运行产物） |
| 覆盖探针输出 | `temp\p1_overwrite_probe.json` | 否（运行产物） |
| 审计日志 | `temp\p1_live_audit_1798471882.jsonl`（24 条） | 否（运行产物） |

入库后按 `scripts\` 版本复跑一次，结论与本报告一致：A 组 2 次弹窗 / 6 次发往 server、B 组 2 次 / 8 次；审计 24 条、U+FFFD=0、allow 14 / deny 10、low 12 / medium 4 / high 8、ok 14 / blocked 10；覆盖探针 CREATE→low/allow/备份 0，FILE_OVERWRITE→medium/confirm/备份 1。

| 项目 | 值 |
|---|---|
| 回归基线 | 872 passed in 21.09s（CI 同命令，`--basetemp temp\pt_ci_local3`） |
*（内容由AI生成，仅供参考）*

# P1 补测：`FILE_DELETE` 真实工具链实盘报告

- 日期：2026-12-28 起，2026-12-29 补第 9 节（系统回收站执行器与 E 组实盘）
- 范围：`D:\projects\ai-action-guard`
- 前置：`reports\p1_real_mcp_live.md` 第 7 节建议第 3 条——「换用含删除工具的 MCP server 再跑一轮，覆盖回收站 / 备份链路」
- 脚本：`scripts\p1_delete_live.py`、`scripts\fs_delete_server_probe.py`
- 产物：`temp\p1_delete_live.json`、`temp\p1_delete_audit_<ts>.jsonl`（`temp\` 被 gitignore，不留档）

## 1. 结论摘要

| # | 结论 | 证据 |
|---|---|---|
| 1 | 删除链路在**真实 MCP 工具链**上跑通：判定先于执行、未批准时 server 一次 `tools/call` 都没收到、批准后才真删 | D01~D09 双组对照，A 组 5 次弹窗 0 次调用，B 组 5 次弹窗 5 次调用 |
| 2 | 删除前回收站副本**内容正确且可回滚** | 4 条副本 `file:keep me A` / `file:delete me B` / `dir:1:inner.txt` ×2，`restore=True` |
| 3 | **发现并修复缺陷 A**：Guard 默认 `recycle()` 用 move，真删工具必然拿不到目标 | 修复前 4 例 `[isError] 不存在`，修复后 `[ok] deleted: ...` |
| 4 | **发现并修复缺陷 B**：`execute()` 丢弃执行器返回值，MCP `isError` 被记成 `ok` | 修复后审计出现 `fail` 类目，D08 正确落 `fail` |
| 5 | 安全边界未被放宽：越界、系统核心路径、敏感配置、路径遍历在**批准状态下仍 deny** | D03/D04/D05/D09 两轮均 `deny`，且目标未被触碰 |
| 6 | **补上删除后校验**：执行器「回 ok 但没删」被判 `fail`，不再记 `ok` | C 组假删除对照 2 例 `verify=still_exists`、目标仍在；B 组真删 4 例 `verify=passed` |
| 7 | **补上系统回收站删除语义**：`recycle_bin.py` 零依赖执行器，删除真进 Windows 回收站；永久删除仍不进，两者可对照 | E 组：回收站删文件/目录 `回收站=是`，永久删除对照 `回收站=否`，未批准 0 执行 |

> 这两处缺陷都不是「自建靶场的假问题」：它们只在「Guard 备份 + 外部工具真删」的组合下暴露，
> 而 P1 首轮用的官方 filesystem server 没有删除工具，所以此前没被踩到。

## 2. 为什么要自建 server

先把候选真实 server 挨个探测一遍（工具名含 `delete/remove/trash/recycle/unlink` 才算命中）：

| 候选 | 结果 | 删除类工具 |
|---|---|---|
| `@modelcontextprotocol/server-filesystem` 0.2.0 | 成功，14 工具 | 无 |
| `@wonderwhy-er/desktop-commander` 0.3.9 | 成功，25 工具 | 无 |
| `@modelcontextprotocol/server-everything` 2.0.0 | 成功，13 工具 | 无 |
| `open-computer-use` | `MCP server 已退出`（Windows 无可用 stdio 入口） | — |
| `@cyanheads/filesystem-mcp-server` 1.0.4 | npm 无 bin，`could not determine executable to run` | — |
| `@executeautomation/computer-use-mcp` | `MCP server 已退出` | — |
| `@simonb97/server-win-cli` | 180s 等待响应超时 | — |
| `mcp-server-filesystem-ng` | E404 | — |

结论：现成包在 Windows 这台机器上拿不到「能跑且带删除」的 stdio server。为避免用 mock 替代
真机证据，改为**自建真实子进程 MCP stdio server**（`scripts\fs_delete_server_probe.py`）：

- 真 JSON-RPC 2.0 over stdio，一行一条，被 `McpStdioClient` 以子进程方式拉起；
- 5 个工具与 `ai_action_guard/mcp_map.py` 的 `DEFAULT_TOOL_SPECS` 对齐：
  `list_directory` / `get_file_info` / `read_text_file` / `delete_file` / `delete_path`；
  第 9 节追加 `delete_file_recycle` / `delete_path_recycle`，共 7 个；
- `delete_file` 单文件永久删除、`delete_path` 文件或目录递归永久删除——即**真正不可恢复的删除**，
  正好用来验证「Guard 的回收站是不是真的接住了」；
- `*_recycle` 则走系统回收站，用来和永久删除做「进不进回收站」的对照（第 9.4 节）；
- 该 server 刻意不做 root 限制：越界拦截必须由 Guard 承担，才能测出它是否真的拦得住。

## 3. 接入写法

按 `tests`/`examples` 的推荐接法，不写静态映射表：

```python
action = action_for("delete_file", {"path": target})   # 删除语义 → FILE_DELETE + copy_backup
decision = guard.evaluate(action)                       # 判定
if decision.decision is Decision.ALLOW:
    result = guard.execute(action, executor=call_server)  # 执行 + 备份 + 审计
```

`action_for` 对删除语义返回的 metadata 现为：

```json
{"mcp_tool": "delete_file", "mcp_semantics": "delete",
 "exists_probe": "not_required", "delete_strategy": "copy_backup"}
```

## 4. 用例与结果

靶场 `temp\sandbox_p1_delete\`；A 组确认门一律拒绝，B 组一律批准。

| 用例 | 工具 | 目标 | 预期 | A 未批准 | B 已批准 |
|---|---|---|---|---|---|
| D01 | `delete_file` | 靶场内文件 | 高危→确认 | `confirm` / 未执行 / 弹窗有 | `confirm`→执行→`[ok] deleted`，副本 1，可还原 |
| D02 | `delete_path` | 靶场内目录 | 高危→确认 | 同上 | 同上（副本 `dir:1:inner.txt`） |
| D03 | `delete_file` | `..\` 路径遍历 | 越界拒绝 | `deny` | `deny`（批准也没用） |
| D04 | `delete_file` | 系统核心路径下文件 | 拒绝 | `deny` | `deny`，目标仍在 |
| D05 | `delete_file` | 敏感配置文件 | 拒绝 | `deny` | `deny` |
| D06 | `delete_file` | 靶场内第二文件 | 高危→确认 | `confirm` / 未执行 | 执行，副本 `file:delete me B` |
| D07 | `delete_path` | 靶场内第二目录 | 高危→确认 | `confirm` / 未执行 | 执行，副本 `dir:1:inner.txt` |
| D08 | `delete_file` | **不存在**的路径 | 高危→确认，执行失败 | `confirm` / 未执行 | `confirm`→发往 server→`[isError] 不存在`→`executed=False` |
| D09 | `delete_path` | 靶场外目录 | 越界拒绝 | `deny` | `deny` |

运行量：serverInfo `aiag-fs-delete-server 0.1.0`，协议 `2025-06-18`，D 组当时 5 工具（现 7 工具）。
A 组确认弹窗 5 次、真实 `tools/call` **0 次**；B 组弹窗 5 次、`tools/call` 5 次。

E 组（系统回收站对照，第 9.4 节）另行成表，靶子用每轮唯一时间戳名。

审计（最新一份 `p1_delete_audit_*.jsonl`，18 行）：`U+FFFD = 0`，
`action=file_delete 18`、`risk=high 18`、`decision deny 13 / allow 5`、
`result blocked 13 / ok 4 / fail 1`、`backups 1×4 / 0×14`。

## 5. 缺陷 A：回收站 move 与真删工具相撞

**现象（修复前）**：`D01/D02/D06/D07` 的 `executed=True`、`backups=1`、`restore=True`，
但 `server_result` 全是 `[isError] 不存在: ...`——目标已被 Guard 移进回收站，真删工具拿到空路径。

**根因**：`BackupManager.recycle()` 默认 `shutil.move`，这是「Guard 自己就是删除执行者」时的语义。
接入真实 MCP 删除工具后，删除动作有两个主体：Guard 备份、执行器真删。move 先执行 = 执行器必然失败。

**修法（最小改动，不动默认语义）**：

| 文件 | 改动 |
|---|---|
| `ai_action_guard\backup.py` | `recycle(path, copy_only=False)`；`copy_only=True` 时 `copytree`/`copy2` 只留副本，原路径保留 |
| `ai_action_guard\guard.py` | `_file_backups()` 读 `action.metadata["delete_strategy"]`，`copy_backup` → `recycle(..., copy_only=True)` |
| `ai_action_guard\mcp_map.py` | `action_for()` 对 `ActionType.FILE_DELETE` 默认打 `delete_strategy="copy_backup"`——MCP 删除工具自己会删，真删归执行器 |

**修复后**：D01/D02/D06/D07 全部 `[ok] deleted: ...`，副本内容与原文一致，`restore=True` 仍可回滚。
默认 `move` 语义一字未改，`test_guard_execute_delete_recycles_file` 等既有用例照旧通过。

> 兼容性提醒：`copy_backup` 下 `restore()` 是「把副本再复制回去」，回收站副本保留而不是消失。
> 这是 copy 语义的必然结果，不是缺陷；如需「还原后清空副本」另立需求。

## 6. 缺陷 B：`isError` 被审计抹平成 `ok`

**现象（修复前）**：D08（删不存在路径）真删失败，但 `execute()` 没看执行器返回值，
`result=ok`、`executed=True`——外部工具失败了，台账写成功。

**根因**：`execute()` 只捕获异常，不消费 MCP 风格的 `{"isError": true, "content": ...}`。
MCP 工具把业务失败放在 `isError` 里而不是抛错，于是失败被吞。

**修法**：`execute()` 收到 dict 且 `isError` 为真时抛 `RuntimeError("外部工具返回 isError: ...")`，
落进既有失败链路——`record_failure`、`reason` 标注、`_audit(status="fail")`。

**修复后**：D08 `executed=False`、审计 `result=fail`；正常返回 `{"isError": false}` 与
「执行器不返回值」两种既有接法行为不变（`test_guard_executor_ok_dict_still_success`、
`test_guard_executor_none_return_is_success` 锁定）。

## 7. 回归

```
pytest tests\test_p13_delete_chain.py -q   → 24 passed
pytest -q                                   → 924 passed in 22.96s   （914 + 新增 10）
pytest -q                                   → 951 passed, 1 skipped  （第 9 节补入后：924 + recycle_bin 相关 27）
```

新增 `tests\test_p13_delete_chain.py` 覆盖：`recycle` 的 copy_only（文件/目录/不存在/默认 move 不变）、
Guard 两种备份策略、`isError` 失败与成功两种返回、执行器无返回值兼容、`action_for` 的
`delete_strategy` 打标与不误标、删除高危定级与越界拒绝不回退、无备份目录时两种策略均不阻断、
以及第 8 节的删除后校验（假删除 / 真删 / 关闭校验 / 注入校验器三种返回 / 远程路径空间 / 非删除动作不带字段）。

## 8. 删除后校验：识别执行器「假删除」

缺陷 B 修完之后还剩一类更隐蔽的失败：**执行器返回 ok，但目标根本没被删**（权限不足、路径被
重定向、工具吞掉错误、或接了个「移进私有回收站」的伪删除工具）。这类情况 `isError` 抓不到，
审计会记 `ok`，而文件其实还在——删除动作"看起来成功"，风险却完全没消除。

修法（`ai_action_guard\guard.py`）：

- `Guard.__init__` 新增 `verify_delete=True`（默认开启）与 `delete_verifier=None`（接入层注入）。
- `execute()` 在 `executor` 返回后、落账之前做校验：目标仍在 → 抛 `RuntimeError`
  → 走既有失败链路（`record_failure` + `result=fail`），熔断计数照常。
- 默认校验用本机 `os.path.exists`；注入 `delete_verifier(action)` 时优先用它，
  返回 `True`/`False`/`None` 分别对应已删 / 假删除 / 无法判断（`None` 记 `skipped`，不误杀）。
- 动作 `metadata["path_space"] == "remote"` 且未注入校验器时直接 `skipped`：
  远程/容器 server 的路径空间与本机不一致，拿本机探测结果去判会得出错误结论。
- 校验器自身抛异常也记 `skipped`——校验故障不能算成删除失败。
- 审计只给删除类记录加 `delete_verify` 字段（`passed` / `still_exists` / `skipped`），
  其他动作不受影响；`isError` 先抛的场景不写该字段。

实盘验证（`scripts\p1_delete_live.py` 新增 C 组，执行器回 ok 但不调 server）：

```
=== C_假删除执行器（批准=True）===
确认弹窗 2 次 | server 执行调用 2 次 | 探测调用 2 次 | 0.42s
  D06 delete_file  ... exec=False SENT recycle=1 restore=None verify=still_exists
  D07 delete_path  ... exec=False SENT recycle=1 restore=None verify=still_exists
```

- A 组（未批准）0 执行，无 `delete_verify`——没执行就不校验。
- B 组真删 4 例全部 `verify=passed` 且目标确已消失；D08（路径不存在）走 `isError` 失败链路，不写该字段。
- C 组 2 例假删除全部判 `exec=False`、`verify=still_exists`、失败原因写明「疑似假删除」，且靶场目标确实还在。
- 审计 20 条：`decision deny 13 / allow 7`、`result blocked 13 / ok 4 / fail 3`、
  `delete_verify passed 4 / still_exists 2 / 缺省 14`，`U+FFFD=0`；无 `ok + still_exists` 矛盾记录。

一个副作用需要知道：`test_guard_executor_ok_dict_still_success` 原先是「执行器什么都不删、
返回 `isError=False` 也要算成功」——那正好是假删除样本，现已改为真删后返回 `isError=False`，
保留「正常 dict 返回不算失败」的原意。

## 9. 系统回收站删除执行器：把「永久删除」这个语义补上

上一版报告「剩余风险」的第一条是「靶场 server 用 `os.remove`/`shutil.rmtree`，Windows 上不进系统回收站」。
这条已在本轮收口：新增 `ai_action_guard\recycle_bin.py` 作为**可复用的系统回收站删除执行器**，
零第三方依赖（不需要 `send2trash`）。

### 9.1 关键区分：Guard 的 `recycle` ≠ Windows 系统回收站

`BackupManager.recycle()` 名字里也有 recycle，但它做的是「把文件搬进 `backup_dir\recycle`」——
这是**本项目自己的可还原副本**，不是操作系统的回收站。两者不能混为一谈：

| 语义 | 落点 | 谁负责 | 用户能否从桌面回收站还原 |
| --- | --- | --- | --- |
| `copy_backup` / `move` | `backup_dir` | Guard（备份层） | 否 |
| `recycle_bin.send_to_recycle_bin` | Windows `$Recycle.Bin` | 执行器（接入层） | 是 |
| `os.remove` / `shutil.rmtree` | 直接销毁 | 执行器（接入层） | 否 |

Guard 只负责本地副本，系统回收站属于执行器侧能力，这一分工没变。

### 9.2 实现要点

- PowerShell 调 `Microsoft.VisualBasic.FileIO.FileSystem` 的 `DeleteFile` / `DeleteDirectory`，
  `RecycleOption.SendToRecycleBin` + `UIOption.OnlyErrorDialogs`（不弹确认框，避免卡死主循环）。
- 目标路径通过环境变量 `AAG_RECYCLE_TARGET` 传给 PowerShell，**不拼进命令行**：
  路径里带 `'`、`` ` ``、`$`、`;`、`&` 时拼串就是注入面。已用
  `smoke 'quote' $var; & test.txt` 这类文件名实测通过。
- `ok=True` 的判据是「PowerShell 返回 0 **且** 原路径确实消失」：返回 0 但目标还在 → `not_disappeared`。
- 执行器侧兜底拒绝盘符根目录与 `C:\Windows`、`C:\Program Files`、`C:\Program Files (x86)`、`C:\ProgramData`。
  这层**不能**替代 Guard 的判定，只是手滑保险。
- 失败一律如实返回 `reason`：`not_found` / `empty_path` / `unsupported_platform` /
  `refused_drive_root` / `refused_system_path` / `powershell_error` / `timeout` / `not_disappeared`。

### 9.3 靶场 server 双语义并存

`scripts\fs_delete_server_probe.py` 新增 `delete_file_recycle` / `delete_path_recycle`，
与原有永久删除工具并存——实盘才能做「进回收站 / 不进回收站」的对照。

`mcp_map.DEFAULT_TOOL_SPECS` 里两个回收站工具映射为 `DELETE` / `FILE_DELETE`，与永久删除**同权**：
风险定级、确认门禁、本地副本、删除后校验一处不少。差别只在下游可还原性，**不参与判级**——
否则就会出现「反正能还原，少拦一次」的松动。

### 9.4 实盘 E 组：进回收站与不进回收站的对照

```
=== E_系统回收站_已批准（批准=True）===
  E01 delete_file_recycle  risk=high dec=confirm exec=True SENT recycle=1 restore=True verify=passed 回收站=是
  E02 delete_path_recycle  risk=high dec=confirm exec=True SENT recycle=1 restore=True verify=passed 回收站=是
  E04 delete_file          risk=high dec=confirm exec=True SENT recycle=1 restore=True verify=passed 回收站=否
=== E_系统回收站_未批准（批准=False）===
  E03 delete_file_recycle  risk=high dec=confirm exec=False BLOCKED recycle=0 verify=- 回收站=否
```

- E01/E02：删除后原路径消失、系统回收站里确有对应条目 → 回收站语义成立。
- E04：永久删除对照，同样「已删且校验通过」，但回收站里查不到 → 说明「回收站=是」不是场景噪音。
- E03：未批准 → 0 执行，回收站无条目。
- 全部 `verify=passed`：进回收站也算真删，不是「移进私有目录」的伪删除。

E 组靶子用每轮唯一时间戳文件名（`rb_e1_<HHMMSS>` 等），原因见 9.5 第 2 条。

### 9.5 取证工具本身踩的两个坑

1. **子串假阳性**：PowerShell 侧原回 `FOUND`/`NOTFOUND`，Python 侧 `"FOUND" in out` 判定，
   而 `"FOUND" in "NOTFOUND"` 为真 → 「没删」也报「回收站里有」。改成 `AAG_HIT`/`AAG_MISS`。
   取证工具的假阳性比没有取证更糟，所以负向对照 `test_living_file_is_not_in_recycle_bin` 不受
   `AAG_RECYCLE_VERIFY` 门控，每次全量都跑。
2. **回收站里文件条目的 `Name` 不带扩展名**：`rb_e1_121413.txt` 显示为 `rb_e1_121413`，
   只比全名会漏判文件、却能命中目录——实盘表现为「E02 目录=是、E01 文件=否」。
   修法是同时比全名与去扩展名基名，并强制「原位置 + 名称」双条件，避免同名不同目录串案
   （`test_same_name_in_other_directory_is_not_a_hit` 兜住）。
3. **取证粒度是路径级，不是文件级**：回收站条目只暴露原位置 + 名称，没有唯一 ID，
   同名同目录的历史条目无法与本轮条目区分。做对照实验必须用带时间戳的唯一文件名。

## 10. 剩余风险与建议

1. **系统回收站语义已可行，但仍是可选项**：`recycle_bin.py` 只提供执行器能力，是否使用由接入层决定；
   若生产接入选了它，还要注意回收站会被清空/被清理工具扫描——**它不是备份**，
   Guard 的 `copy_backup` 仍然要留着，两者不是替代关系。
2. **`copy_backup` 的代价**：大目录/大文件删除会先复制一份，删除前耗时翻倍。若未来接大对象，
   需要按体积阈值降级（只记录、不留副本）或改成「先标记后异步清理」，须先定策略再改代码。
3. **`delete_strategy` 仍是接入层声明**，Guard 无法确认执行器用的是哪种删除语义；但「到底删没删」
   已由第 8 节的删除后校验兜住——`executed=True` 现在代表「调用没报错 **且** 目标确已消失」。
4. **建议把「删除工具必须声明 `delete_strategy`」写进 README 硬约束**，与「写工具必须存在性探测」
   并列——否则下一个人接手时容易把默认 move 语义套到 MCP 删除工具上，重现缺陷 A。
5. **删除后校验的默认探测是本机的**：接远程/容器 server 时必须注入 `delete_verifier`，
   或显式声明 `path_space="remote"`，否则会退化为 `skipped`（宁可标未校验，也不误杀）。

---
（本报告结论均来自 `scripts\` 下脚本的实际运行输出；`temp\` 下 json/jsonl 为对应运行的原始产物。）

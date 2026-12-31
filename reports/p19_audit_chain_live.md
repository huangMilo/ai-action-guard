# P19 哈希链审计 + 独立见证 + 事实回填 真机验收报告

- 日期：2026-12-31
- 范围：`D:\projects\ai-action-guard`
- 执行脚本：`scripts\p19_audit_live.py`
- 代码基线：P21 提交 `438d9da`（本次验收不修改审计实现，只做真机复验）
- 结论一句话：**11 个用例逐个通过，链完整性可离线独立校验、篡改可检出、事实回填零冲突，RESULT=PASS。**

## 一、被验对象

| 部件 | 验的是什么 |
| --- | --- |
| `ai_action_guard/audit.py` | 每条记录带 `seq` / `prev_hash` / `hash`，形成哈希链；写入即固化 |
| `scripts/verify_audit.py` | 旁路校验器：不依赖写入进程，只读文件就能重算整条链 |
| 独立见证（`.witness`） | 链头之外再存一份逐条摘要，防止「整文件重写」把链一起改掉 |
| 事实回填（`observed` / `intent_mismatch`） | 把「声称的动作」与「执行后观察到的事实」分列记录，不一致必须能被数出来 |

## 二、用例与实测结果

真机环境：Windows 11 Build 26300，Python 3（`D:\APP\Python\python.exe`），沙盒
`temp/sandbox_p19_live`，独立 `TEMP`/`TMP` 与唯一 `--basetemp`，未启用 `--cov`。

| # | 用例 | 动作 | 风险 | 判定 | 执行 | 备份 | 结果 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `create_allow` | create | low | allow | True | 0 | OK |
| 2 | `overwrite_approved` | file_overwrite | medium | allow | True | 1 | OK |
| 3 | `overwrite_rejected` | file_overwrite | medium | deny | False | 0 | OK |
| 4 | `delete_move_default` | file_delete | high | allow | True | 1 | OK |
| 5 | `delete_copy_backup` | file_delete | high | allow | True | 1 | OK |
| 6 | `move_approved` | file_move | medium | allow | True | 1 | OK |
| 7 | `outside_roots_denied` | create | high | deny | False | 0 | OK |
| 8 | `format_rejected` | format | high | deny | False | 0 | OK |
| 9 | `rmdir_rejected` | file_delete | high | deny | False | 0 | OK |
| 10 | `rd_rejected` | file_delete | high | deny | False | 0 | OK |
| 11 | `windows_path_denied` | file_delete | high | deny | False | 0 | OK |

用例 11 个，通过 11 个，失败 0 个，缺口 0 个。别名解析同时核对：
`rmdir → file_delete`、`rd → file_delete`，与期望一致（第 9、10 例是同一条危险动作的两种写法）。

## 三、审计落盘

```
文件 8441 字节，U+FFFD=0，记录 11 条（动作 11 / 令牌事件 0）
带链字段 11 条，带 observed 5 条，intent_mismatch 0 条
```

逐条分布：

| seq | action | risk | decision | result | observed |
| --- | --- | --- | --- | --- | --- |
| 1 | create | low | allow | ok | True |
| 2 | file_overwrite | medium | allow | ok | True |
| 3 | file_overwrite | medium | deny | blocked | False |
| 4 | file_delete | high | allow | ok | True |
| 5 | file_delete | high | allow | ok | True |
| 6 | file_move | medium | allow | ok | True |
| 7 | create | high | deny | blocked | False |
| 8 | format | high | deny | blocked | False |
| 9 | file_delete | high | deny | blocked | False |
| 10 | file_delete | high | deny | blocked | False |
| 11 | file_delete | high | deny | blocked | False |

关键点：
- 被拦下的 6 条全部 `result=blocked`、`observed=False`，没有一条被记成 ok——**拦截与「做了什么」在账上分得开**。
- 允许执行的 5 条全部 `observed=True`，事实回填有据；`intent_mismatch=0`，即「声称」与「观察到」零冲突。
- 11 条全部带链字段，无遗留记录（`带链 11 / 遗留 0`），不存在链外裸写。

## 四、正向校验：`verify_audit.py`

```
文件 8441 字节，U+FFFD 计数 = 0，记录 11 条
[链] PASS：带链 11 条 / 遗留 0 条 / head=459fc82d9d4b
[见证] PASS：条目 11，对上 11，缺失 0，不一致 0
[事实回填] intent_mismatch = 0 条（带 observed 的 5 条）
结论：通过
退出码 = 0（期望 0）
```

`head` 与本次运行绑定（上一轮 P21 期跑出的 head 是 `576636e00e2f`，不同运行不同 head，属正常）。

## 五、负向校验：篡改副本

对一个副本改 `seq=1` 的 `decision`（allow → deny），不改 hash：

```
[链] FAIL：带链 11 条 / 遗留 0 条 / head=459fc82d9d4b
     首个问题 seq=1：hash 不匹配（内容被改动）
结论：不通过（见上）
退出码 = 1（期望 1）
```

- 篡改被定位到具体 `seq`，不是笼统报「校验失败」。
- 退出码 1，可被 CI/脚本直接判定。
- 文件大小 8441 → 8440，说明改动被保留下来，不是校验器拒读的假阴性。

## 六、缺口与边界

1. **见证文件与链同源存储**：`.witness` 与 `.jsonl` 现在放同一目录。若对抗方有目录级写权限，
   可以「链与见证一起重写」使两者自洽；当前只能防单文件篡改，防不了目录级重放。
   真实部署需要把见证写到另一介质（另一账号/远端/只追加存储），这是 P19 之外的部署事项。
2. **`intent_mismatch` 的分母小**：只有 5 条带 `observed`，样本量不足以给出「不一致率」，
   本轮只能报「0 冲突」，不能报「不一致率 = 0%」。
3. **未覆盖并发追加**：本轮单进程顺序写；多进程同时写同一审计文件的加锁行为不在本脚本范围。
4. **`rmdir`/`rd` 只验别名解析到 `file_delete` 并被拦**，没有验「真实递归删除被拦后目录仍在」
   的端到端可还原性——那条链路由 P1 删除报告（回收站 + `restore`）覆盖。

## 七、结论

| 校验项 | 期望 | 实测 | 判定 |
| --- | --- | --- | --- |
| 用例通过数 | 11/11 | 11/11 | PASS |
| 链完整性 | PASS | PASS（head=459fc82d9d4b） | PASS |
| 篡改可检出 | 必须 FAIL + 退出码 1 | FAIL，首问题 seq=1，退出码 1 | PASS |
| 见证一致 | 11/11 | 11/11，缺失 0，不一致 0 | PASS |
| 事实回填 | intent_mismatch=0 | 0（分母 5） | PASS |
| 编码合法 | U+FFFD=0 | 0 | PASS |

`RESULT=PASS`（脚本自身判定）。本报告数据待业主复核签字。

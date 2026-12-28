---
AIGC:
    Label: "1"
    ContentProducer: 001191440300708461136T1XGW3
    ProduceID: 33099818a1c1624fb34e067184b99914_9723565702c911f29b6352540072b1e8
    ReservedCode1: lHpFGfexOIt2/qQ9ouVg7btL0EoOZz7SB5Wp67fCd/CaMtP/M0ve/GT7mby7mcia/ubx6tkCwU0m7lZfljnSwKTLhy9GTusSSXVxTcL8gaYaU1dksMhh7UofzMigxNvPZ33Li7Mbmx/6RHqKcX1YYJSvQXGJ01suvTbBns9N4rHgKKFZZKX+taRtGnY=
    ContentPropagator: 001191440300708461136T1XGW3
    PropagateID: 33099818a1c1624fb34e067184b99914_9723565702c911f29b6352540072b1e8
    ReservedCode2: lHpFGfexOIt2/qQ9ouVg7btL0EoOZz7SB5Wp67fCd/CaMtP/M0ve/GT7mby7mcia/ubx6tkCwU0m7lZfljnSwKTLhy9GTusSSXVxTcL8gaYaU1dksMhh7UofzMigxNvPZ33Li7Mbmx/6RHqKcX1YYJSvQXGJ01suvTbBns9N4rHgKKFZZKX+taRtGnY=
---

# P2 多步 plan 真机联调报告

日期：2026-12-28
范围：真实 UI-TARS-1.5-7B（llama.cpp）+ 受控 UIA 执行器 `run_plan`
生产代码改动：无（本项仅联调与取样）

## 1. 结论摘要

| 结论 | 证据 |
| --- | --- |
| 一次性多步 plan **在当前 7B + 现有 SYSTEM_PROMPT 下不成立** | 3/3 样本模型只输出 1 步，`steps_total=1`，run_plan 原生多步路径退化为单步执行 |
| 多步任务必须走**外层闭环重规划**（每步一次决策） | 闭环模式 2/3/4 步各 2 次试验，全部按序完成，零目标漂移 |
| 5 步链开始失效 | 唯一 5 步样本第 4 步模型输出 `clarify`（no_target），链在完成 3 步后终止 |
| 每步真机成本约 7.0s | 12 个闭环样本步均值 7.01s（5.61~10.61s） |
| 决策成本远低于 P12 记录 | 26 次决策均值 2.85s、中位 1.98s、P90 4.75s、极值 6.28s（P12 曾 20~28s，见 §5 根因） |
| 快照成本与预算常量一致，但每步另有约 4.2s 非决策开销 | force 快照实测 0.83s（`MEASURED_SNAPSHOT_COST=0.9` 合理）；每步 7.01s − 决策 2.85s ≈ 4.16s 落在定位/执行 |
| 中危动作在无人值守下必然失败 | 输入框 `setvalue`/`invoke` 判中危 → 需人工确认 → 超时按默认拒绝，整条 plan 终止 |

## 2. 试验设计

靶场：PowerShell WinForms 应用「P2靶场」，5 个可交互元素（输入框 / 确定 / 重置 / 计数按钮 / 结果标签），窗口标题实时承载「输入=… | 结果=…」，用于状态核验。
动作全部使用低危 click，避免风险门禁干扰机制验证。

两种控制模式：

- **一次性多步（oneshot）**：问模型一次，取返回的 `steps`，交 `run_plan` 顺序执行。
- **闭环重规划（chain）**：每步问一次，prompt 为「总任务 + 已执行动作 JSON + 请给出下一个尚未执行的动作」，动作执行后再问下一步；上一步 op+target 完全相同即判为漂移并终止。

## 3. 实测数据

### 3.1 一次性多步

| 样本 | 任务步数 | 模型产出步数 | run_plan 结果 | 总耗时 |
| --- | --- | --- | --- | --- |
| B1 | 2 | 1 | executed（仅完成第 1 步） | 5.19s |
| B2 | 3 | 1 | executed（仅完成第 1 步） | 8.00s |
| B3 | 4 | 1 | executed（仅完成第 1 步） | 5.08s |

模型输出示例：`{"op":"click","target":8,"reason":"无计数按钮"}`，`reason` 字段与任务无关，`parse_plan` 走「无 steps 字段 → 视为单步」分支。

### 3.2 闭环重规划

| 样本 | 任务步数 | 执行成功步 | 目标序列 | 总耗时 |
| --- | --- | --- | --- | --- |
| A1 | 2 | 2 | 计数 → 确定 | 12.98s |
| A1r | 2 | 2 | 计数 → 确定 | 12.41s |
| A2 | 3 | 3 | 确定 → 计数 → 确定 | 23.98s |
| A2r | 3 | 3 | 确定 → 计数 → 确定 | 22.41s |
| A3 | 4 | 4 | 计数 → 确定 → 计数 → 确定 | 31.76s |
| A3r | 4 | 4 | 计数 → 确定 → 计数 → 确定 | 28.66s |
| C5 | 5 | 3 | 计数 → 确定 → 计数 → clarify 终止 | 28.19s |

- 任务级成功率：2 步 2/2、3 步 2/2、4 步 2/2、5 步 0/1，合计 8/9。
- 步级成功率：26/27 步被放行并执行，唯一失败步是 C5 第 4 步的 `clarify`（护栏按设计降级，不是错点）。
- 目标漂移：0 次。首版脚手架曾把「已完成：X「名」」写进任务文本，模型出现复读上一动作的漂移（3 个样本全部漂移）；改为紧凑 JSON 已完成列表并要求「不要重复已执行动作」后漂移归零。**这属于 prompt 构造问题，不是决定器缺陷**，但提示：外层的"已完成动作"表述方式会直接改变模型行为。

### 3.3 耗时分解

| 项 | 实测 | 说明 |
| --- | --- | --- |
| 单次决策 | 均值 2.85s / 中位 1.98s / P90 4.75s / 极值 6.28s | 26 次真机调用（prompt 约 260~330 token，生成 26~77 token） |
| force 快照 | 0.83s（6 次，0.78~0.89） | 与 `MEASURED_SNAPSHOT_COST=0.9` 吻合；命中缓存时 0.0s |
| 每步总耗时 | 均值 7.01s（5.61~10.61） | 决策 2.85s + 定位/执行约 4.16s |
| 链总耗时 | 2 步约 12.7s、3 步约 23.2s、4 步约 30.2s | 与 step 累加一致 |

服务端计时（llama.cpp `print_timing`）：prompt eval 470~610 tok/s，生成 16~17 tok/s，单次 total 1.9~4.9s。

## 4. TTL 与 remap 兜底

`TtlPolicy` 默认 TTL 8s，单步决策最长 6.28s，首步快照在决策结束时仍在有效期内。链条第 2 步起按名称重新定位（不用旧编号），7 个链 26 步零漂移说明 `_refresh_ref` / 名称重定位链路有效，未观察到因快照老化导致的错点。

## 5. 首轮 120s 超时的根因（已修正）

首次按 `-ngl 99 -c 8192`（默认 `-np 4`）启动，日志出现：

```
E common_fit_params: failed to fit params to free device memory: n_gpu_layers already set by user to 99, abort
E srv send_error: request (6342 tokens) exceeds the available context size (4096 tokens)
```

后果是参数拟合放弃、GPU 层未按预期 offload，首帧决策跑到 120s 客户端超时，服务端侧任务被 cancel。改用项目内 `E:\AI\llama-cpp\run_server.bat` 的已验证参数后恢复：

```
-ngl 24 -c 4096 -np 1 -t 8 --image-min-tokens 1024 --host 127.0.0.1 --port 18080 --alias ui-tars-1.5-7b
```

加载 24s，文本首字 0.5s，决策 1.5~6.3s。**结论：`-ngl 99` 与 `-np 4` 组合在 8GB 显存上不可用，启动参数应固定为本组值。**

## 6. 对第 3 项（决策耗时对策）的输入

按「收益/成本」排序：

1. **每步只枚举一次**：`run_plan` 内 `_locate_step` / `_refresh_ref` / 执行前的枚举重复触发同一次 UI 枚举，每步另有约 4.2s 非决策开销，其中快照仅 0.83s，剩余来自重复定位。复用同一次枚举预期每步省 1.5~2s，是当前最大单项收益。
2. **TTL 按实测放宽**：决策 P90 4.75s，8s TTL 在两步累计后即失效，全靠名称重定位兜底；放宽到 12s 可减少重定位次数，但要保留名称重定位作为唯一正确路径（编号绝不复用）。
3. **prompt 压缩收益有限**：元素表 8 项、prompt 约 300 token，已处于低位，不建议作为优先项。
4. **决策缓存收益低**：每步任务文本变化，命中率低，不建议做。
5. **并行不可行**：链式依赖，无并行空间。

另外两条必须先定的前置事项：

- 中危动作（`setvalue` / 输入框 `invoke`）在无人值守场景必然被拒，若要测含输入的链，需明确「确认门禁由谁批」，不能靠放宽判级绕过。
- 一次性多步既然不成立，`MAX_PLAN_STEPS=5` 的语义应改为「单次 plan 允许的最大步数」，实际多步由外层闭环承担；`plan_step_budget` 的链式估算只对闭环模式有意义。

## 7. 复现

脚本（工作副本）：

- `temp/p2_live2.py`：闭环 / 一次性两种模式，phase = smoke | a | b | c | img
- `temp/p2_snap.py`：快照成本实测
- `temp/range_app.ps1`：WinForms 靶场（UTF-8 BOM + CRLF，中文字符串必须 BOM，否则 PowerShell 解析失败）

启动靶场后写 `temp/range_class.txt`（窗口类名），bridge 以 `extra_windows=[类名]` 限定枚举范围，避免扫描整桌面。

## 8. 遗留与清理

- 本轮联调结束后已停止 `llama-server`（释放约 5.3GB 显存与 18080 端口）并关闭靶场窗口。
- 生产代码零改动；本项目 `tests/` 基线不受影响。
*（内容由AI生成，仅供参考）*

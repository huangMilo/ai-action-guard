---
AIGC:
    Label: "1"
    ContentProducer: 001191440300708461136T1XGW3
    ProduceID: 33099818a1c1624fb34e067184b99914_55a9afa502cd11f29b6352540072b1e8
    ReservedCode1: Ecvt69cRAPLUAfTQIOJpoXI3pJow+thVD+pdT56eLbA+aAVE/Rs1sc4jR0k0jFDwpQPmbCdGMNNUNxfVEniscu+JSgoYpgP/QHlr/OTr9WLfm0hDQiL/E0AboRAQnH/LesPUY3FmdO6g7vTkaSOOw57Sl+SsMiWa7CWHIe1g1z4Pcln1Lh0Ilw4e2AI=
    ContentPropagator: 001191440300708461136T1XGW3
    PropagateID: 33099818a1c1624fb34e067184b99914_55a9afa502cd11f29b6352540072b1e8
    ReservedCode2: Ecvt69cRAPLUAfTQIOJpoXI3pJow+thVD+pdT56eLbA+aAVE/Rs1sc4jR0k0jFDwpQPmbCdGMNNUNxfVEniscu+JSgoYpgP/QHlr/OTr9WLfm0hDQiL/E0AboRAQnH/LesPUY3FmdO6g7vTkaSOOw57Sl+SsMiWa7CWHIe1g1z4Pcln1Lh0Ilw4e2AI=
---

# P1 每步枚举优化 + P2 中危会话白名单：实施与验收

日期：2026-12-28
范围：`D:\projects\ai-action-guard`（未打开 UE，未改 `D:\UE` 下项目文件）
结论：两项均已落地，生产代码改动全部有单测覆盖，全量回归 **872 passed**，覆盖率 99%（2434 语句 / 6 未覆盖，与优化前基线未覆盖数一致）。

---

## 一、第 1 项「每步只枚举一次 UI」

### 1.1 先纠正原判断

`reports\p2_multi_step_live.md` 原先推定「每步重复枚举元素」是最大浪费。基线打点推翻了这一点：

- `enum_n_per_step` = `[1,1,1,1]`，每步元素枚举确实只有 1 次，`enum_t_mean` ≈ 0.786s 无法再合并；
- 真正的大头是 `execute()` 执行前后各调一次 UIA 口径的 `root.GetChildren()` 取窗口标题集合（用于 `new_windows` 差集），两次合计 **约 1.48s/步**。

即：浪费不在「枚举元素多次」，而在「用 UIA 枚举窗口两次」。

### 1.2 改法

`examples\uia_executor.py`：

- 新增 `enum_window_titles()`：用 Win32 `EnumWindows` 直接取可见顶层窗口标题，零 UIA 往返。
- 过滤口径固定为 `IsWindowVisible` + 标题非空；`execute()` 内前后两次调用同口径，`new_windows = after - before` 的差集语义不变，稳定多余窗口不影响判断。
- `_windows()` 优先走轻量路径，返回 `None` 时才回退原 `_windows_uia()`，并在 `info` 里标 `windows_source="uia-fallback"`，口径切换可审计。
- 原 UIA 实现保留为 `_windows_uia()`，不回退不可见。

### 1.3 实测（4 轮单步 click「计数按钮」闭环）

| 指标 | 优化前 | 优化后 |
|---|---|---|
| wall_mean | 6.122s | **4.653s** |
| win_t_mean（窗口枚举开销） | 1.480s | **0.002s** |
| enum_n_per_step | [1,1,1,1] | [1,1,1,1] |
| enum_t_mean | 0.786s | 0.796s |
| exec_t_mean | 2.486s | 1.006s |

每步省约 **1.47s**；按 4 步链估算省 6s 量级。

对比依据：`ctypes` `EnumWindows` 均值 ≈ 0.0009s，UIA 均值 ≈ 0.6949s，**约 750 倍**。

### 1.4 测试

新增 `tests\test_p1_win_enum.py`（17 项）：`enum_window_titles` 三态（list / 空 list / None）、`_windows` 回退与空列表不回退、`execute` 差集与 fallback 标记、`post_action_wait` 0 与正值、默认常量与负值收敛。

---

## 二、第 2 项「无人值守场景下中危动作：一次批准、本会话有效」

### 2.1 语义边界（重要）

这条白名单被刻意做成**很窄**：

| 维度 | 规则 |
|---|---|
| 开关 | `auto_allow_medium`，**默认关闭**。关闭时行为与原来完全一致：中危每次都要确认 |
| 适用风险 | 仅 `MEDIUM`。`HIGH` 永不自动登记 |
| 身份粒度 | 元素身份键，不是「这个应用」「这个窗口」这种粗粒度 |
| 有效期 | 进程内会话，重启即失效 |
| 条数上限 | `max_session_approvals`，默认 50 |

### 2.2 身份键 `action_identity()`

- GUI 动作：`gui:{pid}:{control_type}:{op}:{ui_name}`
  例：`gui:37968:Edit:setvalue:输入框`
- 刻意排除字段：`ui_runtime_id`、`ui_rect`、任务文本 —— 这些会随重规划/界面重绘变化，纳入就会导致「批准过的动作下次认不出来」。
- 刻意保留 `pid`：避免同一个控件身份跨应用复用。
- 非 GUI 动作：单路径用路径本身；多路径用条数 + 摘要；再退化到 `command` / `target`；都无法稳定识别则返回空串 → **不登记**。

### 2.3 三个来源的隔离

`SessionAllowlist` 内部结构由 `bucket -> set` 改为 `bucket -> {value: origin}`，区分来源：

- `manual`：显式配置（含人工写死的高危规则）
- `approved`：一次人工批准后自动登记

`Guard.evaluate` 按风险选择可接受来源：`HIGH` 只认 `manual`。因此**一次中危批准不可能变成高危通行证**。

### 2.4 豁免清单（批准一次也不进白名单）

命中任一条即拒绝登记，`result.reason` 会写明原因：

1. 需二次确认的动作（`strict` / `require_second_confirm`，如命中敏感区域）
2. 通配 / 批量目标（`wildcard_count > 0`）
3. 含外发、落地、编码特征的命令（`exfil` / `drop_file` / `obfuscated` / `decoded_command`）
4. 身份键为空（无法稳定识别的动作）

登记结果文案分四种：已登记 / 已有该项 / 已达上限 / 缺少稳定身份，均可审计。

### 2.5 接线

`UiaBridge.__init__` 新增 `auto_allow_medium=False`、`max_session_approvals=50`，透传给 `UiaGuard`。调用方在无人值守长链路上显式传 `auto_allow_medium=True` 即可，默认路径不受影响。

### 2.6 真机验证（真实 UIA 靶场，不接模型）

脚本 `temp\p2_allow_live.py`，数据 `temp\p2_allow_live.json`。靶场 `P2靶场`，输入框 `#7 Edit「输入框」`，连续两次 `setvalue`。

**开启（auto_allow_medium=ON）**

| 步骤 | 结果 |
|---|---|
| 第 1 次 setvalue | `medium` / `confirm` → 批准 → `已登记本会话白名单（gui:37968:Edit:setvalue:输入框），同类动作后续免确认` |
| 第 2 次 setvalue | `medium` / **`allow`** →「命中会话白名单（本会话已批准的同类动作: gui:37968:Edit:setvalue:输入框）」 |
| 确认回调调用次数 | **1** |
| 白名单条数 | 1 |

**对照（auto_allow_medium=OFF）**

| 步骤 | 结果 |
|---|---|
| 第 1 次 setvalue | `medium` / `confirm` → 批准（reason 无登记说明） |
| 第 2 次 setvalue | `medium` / **`confirm`** |
| 确认回调调用次数 | **2** |
| 白名单条数 | 0 |

结论：开关语义与设计一致，批准一次后同类动作真的不再弹确认，关闭时行为不变。

### 2.7 测试

新增 `tests\test_p2_session_approval.py`（50 项），覆盖：

- `action_identity`：字段组成、volatile 字段不参与、任务文本不参与、单/多路径、`command` / `target` 退化、全空返回空串
- `SessionAllowlist`：来源过滤、`manual` 不被降级、去重、上限、`snapshot` 返回副本、`matches_action`
- Guard 集成：开关默认关闭、批准后登记并放行、按 `pid` / `op` / 元素名三重隔离、拒绝不登记、低危不登记
- HIGH 隔离：`approved` 永不放行 `HIGH`，`manual` 可以
- 豁免清单：二次确认 / 通配 / 外发编码 / 无身份四种均拒绝登记，含判定优先级
- 上限与重复登记文案
- `UiaBridge` 透传与端到端登记
- 既有语义未回归：`risk` 规则、急停优先于白名单、GUI 低/中危门禁

---

## 三、改动清单

| 文件 | 性质 |
|---|---|
| `examples\uia_executor.py` | 第 1 项：`enum_window_titles` / `_windows` 快路径 / `post_action_wait`；第 2 项：`auto_allow_medium` 透传 |
| `ai_action_guard\confirm.py` | 来源标记 `ORIGIN_MANUAL` / `ORIGIN_APPROVED` / `HIGH_ORIGINS`，`remember` / `approved_count` / `snapshot` |
| `ai_action_guard\guard.py` | `action_identity`、`auto_allow_medium`、`_session_approval_blocker`、`_register_session_approval`、`evaluate` 来源过滤 |
| `tests\test_p1_win_enum.py` | 新增 17 项 |
| `tests\test_p2_session_approval.py` | 新增 50 项 |

## 四、回归基线

- 全量：`872 passed`（优化前 804 → 第 1 项后 821 → 第 2 项后 872）
- 覆盖率：99%（2434 语句 / 6 未覆盖），`guard.py`、`confirm.py` 均 100%
- 未覆盖的 6 行均为既有历史遗留（`backends\mcp_stdio.py` 3 行、`uia.py` 3 行），非本次改动引入

## 五、遗留与提醒

1. 白名单是**进程内会话级**，不落盘。这是有意为之：跨会话复用等于把一次批准变成长期通行证。
2. 无人值守要用这条能力，必须在调用侧显式传 `auto_allow_medium=True`；默认路径仍要求每次确认。
3. 元素名漂移会导致身份键变化、需重新批准一次。这是安全侧的预期行为，不是缺陷。
4. 靶场与 `llama-server` 均已在验证结束后关闭。
*（内容由AI生成，仅供参考）*

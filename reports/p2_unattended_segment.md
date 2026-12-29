# P2 无人值守任务切分（run_segments）验证报告

- 日期：2026-12-29
- 范围：`D:\projects\ai-action-guard`
- 基线：`main`，P2 之前 HEAD `7d0663a`，全量 951 passed / 1 skipped
- 结论一句话：**编排层与护栏在真机上成立（脚本三段 6/6 done）；瓶颈仍是 UI-TARS-1.5-7B 的单步决策质量，自动切段只能消除「人工切步」，不能把 7B 变成会做长任务的模型。**

## 一、要解决的问题

`run_plan` 一次要模型给出完整步骤序列。7B 在 4 步后长程注意力衰减，开始复读上一步动作，
此前长链真机验证（`reports/p2_unattended_longchain_live.md`）只能做到 **3/6**，且必须由外层
人工循环、每次只喂 1 步。于是长任务被卡在「半自动」——护栏有了，但没人切段就跑不动。

P2 把切段交给机制：每轮只向决策器要一段（≤4 步）或 `{"done": true}`，段末强制重建元素树，
把已执行动作作为事实回灌，模型的规划跨度被钉在它能稳定完成的区间里。

## 二、实现

### 2.1 新增纯逻辑层 `ai_action_guard/plan_segment.py`

| 部件 | 作用 |
| --- | --- |
| `parse_segment(obj)` | 段契约只有两条：`{"steps":[1~4 步]}` 或 `{"done": true}`。done 与 steps 并存、空 steps 未 done、超 4 步、非对象一律判不合规并给出原因，**绝不静默截断执行一半** |
| `done_verdict` | 拒绝「全程零动作就宣布完成」；做过动作后某段只声明 done 视为正常收尾 |
| `action_signature` / `segment_signature` | 把每步归一成 `(op, 目标类型, 目标, 值)`；区分 `idx` 与 `name`，因为编号跨段不稳定而名称可跨段比较 |
| `is_no_progress` / `repeats_recent` | 整段签名相同 → 上一段白跑；本段首步复读紧邻上一步 → 原地打转。编号型目标不参与比较，避免误杀「同编号不同控件」的正常任务 |
| `segment_budget` / `should_stop` | 6 段 / 12 步双上限，先判步数再判段数 |
| `segment_prompt` / `render_progress` | 把已执行动作压成紧凑清单回灌下一轮。**只陈述事实，不写「禁止重复」这类提示词约束**——防打转靠机制，不靠求模型自觉 |

### 2.2 接入 `examples/uia_executor.py`

- 抽出 `_exec_step()` 与 `_trace_risk()`，`run_plan` 与 `run_segments` 共享完全一致的
  定位 → 刷新/校验 → `build_action` → `Guard.execute` 语义，不存在第二条执行路径。
- 新增 `run_segments()`：每轮 `segment_prompt` → decider → `parse_segment` → 前置三项检查
  （总步数预算、整段复读、首步复读）→ 段内逐步 `_exec_step` → 段末 `table(force=True)`。
- 段首步允许编号定位（快照刚取），段内第 2 步起真执行模式仍禁用编号。
- 会让总步数超预算的段**整段不执行**，不截断——截断会破坏模型给出的段语义。
- 结果字段与 `run_plan` 同构，另加 `mode="segment"`、`stop`、`segments_done`、
  `failed_segment`、`segment_raws`、`progress`。

### 2.3 段边界即权限边界

每步仍独立 `Guard.execute()`，跨段不累积授权、不复用上一段结论；会话白名单按动作身份键
`gui:{pid}:{type}:{op}:{name}` 生效，与段号无关。段间强制重建快照，不允许拿上一段的快照继续点。

## 三、离线证据

| 测试 | 用例数 | 结果 |
| --- | --- | --- |
| `tests/test_p14_plan_segment.py` | 48 | passed |
| `tests/test_p15_segments_exec.py` | 21 | passed |
| 全量 `pytest -q` | 1020 | **1020 passed, 1 skipped**（37.65s） |

覆盖要点：段契约两形态与全部不合规分支、零步 done 拒绝、`"false"` 不判真、编号型目标不判复读、
同目标不同值算进展、双上限且总步数严格不超、进度渲染不含祈使提示词；`run_segments` 多段连续执行、
段间重建快照、段内任一步 DENY/待确认即终止并上报段号步号、不合规输出带原因纠错一次再错即停、
整段复读与紧邻复读不重跑、演练模式不调用执行器、高危意图与目标多命中整链拒绝。

## 四、真机证据

脚本：`scripts/p2_segment_live.py`（靶场 `temp/range_app.ps1`，WinForms 真实控件，
`auto_allow_medium=True` + 自动应答器等同人已授权）。
任务统一为 6 步：`填 42 → 确定 → 填 43 → 确定 → 填 44 → 确定`。

### 4.1 S 组：编排正确性（脚本化决策器，2/2/2 三段）

| 项 | 值 |
| --- | --- |
| `stop` | `done` |
| 段数 / 步数 | 3 段 / **6 步全成** |
| 耗时 | 12.82s |
| 确认回调 | **1 次**（第 1 段的中危填表批准后登记白名单，第 2、3 段命中白名单） |
| 靶场终态 | `输入=` → `输入=44`，`结果=未确认` → `结果=已确认:44` |

段间确实重新取了快照（每次段首步都能重新解析到 `#7 Edit「输入框」`、`#6 Button「确定」`），
名称定位跨段可用，预算与段数没有误杀正常长任务。

**一次踩坑（已修，值得留档）**：首轮把按钮目标写成控件 `Name`（`确定按钮`），第 2 步
`等待 6.97s（6 次重建）仍未出现目标`，判 `step_failed`。原因是 WinForms `Button` 只设了
`Text`，UIA `Name` 取的是按钮文字（`确定`）；`TextBox` 另设了 `AccessibleName`，所以
`输入框` 能命中。**接入时名称必须用 UIA 实际暴露的 Name（按钮即按钮文字），不是控件 Name。**

### 4.2 M 组：真实 7B，每轮单步包成一段（无接入层提示）

| 项 | 值 |
| --- | --- |
| `stop` | `no_progress` |
| 段数 / 步数 | 1 段 / 1 步 |
| 耗时 | 35.25s（决策 9.45s、21.6s） |
| 终止原因 | 本段动作与上一段完全相同（同 op / 同目标 / 同值） |
| 模型行为 | 连续两轮都给 `click「输入框」`，第二轮被复读检测掐住 |

防打转生效，但也说明：7B 在「先 click 聚焦、再填值」这种两段式流程上，第二轮仍只想 click，
**单步封装 + 复读检测的组合下它连 2 步都走不动。**

### 4.3 M2 组：真实 7B + 接入层提示适配

接入层在段提示后追加一句模型端指令（`若要填文本请用 setvalue 并给出 value，不要只 click`），
机制层不加任何祈使约束。

| 项 | 值 |
| --- | --- |
| `stop` | `decision_error` |
| 段数 / 步数 | 3 段 / **3 步** |
| 耗时 | 23.6s |
| 实际效果 | `click 输入框` → `setvalue 42`（中危，批准并登记白名单）→ `click 确定` |
| 靶场终态 | `输入=42`、`结果=已确认:42`（即 6 步任务完成了前 3 步） |
| 终止原因 | 第 4 轮模型既不给动作也不声明 done，纠错重问一次仍不合规 → fail-closed 终止 |

### 4.4 与人工切步对照

| 方式 | 结果 | 终止原因 |
| --- | --- | --- |
| 人工切步（历史 B6，6 步链） | 3/6 | drift 拦截（模型重复输出「填 43」） |
| 自动切段 + 7B 单步（M） | 1/6 | 复读检测（连续 click 同一控件） |
| 自动切段 + 7B 单步 + 提示适配（M2） | 3/6 | 模型给不出下一个动作（decision_error） |
| 自动切段 + 脚本决策器（S） | **6/6 done** | 正常收尾 |

## 五、结论与边界

1. **编排层、预算、防打转、权限边界在真机上成立**：S 组 3 段 6 步一次走完，确认只弹 1 次，
   段间快照重建与名称定位都按设计工作。
2. **P2 消除的是「人工切步」，不是「模型能力不足」**：对能一次给出 ≤4 步计划的决策器，
   切段直接把长任务变成可自动推进的短段；对只会给单步的 7B，切段的实际形态退化为「每步一段」，
   推进深度仍受单步决策质量限制（M 1/6、M2 3/6）。
3. **三种终止原因都做到了 fail-closed 且可定位**：`no_progress`（打转不重跑）、
   `decision_error`（给不出合规段输出，纠错一次后停）、`step_failed`（任一步非 executed，
   上报段号步号，已执行步骤不回滚）。没有一种会「猜着往下点」。
4. **接入层提示是必要但不充分的补偿**：M2 证明提示适配能把 1/6 提到 3/6，但撑不到 6 步；
   继续提升需要更强后端或训练侧改造，属于决策器问题，不是护栏问题。
5. **已知边界**：7B 场景下段上限 6 会先于任务完成触发（每步一段时 6 段=6 步），
   此时 `stop=segment_limit`，语义是「预算用完」而非「任务完成」，上报里已区分。
6. 下一步可选：把 `run_segments` 接到能输出 `{"steps":[...]}` 的计划型后端；或对 7B 采用
   「段=1 步 + 更密的进度回灌 + 步间界面校验」，把 click/setvalue 两段式交给接入层合并。
   两者都要用户裁定后再动。

## 六、复跑

```powershell
# 离线
$env:PYTEST_DEBUG_TEMPROOT = "D:\projects\ai-action-guard\temp\pytestroot"
D:\APP\Python\python.exe -m pytest -q -p no:cacheprovider --basetemp="D:\projects\ai-action-guard\temp\pt_all"

# 真机 S 组（脚本化决策器，不需要模型）
D:\APP\Python\python.exe scripts\p2_segment_live.py s

# 真机 M / M2 组（需先起 llama-server 127.0.0.1:18080 + UI-TARS-1.5-7B）
D:\APP\Python\python.exe scripts\p2_segment_live.py m
D:\APP\Python\python.exe scripts\p2_segment_live.py m2
```

运行时产物落在 `temp\p2_segment_live.json`（不入库）。


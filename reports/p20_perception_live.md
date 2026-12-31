# P20/P21 感知层真机验收报告

- 日期：2026-12-31
- 范围：`<repo>`
- 执行脚本：`scripts\p20_perception_live.py`（本次新建）
- 代码基线：P21 提交 `438d9da` + 本轮的 OCR worker 编码修复（见第三节）
- 结论一句话：**三个真实窗口全部拿到「截屏 + OCR + UIA」三路事实，单帧稳态均在预算内，
  交叉校验可判定率 42%；同时验收过程暴露并修复了一个真缺陷——OCR worker 在非 ASCII 路径下必失败。**

## 一、验的是什么

| 层 | 指标 | 判定方式 |
| --- | --- | --- |
| 截屏 | 窗口矩形、backend、PNG 字节数 | `WindowCapturer(ttl=0.5)` + `perceive(force_capture=True)` |
| OCR | 是否可用、块数、耗时 | Windows 内置 `Windows.Media.Ocr`（`windows-media-ocr`） |
| 单帧性能 | 首帧 / 3 帧稳态均值 vs 预算 500ms | `FRAME_BUDGET_MS=500.0` |
| 补齐率 | `fill_ratio`：UIA 无名或名太短、但矩形非零的控件里，OCR 能补到文字的比例 | 分母 <10 记「样本不足」，不进合并统计（`MIN_GAP_SAMPLE=10`） |
| 覆盖率 | `coverage_ratio`：有矩形节点中 OCR 能在矩形内取到文本的比例 | 参考指标，不设闸门 |
| 交叉校验（P21） | 可判定控件的 `agree` 分布：true / false / unknown | `check_target()` 逐控件判定，统计实际业务窗口分布 |

靶场：三个真实应用窗口——`notepad`、`explorer`（项目目录）、`taskmgr`，不构造假窗口。

## 二、运行环境

```
OS: Windows 11 Build 26300
OCR: windows-media-ocr  probe={'ok': True, 'engine': 'windows-media-ocr', 'langs': ['zh-Hans-CN']}
TEMP/TMP: `<repo>\temp\t20live2_*`（非 ASCII 路径，本轮刻意保留以复验缺陷修复）
Python: D:\APP\Python\python.exe，未启用 --cov，独立 --basetemp
```

## 三、验收中发现并修复的真缺陷：OCR worker 非 ASCII 路径必失败

### 3.1 现象

首轮运行（修复前）三个窗口 OCR 全灭，指标塌成 0：

```
ocr_ok=False ocr_blocks=0 errors=['ocr_failed: OCR 失败：file-not-found']
notepad  fill=0.00 coverage=0.00  judgeable=20 全 unknown
explorer fill=0.00 coverage=0.11  judgeable=47 全 unknown
taskmgr  fill=0.00 coverage=0.08  judgeable=22 全 unknown
unknown_ratio=1.00，原因全为 ocr_unavailable
RESULT=FAIL
```

注意 `probe()` 是成功的（引擎自报 `ok=True`、语言 `zh-Hans-CN`），失败只发生在真正
`recognize()` 落盘 PNG 之后——说明引擎能起、帧能出，问题在「把文件路径送进 worker」这一步。

### 3.2 定位

对照实验（同一张 2×2 PNG，只换临时目录）：

| 目录 | probe | recognize |
| --- | --- | --- |
| `<repo>\temp\ocr_cn_probe`（中文） | ok | **OcrEngineError: OCR 失败：file-not-found** |
| `C:\Users\user\AppData\Local\Temp\aag_ocr_probe`（ASCII） | ok | ok, blocks=0 |

根因在 `windows_ocr_worker.ps1` 的 stdin 解码：Windows PowerShell 5.1 的 `[Console]::In`
按 OEM 码页（简中系统为 GBK）解码 stdin，而协议侧按 UTF-8 写行。ASCII 路径编码前後一致
所以能过，中文路径被解成乱码，worker 里 `Test-Path -LiteralPath` 直接判不存在，
回 `file-not-found`。脚本原先只设了 `[Console]::OutputEncoding`，没设输入侧。

### 3.3 修复

`ai_action_guard/perception/windows_ocr_worker.ps1` 在 `$ErrorActionPreference = "Stop"`
之后补一行输入侧编码（`try/catch` 包裹，环境不支持时不影响启动）：

```powershell
try { [Console]::InputEncoding = [System.Text.Encoding]::UTF8 } catch { }
```

修完复验：

| 目录 | 修复前 | 修复后 |
| --- | --- | --- |
| 中文 `<repo>\...` | file-not-found | **ok** |
| 英文 `C:\Users\...\Temp` | ok | ok |

脚本仍保持纯 ASCII（`non_ascii_bytes=0`）——这是原文件的硬约束，因为 PS 5.1 读无 BOM 的
UTF-8 `.ps1` 会乱码，所以修复说明用英文注释。回归锁：`tests/test_p20_perception.py`
新增 2 条（脚本纯 ASCII、显式设 stdin/stdout 编码），防止这条修复被后续改动抹掉。

## 四、修复后真机数据（RESULT=PASS）

### 4.1 逐窗口

| 窗口 | rect | backend | PNG | UIA 节点 / 有名 | OCR 块 | 首帧 | 稳态（3 帧） | 均值 | coverage | fill_ratio | 分母 / 已补 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| notepad | (342,342,2262,1460) | printwindow | 30164 B | 29 / 26 | 12 | 317.7 ms | 289.1 / 268.5 / 234.9 | 264.2 ms | 0.52 | 0.33 | 3 / 1 |
| explorer | (-11,-11,2571,1539) | printwindow | 120792 B | 86 / 55 | 81 | 519.7 ms | 455.4 / 407.6 / 468.3 | 443.8 ms | 0.67 | 0.56 | 39 / 22 |
| taskmgr | (814,582,1984,1467) | printwindow | 61904 B | 49 / 36 | 71 | 234.0 ms | 258.1 / 261.4 / 262.0 | 260.5 ms | 0.78 | 0.82 | 17 / 14 |

要点：
- 三窗口 OCR 全部可用，块数随画面文本量增加（12 / 81 / 71），不是空跑。
- **稳态全部在 500ms 预算内**，但 `explorer` 均值 443.8ms、单帧最高 519.7ms（首帧），是三个里最紧的；
  画面越大（PNG 120KB）越吃时间，预算余量不足 15%。
- 补齐率与画面文本密度正相关：任务管理器（表格数字多、无名控件多）0.82 最高，
  记事本 0.33 最低且分母只有 3——**记事本的 0.33 不构成有效样本**。

### 4.2 合并补齐率

```
fill_ratio 有效样本 2 个（分母 ≥10）
  explorer  分母=39  fill=0.56
  taskmgr   分母=17  fill=0.82
有效样本合并补齐率 = 36/56 = 0.64
```

这是本项目第一次拿到「分母够大」的补齐率真值：**64%**。P20 阶段只有 0.33 且样本不足，
不足以支撑任何结论；现在可以明确说：UIA 认不出名字的控件里，OCR 能补回约六成，
剩下约三成半仍是无名控件，执行侧只能靠 `idx` 或别的手段定位。

### 4.3 P21 交叉校验真实分布（本轮要回答的问题）

| 窗口 | judgeable | true | false | unknown |
| --- | --- | --- | --- | --- |
| notepad | 20 | 10 | 0 | 10 |
| explorer | 47 | 15 | 3 | 29 |
| taskmgr | 22 | 7 | 2 | 13 |
| **合计** | **89** | **32** | **5** | **52** |

```
unknown_ratio = 0.58
unknown 原因：ocr_no_text_in_target 43 / name_not_visible_in_control 5 / unknown 4
false 样例：ButtonControl:还原、SplitButtonControl:此电脑、SplitButtonControl:更多、
           ButtonControl:运行新任务、TextControl:运行新任务
```

对 P22 待验问题的回答：
1. **「未知占比过高会让抬级形同虚设」——成立但没那么严重**。unknown 占 58%，
   意味着一半以上的控件无法交叉校验、维持原判；能参与抬级的只有 42%（其中 true 32 + false 5）。
   抬级不是形同虚设，但覆盖面确实过半失效。
2. **unknown 的主因不是「不可判定」而是「目标矩形内没有 OCR 文本」**（43/52 = 83%）。
   这类控件多为图标按钮、分隔条、无文字容器——画面里本来就没字，OCR 无从补。
   这是感知层的物理边界，不是 P21 判据的问题。
3. **false 全部是 `names_conflict`**（5/5），且集中在两类：`SplitButton`（拆分按钮，语义名与
   可见文字经常不一致，如「此电脑」按钮里显示的是图标）、以及内容重叠的 `TextControl`
   （「运行新任务」文字出现在对话框其它区域被误就近匹配）。
   这正是 P21 已登记的「图标型菜单项可能假阳性」限制，本轮把它量化成 5/89。

## 五、闸门与结论

```
PASS  至少一个窗口 OCR 可用
PASS  单帧稳态全部在预算内
PASS  fill_ratio 有效样本 ≥2
PASS  交叉校验可判定
RESULT=PASS
```

| 项 | 期望 | 实测 | 判定 |
| --- | --- | --- | --- |
| OCR 可用 | ≥1 窗口 | 3/3 窗口，块数 12/81/71 | PASS |
| 单帧稳态 | ≤500ms | 264 / 444 / 261 ms（最差单帧 519.7ms 首帧） | PASS（explorer 余量薄） |
| 补齐率有效样本 | ≥2 个分母≥10 | 2 个（39、17），合并 0.64 | PASS |
| 交叉校验 | 可判定 | judgeable 89，unknown 0.58 | PASS |

## 六、缺口

1. **unknown 58% 偏高的结构性原因已定位但未解决**：83% 的 unknown 是「目标矩形内无文字」。
   要继续降 unknown，需要另一路证据（图标模板匹配、控件关系推理），不属于 P20/P21 范围。
2. **false 5 例全是 `names_conflict` 假阳性嫌疑**：`SplitButton` 类控件应从可判定集合里剔除，
   或对 `names_conflict` 做二次确认（例如要求两个来源都不含对方子串才算冲突）。当前未改判据——
   改判据要重跑全量并重新标定，属于新的阶段工作。
3. **explorer 稳态余量不足 15%**：全屏 Explorer 画面 120KB，均值 443.8ms。若后续把 OCR 拉进
   主链路同步调用，这是最先撞墙的场景。
4. **本轮未逐字校对 OCR 文本质量**：只统计块数与命中情况。P20 记录的中文误识
   （`SECOND LINE`→`SECOND 凵 N E`、`AI`→`ÄI`）仍存在，`texts_agree` 的 0.70 字符率阈值
   就是为吸收这类噪声设的，本轮没有新增校准数据。
5. **`fill_ratio` 真实值 64% 只是三个窗口基线**，不同应用（浏览器、IDE、游戏）差异可能很大，
   不能外推。

## 七、结论

感知层在真机上成立：三路事实（截屏 / OCR / UIA）能同时拿到并被交叉校验消费，
单帧性能达标（explorer 临界），补齐率首次得到有效真值 64%，交叉校验可判定率 42%、
假阳性 5/89 且全部集中在已知的图标类控件。

验收的最大收获不是「PASS」，而是**逼出了一个只在非 ASCII 路径下才暴露的 worker 编码缺陷**——
这类缺陷在单测里永远不会出现（单测全用临时目录 ASCII 路径），只有真机中文目录才会踩。

本报告数据待业主复核签字。

## 八、后记：L3 收口（2026-12-31）

本报告的 443.8ms 是 P20 时点数据，保留原貌不改写。后续 L3（提交 `c045e18`）已在同一全屏窗口（2582×1550）复测两次，
explorer 稳态由 422.4ms 降到 **362.2–362.7ms**（预算 500ms，余量 27.5%），notepad 172ms、taskmgr 196ms。

手段只有一处、零语义变更：`encode_png` 的扫描线组装由逐行 `bytes +=` 改为整块预分配 + 跨步写 filter 字节，
压缩档默认从 zlib level 6 降到 1。PNG 无损，两档解压后的扫描线逐字节相同，同帧 OCR 结果 md5 一致；
代价只是临时文件体积 1.62 倍（124KB→200KB）。

感知判据零改动：交叉校验仍为可判定 89 例、`unknown` 57 / `true` 32，`fill_ratio` 0.56、`coverage` 0.67，
与 L1 基线逐项相同。剩余预算里 OCR 往返占 271–325ms、`PrintWindow` 61.5ms、`bgra_to_rgb` 30.9ms，
再往下压只剩「BMP 直送 OCR」与「降采样后送 OCR」两条路，后者会削弱小字号识别，均未做。

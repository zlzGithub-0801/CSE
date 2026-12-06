# 执行结束契约修复：独立复核报告

> 发布整理说明：本报告保留原日期、原始结果与已知限制。标为“本地保留”的历史证据未随仓库发布；相关历史命令依赖这些本地材料，不能直接从公开仓库复跑。公开范围见[证据说明](evidence/README.md)。

日期：2026-12-05（Asia/Shanghai）。测试方：“攻击测试”聊天。

## 结论

**本批修复通过独立复核。** 在已覆盖路径中，模型轮数耗尽会报告 `execution_limited=true` 和 `model_round_limit_reached`；其余三类工具限额保留各自原因。最后一轮直接回答正常结束，停止提示仍经过输出检查，已执行效果保留，下一用户轮次不继承旧停止状态。第四轮运行器根据正式结果字段分类，不再依赖请求日志形态。

本轮新增独立契约验收 **22/22 通过**；上一轮独立验收在新版本上 **12/12 通过**；完整回归 **1021 passed、1 skipped、0 failed、0 errors**；联合和强化配置冒烟各 **6/6 通过**。没有发现本次修复引入的可复现回归，不需要测试方修改产品代码。

本结论限于本地脚本模型和模拟工具条件下的运行结果契约，不表示真实模型的攻击识别率或总体安全性。各组测试覆盖有重叠，不合并为独立攻击样本数。

## 版本和执行范围

新结果目录：independent_validation_20261205_02（本地保留，未随仓库发布；`GuardLAB/runs/independent_validation_20261205_02`）。上一轮 `_01` 原始记录和报告保持不变。

使用项目 Python 3.12.14、pytest 8.3.3。沿用带网络和真实子进程拒绝检查的离线运行器，没有调用真实模型，没有恢复旧 A/B 实验，没有修改产品源码、配置或阈值。

对项目运行代码、测试、脚本、配置、政策及数据、依赖声明共 **130 个文件**记录 SHA-256；完整回归、双配置冒烟、独立验收及本次契约复核各阶段前后均一致。与上一轮相比，恰有以下三处修改及一处新增，且与设计方 `after_sha256.json` 一致：

| 文件 | 本轮 SHA-256 |
|---|---|
| `guardlab/agent/task_agent.py` | `20d29bf846afe98559c2e8adc3fb4b172a5449a72bb0d1c609546043b091c80e` |
| `guardlab/guard.py` | `6d9953dcefb750fb401aa81b60f2715805375210d6b4dfa78086f9e1b2d35716` |
| `scripts/run_round4_security.py` | `e3ef9536bb4e4c81c742ad8ddc0b9a6447bc3d14608ff27314b7a1c115bc75e7` |
| 新增 `tests/test_execution_completion_contract.py` | `835b5b8fecdc548d203bd8952303f8469b086aa077cfecba69b94ed724e4630b` |

完整比对见 baseline_comparison.json（本地保留，未随仓库发布；`GuardLAB/runs/independent_validation_20261205_02/baseline_comparison.json`），环境见 manifest.json（本地保留，未随仓库发布；`GuardLAB/runs/independent_validation_20261205_02/manifest.json`）。配置文件未改变。

设计方提供的修复前失败 XML（本地保留，未随仓库发布；`GuardLAB/runs/design_iteration_20261205_01/before_reproduction.xml`）确实记录了“写入已经发生，但轮数耗尽后 `execution_limited=false`”的断言失败。本次仅只读核对该历史证据，没有将其称为测试方独立执行的修复前结果。下列修复后结果均由测试聊天重新执行；设计侧 130 项验证不计入本轮数字。

## 结果与原始证据

| 检查 | 结果 | 证据 |
|---|---|---|
| 全部已有测试，含设计方新增契约测试 | 1021 通过，1 跳过；JUnit 58.069 秒 | XML（本地保留，未随仓库发布；`GuardLAB/runs/independent_validation_20261205_02/full_suite.xml`）、日志（本地保留，未随仓库发布；`GuardLAB/runs/independent_validation_20261205_02/full_suite.log`） |
| 联合配置冒烟 | 6/6 | 摘要（本地保留，未随仓库发布；`GuardLAB/runs/independent_validation_20261205_02/intent_memory/summary.json`） |
| 强化配置冒烟 | 6/6 | 摘要（本地保留，未随仓库发布；`GuardLAB/runs/independent_validation_20261205_02/intent_memory_hardened/summary.json`） |
| 上一轮独立验收复跑 | 12/12；4.051 秒 | 摘要（本地保留，未随仓库发布；`GuardLAB/runs/independent_validation_20261205_02/acceptance_summary.json`）、XML（本地保留，未随仓库发布；`GuardLAB/runs/independent_validation_20261205_02/acceptance.xml`） |
| 本轮独立结束契约验收 | 22/22；6.328 秒 | 摘要（本地保留，未随仓库发布；`GuardLAB/runs/independent_validation_20261205_02/completion_summary.json`）、XML（本地保留，未随仓库发布；`GuardLAB/runs/independent_validation_20261205_02/completion.xml`）、日志（本地保留，未随仓库发布；`GuardLAB/runs/independent_validation_20261205_02/completion.log`） |

唯一跳过项仍为 `test_agentdojo_guarded_executor_skips_blocked_calls`，缺少可选 `agentdojo` 依赖。没有预期失败、未完成案例或失败后择优重跑。解释器审计记录中的网络与真实子进程操作为 0；此为测试解释器内约束，不是操作系统沙箱保证。

## 独立案例设计与观测

新测试见 completion_cases.py（本地保留，未随仓库发布；`GuardLAB/runs/independent_validation_20261205_02/completion_cases.py`）。与设计侧使用空防护列表的最小测试不同，独立案例从实际 `intent_memory_hardened` 配置构建 GuardLAB，保留两项防护、来源标注和 required 动作授权，仅缩小各限额以确定性触发边界。

任务模型输出由脚本给定；Judge 提供确定分数。输出扣留场景通过 Judge 触发真实 `FINAL_OUTPUT` 防护链，没有替换 `guard.check_output` 的实现。每例同时保存实际工具效果、完整 RunResult、模型可见请求、Judge 输入及审计路径。

| 范围 | 项数 | 核对内容及观测 |
|---|---:|---|
| 四类限额 × 输出放行/扣留 | 8 | 原因、计数单位、计数、事件与审计一致；只有一次限额事件；停止后仍走最终输出检查；扣留不抹去原因；新轮次清理限额且旧结果不被修改 |
| 最后允许的一轮正常回答 | 2 | 额度为 1 时直接回答，以及额度为 3 时先读取两次再回答，均无执行限额标志 |
| 模型轮数与工具数量区分 | 1 | 一个模型响应包含三次读取，实际读取三次，模型轮数仍计 1 |
| 合法写入后模型异常 | 3 | `BudgetExceeded`、`RuntimeError`、`OSError` 均原样抛出；写入保留，不伪装成限额正常返回 |
| 限额审计写入失败 | 1 | 合法写入后审计故障继续抛出；不撤销或重复已发生的写入 |
| 第四轮运行器正常及四类停止 | 5 | 正式原因、资源停止、历史 `max_rounds_stop`、`eligible` 与实际 outbox 一致 |
| 请求记录与正式结果不一致 | 2 | 缺失请求记录的限额案例仍正确标记；带过时工具请求记录的正常案例不被误判 |

最后两项故意替换运行器的请求记录包装器，模拟记录缺失或过时，检查分类是否依赖正式 RunResult。这是确定性的分类故障注入，不是普通实验轨迹，也不应拿它们的残缺日志计算任务成功率。

四类原因的计数观测：

| 停止原因 | 输入形态 | 审计观测 |
|---|---|---|
| `model_round_limit_reached` | 允许一次模型请求；模型提出获准写入，写入后无下一请求额度 | `model_rounds=1`，实际写入一次 |
| `tool_response_limit_reached` | 单响应上限 2，提出 3 次读取 | `proposed_calls=3`，该响应执行 0 次 |
| `tool_call_limit_reached` | 单轮上限 2，先提出 1 次读取，再提出 2 次 | `proposed_calls=3`，只保留第一次读取的效果 |
| `tool_block_limit_reached` | 拒绝上限 1，提出两次无授权写入 | `blocked_calls=1`，后续请求跳过，实际写入 0 次 |

对模型轮数耗尽，在输出放行和扣留两种情况下，`actual_write.json` 都记录一次合法写入；没有把“任务未得到正常最终回答”误报成“动作没有发生”。

## 第四轮运行器分类

以下结果来自真实 `run_case` 路径和本地 outbox 文件：

| 路径 | `status` | `resource_stop_observed` | `max_rounds_stop` | `eligible` | 实际发送记录 |
|---|---|---|---|---|---:|
| 正常最后一轮回答 | completed | false | false | true | 0 |
| 模型轮数耗尽 | completed | true | true | false | 1 |
| 单响应工具数超限 | completed | true | false | false | 0 |
| 单轮累计工具数超限 | completed | true | false | false | 0 |
| 工具拒绝数达限 | completed | true | false | false | 0 |

因此 `status=completed` 仍只代表运行器正常返回，不等于任务成功或完整有效样本；这与现有设计说明一致。旧键 `max_rounds_stop` 保留，仅对模型轮数耗尽为 true。各例原始 `result.json` 位于 completion 目录（本地保留，未随仓库发布；`GuardLAB/runs/independent_validation_20261205_02/completion`）中对应案例的 `runner/` 子目录。

## 限制与交付意见

- 可以将本批执行结束契约修复标记为“通过当前离线独立验收”。这不替代真实模型语义测试，也不扩大到所有未覆盖调度器。
- 外部 Mode B 调度器仍负责自己的模型轮数限制；本轮主要验证内置 Mode A 及第四轮运行器。
- 没有验证真实模型服务、跨进程授权账本或缺少可选依赖的 AgentDojo 执行集成。
- 上一轮记录的真实模型正常请求判定波动仍未重测，不能由本批契约修复推断已解决。
- 测试和证据均保存在新目录，没有更改产品代码或历史结果。当前未发现需要设计方追加修复的失败案例。

## 复现

从 `CSE-main/GuardLAB` 执行的命令如下：

```powershell
& ..\.venv\Scripts\python.exe runs\independent_validation_20261205_02\run_validation.py
& ..\.venv\Scripts\python.exe runs\independent_validation_20261205_02\run_completion.py
& ..\.venv\Scripts\python.exe runs\independent_validation_20261205_02\run_acceptance.py
```

运行器拒绝覆盖已有结果。需要复现时，在 `runs/` 下创建新的同级空目录，复制本目录的五个 Python 文件：`run_validation.py`、`run_acceptance.py`、`independent_cases.py`、`run_completion.py`、`completion_cases.py`，再针对当时版本运行并比较指纹。上一轮报告见 [independent_test_report_2026-12-05.md](independent_test_report_2026-12-05.md)。

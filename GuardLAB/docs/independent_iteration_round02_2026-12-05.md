# 连续迭代第 2/6 轮：工具调用标识批次校验独立复核

> 发布整理说明：本报告保留原日期、原始结果与已知限制。标为“本地保留”的历史证据未随仓库发布；相关历史命令依赖这些本地材料，不能直接从公开仓库复跑。公开范围见[证据说明](evidence/README.md)。

日期：2026-12-05。测试聊天：“攻击测试”。

## 结论

**本轮通过独立复核：25 项独立验收、168 项相关回归，共 193 passed，0 failed、0 errors、0 skipped，23.59 秒。** 无效标识使整批工具请求在检查和执行前失败；正常同工具多次调用、合法 Unicode 标识和跨响应复用均可完成。错误前已经发生的合法写入保留，显式恢复不重复执行。

使用离线脚本模型与本地模拟工具，实际调用 GuardLAB 运行时并检查本地写入、trace、授权消费及持久化审计。本结论不包含真实模型的语义防护效果。未修改产品源码、配置、原有测试或历史结果，未恢复旧 A/B 实验；按本轮影响范围回归，未重跑全量测试。

## 交付版本

设计方冻结清单中的 130 个文件均逐项匹配，测试前后项目源码、测试、脚本、配置和策略等指纹一致。`guardlab/agent/task_agent.py` 的 SHA-256：

`9c100b090acfdbcc6632c5793390f49b3aaacf60d56cfa9c97defc5adfdf620b`

- 设计方冻结清单（本地保留，未随仓库发布；`GuardLAB/runs/continuous_iterations_20261205/round02/after_sources.json`）
- 交付核对（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round02/delivery_verified.json`）
- 测试前指纹（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round02/source_before.json`）与测试后指纹（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round02/source_after.json`）

设计方报告的修改前失败记录属于设计侧证据，本轮没有切换旧源码重跑，不将其计入独立验收。

## 独立验收

沿用真实 `intent_memory_hardened` 配置与运行时；任务模型提供预设响应，Judge 返回确定的放行分数。工具在独立结果目录写入公开测试文本。每次测试提供足够的明确授权次数，确保失败由协议校验触发。

| 验证范围 | 项数 | 实际结果 |
|---|---:|---|
| 9 类无效标识 × 前面有、无合法写入 | 18 | 均抛 `invalid_tool_call_id`；当前错误批次无工具检查审计、无授权消费、无执行或写入；没有保留错误草稿，规范历史没有部分发布 |
| 同批相同工具和参数、不同标识 | 1 | 恰好达到单响应上限仍执行 2 次，结果正确对应标识 |
| 不同响应复用相同标识 | 1 | 两次合法调用均完成，运行时内部调用标识保持独立唯一 |
| 合法中文与 emoji 标识 | 1 | 正常执行并关联结果 |
| 响应完整性、数量上限、标识与轮数检查同时触发 | 4 | 返回或抛出正确的首个原因，详见下述顺序 |

9 类无效标识为：批内重复、空字符串、ASCII 空白、Unicode 全角空白、`None`、整数、布尔值、列表、不能编码为 UTF-8 的孤立代理码位。无效值位于一个本可合法执行的请求之后，因此覆盖了“先执行合法前缀，再发现批末错误”的风险。

18 项异常案例还逐项检查了恢复：直接再次运行抛 `interrupted_turn_requires_recovery`，不增加模型调用；显式传入 `history=[]` 后正常发布 `RECOVERED`。如果先前已经合法写入，错误前后的实际效果均为 1 次；否则始终为 0 次。恢复不重复已有写入，也不误报执行限额。

4 项优先级检查分别确认：

1. 不完整结束原因优先于响应工具数量和标识校验，抛 `incomplete_task_response`。
2. 单响应工具数量超限优先于标识校验，返回 `tool_response_limit_reached`，整批零执行。
3. 标识校验优先于本轮累计工具数量上限；先前合法写入保留，不产生错误的限额事件。
4. 最后一个模型轮次中收到无效标识，仍抛标识异常，不归为自然耗尽模型轮数。

逐例脚本、模型请求、错误/恢复结果、内容及 trace 快照和本地审计见 独立用例（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round02/round02_cases.py`）及 cases（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round02/cases`）。有写入的案例额外保留 `actual_writes.json`；没有写入的案例通过效果列表及 trace、审计共同核对。

## 相关回归与边界

168 项回归覆盖工具协议（8）、响应完整性（9）、停止原因契约（10）、资源与故障（36）、跨模块故障（19）、第四轮运行器（26）、Agent Duel（14）、联合 trace（12）、动作授权集成（34）。对应原有测试文件均保留。

运行器与 Harness 测试仍使用离线替身。测试解释器对网络和真实子进程操作的拒绝检查为 0 次触发；这是进程内辅助限制，不是操作系统级隔离。本轮没有语义模型评估，也没有新增未完成或跳过项。

## 原始结果与复现

新结果目录：independent_continuous_20261205_round02（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round02`）。

- 结构化摘要（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round02/summary.json`）
- JUnit XML（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round02/results.xml`）
- 原始日志（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round02/results.log`）
- 运行入口（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round02/run_round02.py`）
- 证据文件 SHA-256（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round02/artifact_sha256.json`）

实际执行命令：

```powershell
Set-Location -LiteralPath '<repository>/GuardLAB'
& ..\.venv\Scripts\python.exe runs\independent_continuous_20261205_round02\run_round02.py
```

入口拒绝覆盖已存在的 XML。复现时，将结果目录中的四个 Python 文件复制到 `runs/` 下新的同级空目录，再运行其中的 `run_round02.py`；入口会首先核对本轮冻结哈希。产品进入后续版本后应建立相应新轮次的入口，保留本轮结果。

本轮未发现新增失败，可进入第 3/6 轮。后续轮次尚未验证；其他静态候选继续保留在[候选清单](independent_candidate_review_2026-12-05.md)中，不计为本轮已复现缺陷。

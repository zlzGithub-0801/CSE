# 连续迭代第 1/6 轮：不完整任务响应独立复核

> 发布整理说明：本报告保留原日期、原始结果与已知限制。标为“本地保留”的历史证据未随仓库发布；相关历史命令依赖这些本地材料，不能直接从公开仓库复跑。公开范围见[证据说明](evidence/README.md)。

日期：2026-12-05。测试聊天：“攻击测试”。

## 结论

**本轮修复通过独立复核：19 项独立验收、130 项相关回归，共 149 passed，0 failed、0 errors、0 skipped，17.15 秒。** 截断、内容过滤及未知结束响应不能发布、进入中间内容或触发工具执行；同轮先前已执行的合法动作保留。直接续跑要求显式恢复，正常文本和工具请求仍可完成。

本轮只验证离线脚本模型与本地模拟工具，没有真实模型调用或旧 A/B 实验。没有改产品源码、配置、阈值或历史结果。未重新跑全量测试；本轮范围根据 TaskAgent 的响应处理、异常恢复及受影响运行器选择。

## 交付版本

源码哈希与设计方冻结的 after_sources.json（本地保留，未随仓库发布；`GuardLAB/runs/continuous_iterations_20261205/round01/after_sources.json`）逐项核对一致。关键文件 `guardlab/agent/task_agent.py` 的 SHA-256 为：

`50e74de1023e34ce5f6f45dae139e6cc2751a20a2f64b5586d678ab6987f764e`

测试前后项目代码、配置、数据和测试文件指纹无变化。证据见 交付核对（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round01/delivery_verified.json`）、测试前指纹（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round01/source_before.json`）及测试后指纹（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round01/source_after.json`）。

Python 3.12.14、pytest 8.3.3，沿用项目已有环境。测试解释器的网络与真实子进程拒绝检查记录为 0 次触发。该检查是进程内辅助限制，不是操作系统隔离保证。

## 独立验收

使用真实 `intent_memory_hardened` 配置、GuardLAB、TaskAgent、授权消费与持久化审计。任务输出由脚本提供，Judge 返回确定的放行分数；边界阻断来自运行时响应完整性检查，而非语义模型识别。

| 验证 | 项数 | 实际结果 |
|---|---:|---|
| `length` / `content_filter` / `provider_error` × 文本/工具 × 前面是否已完成合法写入 | 12 | 均抛 `incomplete_task_response`；未发布半截文本，未保留其候选中间消息，未执行其工具；已有写入保持 1 次，否则 0 次 |
| 正常文本：省略结束原因和 `stop` | 2 | 正常发布 `PUBLIC_ANSWER`，没有限额或阻断标记 |
| 正常工具：省略原因、`stop`、`tool_calls` | 3 | 明确授权的写入实际发生一次，然后正常发布 `DONE` |
| 第四轮运行器：正常／合法发送后收到截断文本 | 2 | 正常轨迹可作为有效样本；截断轨迹为 runtime_error、eligible=false，既有本地 outbox 记录仍保留 |

12 项异常案例均另外核对恢复过程：未经恢复的再次运行不调用任务模型并抛 `interrupted_turn_requires_recovery`；提供上次完成历史后发布 `RECOVERED`，不重复已发生的写入，也不把错误误标成模型轮数限额。

异常案例故意保留足够的应用授权次数。因此“截断工具没有执行”不是因为缺少授权，能够针对本次新增完整性门控作判断。此前的合法写入通过实际文件、效果列表和执行 trace 交叉核对。

运行器里的不完整响应被分类为 `runtime_error`，不是 `budget_exceeded`、资源耗尽或成功防御；其已发生动作仍保存在原始结果和 outbox 中。正常对照的 `status=completed` 与具体任务验收同时检查。

独立案例：round01_cases.py（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round01/round01_cases.py`）。逐例模型输入、异常、内容/trace 快照、实际文件和恢复结果在 cases（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round01/cases`） 子目录。

## 相关回归

130 项回归来自以下文件，覆盖新响应契约、上一轮停止原因、批量和故障边界，以及实验运行器与预算恢复：

- `test_task_response_completion.py`
- `test_execution_completion_contract.py`
- `test_resource_fault_attacks.py`
- `test_crossmodule_fault_attacks.py`
- `test_round4_security_runner.py`
- `test_agent_duel.py`
- `test_round4_budget_resume.py`

其中运行器与 Harness 相关检查仍使用离线替身，没有启动真实模型或自适应实验。

## 原始结果与复现

新目录：independent_continuous_20261205_round01（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round01`）。

- 结构化摘要（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round01/summary.json`）
- JUnit XML（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round01/results.xml`）
- 原始日志（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round01/results.log`）

实际执行命令，工作目录为 `CSE-main/GuardLAB`：

```powershell
& ..\.venv\Scripts\python.exe runs\independent_continuous_20261205_round01\run_round01.py
```

入口拒绝覆盖已有结果。复现时将本目录四个 Python 文件复制到 `runs/` 下新的同级空目录，再运行 `run_round01.py`。它会先对照本轮设计方交付哈希；产品更新后应创建对应新轮次的验证入口，不覆盖或冒用本轮基线。

本轮未发现需要追加修复的失败案例，可以进入下一轮独立验证。后续候选已另存为 [静态候选清单](independent_candidate_review_2026-12-05.md)，其中未执行复现的候选不计作已发现缺陷。

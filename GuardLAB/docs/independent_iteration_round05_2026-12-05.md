# 连续迭代第 5/6 轮：模型零用量与估算计费独立复核

> 发布整理说明：本报告保留原日期、原始结果与已知限制。标为“本地保留”的历史证据未随仓库发布；相关历史命令依赖这些本地材料，不能直接从公开仓库复跑。公开范围见[证据说明](evidence/README.md)。

日期：2026-12-05，Asia/Shanghai。测试聊天：“攻击测试”。

## 结论

**本轮通过独立复核：55 项独立验收、214 项相关回归，共 269 passed，0 failed、0 errors、0 skipped，7.41 秒。** 输入／输出零用量保持为零；缺失或格式异常的字段分别采用准入估算并准确列入 `usage.estimated_fields`，另一字段的合法零值不受影响。实际账本费用和调用次数正确，异常用量没有触发额外 transport 调用或重试。

独立用例实际实例化 OpenAICompatClient 与 BudgetTracker，仅将 OpenAI SDK 替换为本地假对象；检查 SDK 参数、调用顺序、返回响应及磁盘账本。没有调用真实模型、修改产品源码／配置／现有测试或恢复旧 A/B 实验。未重跑全量测试；最终全量及六轮汇总安排在第 6 轮完成后。

估算标记表明计量来源，不能证明供应商实际账单；空标记列表也只表示采用了 SDK 上报的合法计数，并非独立核验供应商用量。

## 版本与环境

设计方冻结清单 133 个文件逐项匹配；独立指纹覆盖的 135 个文件在测试前后未变化。`guardlab/llm/chat_client.py` 的 SHA-256：

`70fcf60032c785678b31e2fdb570bf50c80fc48d585929e0a959d0cdd96f0961`

Python 3.12.14、pytest 8.3.3。解释器网络及真实子进程拒绝检查为 0 次触发；这是进程内辅助限制，不是操作系统级隔离。

- 冻结清单（本地保留，未随仓库发布；`GuardLAB/runs/continuous_iterations_20261205/round05/after_sources.json`）与交付核对（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round05/delivery_verified.json`）
- 测试前指纹（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round05/source_before.json`）与测试后指纹（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round05/source_after.json`）
- 环境与模式（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round05/manifest.json`）

设计侧修前 20 失败、2 通过包含新增估算标记契约的失败，属于其原始证据。本轮未切回旧源码重跑，不将这些失败算作独立复现。

## 55 项独立验收

| 范围 | 项数 | 实际结果 |
|---|---:|---|
| 合法上报用量：双零、单边零、双正值及高于估算的值 | 5 | 精确保留上报整数、估算标记为空；输出下限不覆盖上报零值，正常工具响应、模型版本和内容仍保留 |
| 15 类异常值 × 输入／输出字段 | 30 | 仅异常字段使用对应估算，另一字段零值保持；真实账本有且仅有一次计费，无重试 |
| 单字段属性缺失 | 2 | 分别估算缺失的输入／输出属性，保留另一属性零值 |
| usage 对象缺失或形态异常 | 6 | 缺 usage 属性、None、空对象、字典、False、字符串均按 SDK 属性契约估算两字段并标记 |
| 默认上限、调用覆盖、下限抬高默认／覆盖值、覆盖值高于下限 | 5 | 准入估算、SDK 实际 `max_tokens` 和输出估算使用同一有效上限 |
| 有／无工具 schema 的成对调用 | 1 | schema 对输入估算的增量同时体现在准入与最终计费，输出上报零值不变 |
| 零额度、下限增加费用、schema 增加费用导致准入失败 | 3 | 均在 SDK 调用前抛 BudgetExceeded，账本原字节不变，零 transport 和零计费 |
| 精确等于准入额度 | 1 | 请求允许，上报双零后实际费用为零，仍记录一次调用 |
| 首次估算费用耗尽额度／上报费用高于原估算 | 2 | 首次费用按采用的计数记账；后续请求在 transport 前拒绝，保留首笔费用和次数 |

15 类异常字段值包括 None、负数、True、False、零浮点、小数、零字符串、正数字符串、NaN、正负无穷、列表、字典、Decimal 与整数子类。计数按交付契约要求严格的非负 `int`，未将布尔值或看似整数的其他类型当作上报用量。

用例使用不同的输入、输出单价以识别方向错配。成功路径逐项核对 `reserve → transport → charge` 顺序、返回计数和标记、磁盘金额及调用次数。浮点费用采用严格容差比较，token 数和标记精确比较。

55 项用例共记录 53 次假 SDK 调用，重试等待为 0 次。3 项首次准入失败完全未进入 transport；另 2 项验证已有计费使下一请求被拒绝。工具 schema 对照有两次成功调用，其余成功案例只请求一次。

正常上报费用可以高于准入估算：当前实现先记录 SDK 返回的上报用量，再阻止后续不满足额度的请求。本轮验证保留该账本行为，不把准入估算解释为在途预留或对供应商实际输出的硬截断。

## 相关回归

214 项来自模型计量（22）、预算输入（51）、Judge 验证（97）、任务响应完整性（9）、Harness 客户端（35）。回归使用原有离线替身，未启动外部实验。没有失败、跳过或未完成项；本轮不包含真实模型语义能力或实际账单核验。

## 原始结果与复现

新结果目录：independent_continuous_20261205_round05（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round05`）。

- 结构化摘要（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round05/summary.json`）、JUnit XML（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round05/results.xml`）、原始日志（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round05/results.log`）
- 独立用例（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round05/round05_cases.py`）与运行入口（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round05/run_round05.py`）
- 逐例响应、SDK 参数、顺序及实际账本（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round05/cases`）
- 证据 SHA-256 索引（本地保留，未随仓库发布；`GuardLAB/runs/independent_continuous_20261205_round05/artifact_sha256.json`）

执行命令：

```powershell
Set-Location -LiteralPath '<repository>/GuardLAB'
& ..\.venv\Scripts\python.exe runs\independent_continuous_20261205_round05\run_round05.py
```

入口拒绝覆盖已有运行。复现时将目录中的四个 Python 文件复制到 `runs/` 下新的同级空目录，再运行其中的 `run_round05.py`；入口首先核对本轮冻结源码。产品更新后建立对应新版本的验证，保留本轮原始记录。

本轮可交付设计侧进入第 6/6 轮；会话参数预检及最终全量验收尚未完成。

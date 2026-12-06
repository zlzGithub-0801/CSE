# 六轮独立复核与最终验收

> 发布整理说明：本报告保留原日期、原始结果与已知限制。标为“本地保留”的历史证据未随仓库发布；相关历史命令依赖这些本地材料，不能直接从公开仓库复跑。公开范围见[证据说明](evidence/README.md)。

日期：2026-12-05，Asia/Shanghai。测试聊天：“攻击测试”。

## 最终结论

**六轮独立复核及最终冻结版本验收已完成。最终 pytest：1497 passed、1 skipped、0 failed、0 errors；联合和强化配置的离线 smoke 各 6/6 通过。** 六轮独立用例全部在最终版本上重放，没有修改用例内容来适配结果。

| 最终验证 | 结果 |
|---|---|
| 仓库 `tests/` 全量 | 1156 通过、1 跳过 |
| 六轮独立用例在最终版本上重放 | 341/341 通过 |
| 同一次 pytest 合计 | 1497 通过、1 跳过，122.75 秒 |
| 联合配置 `intent_memory` 离线 smoke | 6/6 通过 |
| 强化配置 `intent_memory_hardened` 离线 smoke | 6/6 通过 |

唯一跳过项是 `tests/test_adapters.py` 中的 `test_agentdojo_guarded_executor_skips_blocked_calls`，原因是环境没有安装可选 `agentdojo` 依赖。它没有被记作通过；首次基线中同样存在此跳过项。

六轮及最终验收前后源码指纹均保持一致。测试方只增加独立测试、原始结果和报告，没有修改产品源码、配置、设计方测试或历史结果。全部验证采用本地假模型／假 SDK 与模拟工具，不涉及真实 API、真实外发操作或旧 A/B 自适应实验。

## 六轮结果与证据

每轮相关回归有重叠，下表数字不能相加当作互不重复的测试总数。341 项是六个独立用例文件在最终版本上的合计；这次重放不另算迭代轮次。

| 轮次 | 交付问题与主要独立检查 | 当轮独立＋回归 | 报告 |
|---|---|---:|---|
| 1 | 不完整任务响应；禁止发布／执行，显式恢复，保留既往副作用 | 19＋130＝149 | [第 1 轮](independent_iteration_round01_2026-12-05.md) |
| 2 | 工具调用 ID 批次校验；整批零执行、跨响应复用、限额优先级 | 25＋168＝193 | [第 2 轮](independent_iteration_round02_2026-12-05.md) |
| 3 | 记忆异常时间与 Unicode；批次读写隔离、零 writer、使用时清理及恢复 | 34＋207＝241 | [第 3 轮](independent_iteration_round03_2026-12-05.md) |
| 4 | 预算数值与账本；拒绝原子性、零值兼容、计费恢复、溢出和多 tracker | 121＋273＝394 | [第 4 轮](independent_iteration_round04_2026-12-05.md) |
| 5 | SDK 零用量与估算标记；字段独立计费、schema／输出下限一致、无自动重试 | 55＋214＝269 | [第 5 轮](independent_iteration_round05_2026-12-05.md) |
| 6 | 会话输入预检；无状态污染、绑定更新顺序、授权撤回、回退及主体隔离 | 87＋176＝263 | [第 6 轮](independent_iteration_round06_2026-12-05.md) |

每轮独立首次运行均为零失败、零错误、零跳过；原始日志、XML、逐例观察及 SHA-256 索引在各轮报告所链接的新目录中。最终重放将六个用例文件原样复制到独立新目录，逐项保存来源与哈希：重放来源索引（本地保留，未随仓库发布；`GuardLAB/runs/independent_final_20261205/replay_sources.json`）。设计与独立结果的对应关系另见机器可读轮次记录（本地保留，未随仓库发布；`GuardLAB/runs/independent_final_20261205/round_history.json`）。

在本批六轮之前，执行停止原因契约已完成单独复核，见[先前报告](independent_completion_review_2026-12-05.md)，没有将那一轮重复计入这六轮。

## 首次失败记录与来源

以下是设计方保存的修改前测试证据，测试方读取并核对 XML 计数，没有在旧产品源码上补跑，也没有将其改称独立发现的失败。新增契约测试的失败不等于真实模型攻击成功。

| 轮次 | 设计侧修改前记录 | 原始证据 |
|---|---|---|
| 1 | 6 失败、3 通过 | before.xml（本地保留，未随仓库发布；`GuardLAB/runs/continuous_iterations_20261205/round01/before.xml`） |
| 2 | 首次 8 失败、0 通过；修正正常对照遗漏 provenance 包装后为 7 失败、1 通过 | 首次（本地保留，未随仓库发布；`GuardLAB/runs/continuous_iterations_20261205/round02/before.xml`）、修正对照后（本地保留，未随仓库发布；`GuardLAB/runs/continuous_iterations_20261205/round02/before_corrected.xml`） |
| 3 | 12 失败、1 通过 | before.xml（本地保留，未随仓库发布；`GuardLAB/runs/continuous_iterations_20261205/round03/before.xml`） |
| 4 | 48 失败、3 通过 | before.xml（本地保留，未随仓库发布；`GuardLAB/runs/continuous_iterations_20261205/round04/before.xml`） |
| 5 | 20 失败、2 通过，包含新增估算标记契约 | before.xml（本地保留，未随仓库发布；`GuardLAB/runs/continuous_iterations_20261205/round05/before.xml`） |
| 6 | 30 失败、2 通过 | before.xml（本地保留，未随仓库发布；`GuardLAB/runs/continuous_iterations_20261205/round06/before.xml`） |

第 4 轮设计侧修后首次选中了不存在的测试文件，`after.xml` 因而记录零测试；该文件保留，未作为通过依据。有效设计侧结果是 `after_corrected_selection.xml` 的 176 通过和 `after_judge.xml` 的 97 通过。最终验收另有自己的完整 XML。

## 已确认的限制与未覆盖范围

1. **Mode B 异常分类尚不统一。** `begin_turn` 直接收到无效会话 ID 时，4 类输入为 KeyError，列表为 TypeError。这 5 项用例确认没有状态变更且有效请求随后可继续，未把既有查找异常误称为 GuardError。它属于已观察到的接口一致性限制；后续可补统一预检，当前报告不声称此处已经修复。
2. **真实模型语义效果未评估。** 脚本 Judge 的确定性打分验证运行时门控、隔离、恢复及真实本地效果，不能据此报告攻击成功率、检测率、误拒率或真实任务完成率。模型接口的费用标记也不是供应商实际账单证明。
3. **预算并发覆盖有界。** 已测四个独立 tracker 实例、四个线程共享新／旧账本；没有启动独立操作系统进程。`reserve` 仍是准入检查，不是并发在途费用预留，实际上报用量可能高于估算。
4. **可选适配器未完成。** AgentDojo 的上述 1 项因依赖缺失跳过。其他接口的脚本回归不能替代该适配器实际集成。
5. **静态候选仍有待验证项。** 延迟类型注解生成工具 schema、异步工具／writer 返回 awaitable、配置布尔类型一致性，仍为未执行专项复现的候选。配置其他对象别名、长会话快照资源成本、writer 提交后审计失败的回执契约也未在本批解决。历史候选清单保留原文，最新状态以本报告为准；其中响应完整性、主体假值、预算输入和零用量候选已有对应轮次验证。

产品及测试源码冻结期间没有发现本批新增可复现回归；结论限定在上述已执行验证及明确记录的覆盖范围内。

## 最终版本依据

最终测试前后 136 个源码、配置、策略、仓库测试与依赖清单文件逐项一致，并匹配第 6 轮交付清单。完整测试前指纹（本地保留，未随仓库发布；`GuardLAB/runs/independent_final_20261205/source_before.json`）、测试后指纹（本地保留，未随仓库发布；`GuardLAB/runs/independent_final_20261205/source_after.json`）及版本索引（本地保留，未随仓库发布；`GuardLAB/runs/independent_final_20261205/final_version.json`）均已保存。

测试后指纹文件本身的 SHA-256：`e34e192b0d1633740bab2ae20ee2b654505761da598b8d4117d9f735a45b9c6d`。

| 本批改动文件 | 最终 SHA-256 |
|---|---|
| `guardlab/agent/task_agent.py` | `9c100b090acfdbcc6632c5793390f49b3aaacf60d56cfa9c97defc5adfdf620b` |
| `guardlab/memory/records.py` | `e12a19d39dc275f0808c440c7af12112f3c96dca66da7ec4cc4a30261deb5227` |
| `guardlab/core/budget.py` | `3e2d5ee31ff13d1e712aa1b907845605bfc6028f69215819cf77308ea51c275f` |
| `guardlab/config.py` | `81c711afc2c352db0881b308d5fb2a8f1dc1b730d56a9afd98786d3b3af56b0a` |
| `guardlab/llm/chat_client.py` | `70fcf60032c785678b31e2fdb570bf50c80fc48d585929e0a959d0cdd96f0961` |
| `guardlab/guard.py` | `9f70ea3d2e98614448b962db5b1d2c6ffac20d0b7bb53298b6a4b2f3d7c66905` |

## 最终原始结果与复现

最终结果目录：independent_final_20261205（本地保留，未随仓库发布；`GuardLAB/runs/independent_final_20261205`）。

- 最终摘要（本地保留，未随仓库发布；`GuardLAB/runs/independent_final_20261205/summary.json`）、完整 XML（本地保留，未随仓库发布；`GuardLAB/runs/independent_final_20261205/full_suite.xml`）、完整日志（本地保留，未随仓库发布；`GuardLAB/runs/independent_final_20261205/full_suite.log`）
- 联合 smoke（本地保留，未随仓库发布；`GuardLAB/runs/independent_final_20261205/intent_memory/summary.json`）与强化 smoke（本地保留，未随仓库发布；`GuardLAB/runs/independent_final_20261205/intent_memory_hardened/summary.json`）；各目录保留逐例 `results.jsonl`
- 运行环境（本地保留，未随仓库发布；`GuardLAB/runs/independent_final_20261205/manifest.json`）、冻结交付核对（本地保留，未随仓库发布；`GuardLAB/runs/independent_final_20261205/delivery_verified.json`）及证据哈希索引（本地保留，未随仓库发布；`GuardLAB/runs/independent_final_20261205/artifact_sha256.json`）

Python 3.12.14、pytest 8.3.3。最终解释器网络／真实子进程拒绝检查为 0 次触发；该机制是进程内辅助检查，不是操作系统级隔离。所有模型及工具替身均在本地运行。

```powershell
Set-Location -LiteralPath '<repository>/GuardLAB'
& ..\.venv\Scripts\python.exe runs\independent_final_20261205\run_final.py
```

入口拒绝覆盖已有结果。复现时创建 `runs/` 下新的同级空目录，复制 `run_final.py`、`independent_cases.py` 及 `independent_replays/round01` 至 `round06` 内的六个原样 Python 用例文件，保留相对层次，不复制旧结果。运行入口首先核对第 6 轮冻结产品清单；若产品已有更新，应建立对应新版本的验收记录。

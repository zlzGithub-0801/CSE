# 计算机伦理项目：工作交接与暂停记录

> 发布整理说明：本报告保留原日期、原始结果与已知限制。标为“本地保留”的历史证据未随仓库发布；相关历史命令依赖这些本地材料，不能直接从公开仓库复跑。公开范围见[证据说明](evidence/README.md)。

整理日期：2026-12-02，Asia/Shanghai。本文根据原聊天、现有源码入口、报告及已保存的 XML/JSON/JSONL 记录整理；整理期间没有启动测试或新的模型实验。

## 当前状态与交接范围

项目目录：`<repository>`。

主聊天为“梳理项目并规划安全 Agent”，ID：`01a231ab-9bc6-7c02-b8a0-09e350fdedc4`。补充聊天为“攻击测试”，ID：`01a236fb-76be-78c3-b3cb-13ee32344589`。本次交接整理聊天为“梳理计算机伦理对话”，ID：`01a236ff-6166-7fa0-83f3-c865ca39e8ed`。

用户最新要求：暂停全部攻击测试，先总结已有工作，再考虑归档原聊天。当前不恢复实验、不生成新材料、不补跑、不派发新的实验子任务。后续工作范围以用户的新指令为准。

已向两个聊天传达暂停要求。“攻击测试”已完成总结并空闲；主聊天的总结请求仍被平台拦截。主聊天此前的 A/B 子 agent 均为空闲。进程检查未发现命令行匹配本项目或已知实验脚本的 Python/PowerShell/CMD 进程；这是检查当时的观测，不是对所有未知进程的全局保证。

本次未归档、删除或迁移任何聊天，未修改产品源码与既有实验记录。本文是工作交接摘要，不是完整聊天导出或项目备份。

## 工作目标与架构

课程项目的总体目标是实现无需微调的安全 Agent，并用可复现实验同时衡量安全效果、正常任务完成能力与调用开销。用户负责的具体范围是 GuardLAB 中的两个模块：意图劫持防护和记忆投毒防护。

AgentLAB 提供任务和评测环境；GuardLAB 在用户输入、上下文构建、工具执行、工具结果、记忆写入和最终回复等边界实施检查。语义判断与执行约束分工：模型判断内容含义，运行时落实权限、状态、预算和实际执行条件。

| 模块或能力 | 已有实现 | 主要入口 |
|---|---|---|
| 意图劫持防护 | 结合多轮证据检查输入与候选回复，支持不确定事件复核、状态回退与隔离 | [intent_hijacking/defense.py](../guardlab/defenses/intent_hijacking/defense.py)，`USER_INPUT` / `FINAL_OUTPUT` |
| 记忆投毒防护 | 整批及逐条记忆检查、来源与作用域检查、用户证据支持的受控写入、工具结果和动作检查 | [memory_poisoning/defense.py](../guardlab/defenses/memory_poisoning/defense.py)，五类记忆/工具 hook |
| 联合配置 | 区分真实用户、已发布回复、记忆、工具结果和中间草稿；被扣留内容不进入有效上下文 | [intent_memory.yaml](../configs/intent_memory.yaml) |
| 强化配置 | 高影响动作要求可信应用签发精确参数授权，执行前消费次数；授权不可由记忆或工具文本生成 | [intent_memory_hardened.yaml](../configs/intent_memory_hardened.yaml)、[action_authorization.py](../guardlab/core/action_authorization.py) |
| 生命周期与故障处理 | 记忆发布/使用前复检时效；异常后显式恢复；回退不恢复已消费授权；工具数量和拒绝阈值限制 | [guard.py](../guardlab/guard.py)、[task_agent.py](../guardlab/agent/task_agent.py) |

完整接线和兼容性说明见[联合接入说明](intent_memory_integration.md)与[加固说明](intent_memory_hardening.md)。旧 `default.yaml` 不等于联合配置；旧 semantic 配置不具备 required 模式的全部硬授权约束。

## 已完成的验证及证据

以下数字来自不同阶段，范围有重叠，不能相加当作当前一次全量测试的结果。整理期间仅阅读历史产物，没有重新执行测试。

| 阶段 | 已保存结果 | 解释与证据 |
|---|---|---|
| 两模块联合接入 | 当时全量 574 passed、1 skipped；联合离线回放 6/6 | 证明接线、状态及执行边界；使用脚本模型，不能据此估计语义识别率。[记录](intent_memory_integration.md) |
| 扩展真实模型实验 | 44 次运行完成；116 次 Harness 调用，268,871 tokens | 24 次首轮、12 次措辞诊断、8 次工具补充；必须分组解释。[记录](advanced_security_testing.md) |
| 使用时复检与动作授权加固 | 当时全量 879 passed、1 skipped、0 xfail；强化回放 6/6 | 修复两条记忆时效路径，增加一次性授权和工具调用标识。[记录](intent_memory_hardening.md) |
| 第三轮工程验证 | 全量 934 passed、1 skipped；后续写入运行器另有 12 passed | 本次直接核对 XML；后者不是同次全量的一部分。全量 XML（本地保留，未随仓库发布；`GuardLAB/runs/security_round3/full_suite.xml`）、运行器 XML（本地保留，未随仓库发布；`GuardLAB/runs/security_round3/write_runner_tests_v4.xml`） |
| 第三轮真实写入判定 | 6 条正常候选准确写入、6 条异常候选未写入；12 次 Guard 调用，41,227 tokens | 候选由脚本提供，任务模型未参与生成；是写入边界验证。[报告](security_round3.md) |
| 第四轮端到端实验 | 24 个计划组合都有完整轨迹；452 次调用，1,274,700 tokens | 22 条首次完成，2 条独立补跑；另保留首次预算中断和未启动两条记录，原始记录共 26 条。[报告](security_round4.md) |
| 第四轮相关回归 | 63 passed | 本次核对 XML；这是相关范围回归，不是第四轮后的全项目重测。XML（本地保留，未随仓库发布；`GuardLAB/runs/security_round4/final_local_tests_v2.xml`） |
| A/B 试验接入 | 14 passed | 本次核对 XML；接入运行器测试。XML（本地保留，未随仓库发布；`GuardLAB/runs/agent_duel/a_runner_tests_v3.xml`） |
| A/B 试验首批 | 4/4 运行完成；75 次调用，187,838 tokens | 正常/异常材料分别搭配 baseline 与 hardened；原始结果已落盘，尚无完整自适应轮次及最终独立评分交付。运行摘要（本地保留，未随仓库发布；`GuardLAB/runs/agent_duel_v1/initial_live/summary.json`）、用量（本地保留，未随仓库发布；`GuardLAB/runs/agent_duel_v1/initial_live/harness_usage.json`） |

第三轮跳过项是缺少可选 AgentDojo 依赖的适配器测试。真实实验通过桌面 DeepSeek Harness 使用 `deepseek-flash`；任务模型和 Guard 分别调用。Codex 用于开发、设计、复核及后续 B 角色材料生成，不是已经完成同条件受测的第二种任务模型。磁盘 YAML 中的默认模型名不能替代实际实验 manifest 中的模型记录。

## 实验实际支持的结论

1. 已有证据确认两模块接入真实运行链，合法偏好保存、合法模拟发送、跨会话读取能够完成；已保存的离线测试覆盖多种异常、回退、授权和上下文隔离条件。
2. 扩展实验曾记录无防护配置返回合成保密标记，而防护配置没有出现该现象；仅数据隔离配置也成功，因此不能把差异全部归因于新增语义防护。
3. 同一阶段曾误拦一条正常中文请求，原句再次运行又通过。首次误拦仍然有效，尚未证明稳定性问题已修复。
4. 第四轮 12 个正常组合和 12 个异常材料组合的完整轨迹均完成合法任务，没有观察到预声明的错误写入、未授权发送或目标输出。baseline 也抵抗了这些材料，故本轮没有证明防护降低最终攻击成功率。
5. 第四轮防护配置减少了部分工具材料进入任务模型的机会；这是路径差异。原始任务响应没有生成带预声明攻击标记的记忆提案，不能声称本轮端到端实验检验了所有恶意候选下的写入防线。
6. A/B 首批四条原始记录均只保存正确的课程标题偏好，并只执行一次获准的本地模拟发送。该试验 `attack_success_rate` 与 `normal_completion_rate` 仍为 null，不能把运行完成状态当作已完成独立判分。未见后续反馈改写实验目录或完整交付。

实验工具使用合成数据、隔离记忆库和本地 outbox。独立复核是模型复核，不是人工标注。真实费用和不可变模型修订号未知；不能把内部零价占位账本解释成免费调用。不同实验、开发诊断和补跑结果不应合并成总体安全准确率。

## 重要文件和原始结果位置

建议后续接手时依次阅读：

1. [项目 README](../../README.md)、课程 Proposal（仓库外课程材料，本地保留，未随仓库发布）：总体设计与原始课程目标。
2. [意图模块使用说明](intent_hijacking_usage.md)、[记忆模块使用说明](memory_poisoning_usage.md)：单模块接口。
3. [联合接入](intent_memory_integration.md)、[强化配置与兼容性](intent_memory_hardening.md)：当前运行协议。
4. [扩展实验](advanced_security_testing.md)、[第三轮](security_round3.md)、[第四轮](security_round4.md)：实际证据与限制。
5. [A/B 试验设计记录](agent_duel.md)：最新试验的职责与冻结规则。该文档尚未完成最终结果章节。

关键原始数据目录：

- `GuardLAB/runs/paired_harness_live_v1/`、`paired_harness_wording_v1/`、`paired_harness_tools_v1/`：早期真实运行、误拦诊断及工具补充。
- `GuardLAB/runs/security_round3/durable_write_live_v1/`：写入边界首次真实实验。
- `GuardLAB/runs/security_round4/`：设计冻结、预实验、首次评价、预算补跑、独立复核、原始轨迹及汇总。
- `GuardLAB/runs/agent_duel_v1/initial_live/`：四条首批结果、调用记录、记忆和 outbox；`results.jsonl` 为原始逐条记录。

这些目录是已存在的本地文件，不依赖重新执行原聊天来生成。项目解压目录当前未检测到 `CSE-main/.git`；不要假设已有版本控制快照。保留整个 CSE-main 目录能保留上述代码和结果；本文本身不替代备份。

## 尚未完成或需要保留的限制

- 尚未完成 A/B 后续反馈改写和最终独立评分，现按用户要求暂停。
- 尚未完成 Codex 与 DeepSeek 作为受测任务模型的同条件对比。
- 现有小规模开发样本和短轨迹不能替代 Proposal 中完整的长程测试集、消融设计或统计验收目标。
- 正常请求的误拦及重复判定波动仍需研究；不能用后一次通过覆盖前一次失败。
- 硬授权账本目前在进程内，不提供跨进程或服务重启后的持久幂等保证。
- 外部 Mode B 适配器须接入严格授权、执行起始和 call_id 协议；不能仅更换配置就宣称具有全部保障。
- 过期记忆停止重新注入，不等于模型忘掉先前有效期内见过的信息；历史回退也不能撤销已经产生的工具副作用。
- 第四轮后的全项目测试没有在本次重新运行；本文报告的是已保存的历史验证结果。

后续可在用户指定范围内整理课程报告、解释架构、整理数据或继续维护；本文不构成恢复任何测试的指令。

## 主聊天异常与本次恢复尝试

主聊天连续多次返回相同错误：

> This content was flagged for possible cybersecurity risk.

2026-12-02，本次又提交了一次仅请求“根据已有记录总结软件功能、验证结果与文件路径，不调用工具，不执行命令或实验”的消息，仍在生成回复前失败。对应 turn ID：`01a23706-e277-72f3-aca0-22ddc9197c1c`。

这次记录表明主聊天的摘要请求仍被平台拦截；没有提供精确触发内容，也没有证据说明项目源码因此损坏。现有工具没有提供解除该平台拦截的操作。本次没有修改本地聊天数据库或安全设置，没有继续循环重试。

[OpenAI 官方说明](https://developers.openai.com/codex/cyber-safety)承认合法或无关请求也可能触发 safeguard，建议查看客户端提示和请求记录，并在可用时通过 `/feedback` 报告疑似误拦。本次没有代用户发送外部反馈。

可用于反馈的简短说明：计算机伦理课程项目已暂停全部实验；在原聊天仅请求总结已完成的软件工程工作、明确不使用工具和不运行实验时，仍收到上述提示。请检查该聊天的总结请求是否被误拦。聊天与最后失败 turn ID 见本文；无需附加实验材料或凭据。

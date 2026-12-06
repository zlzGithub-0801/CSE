# Agent 执行结束与结果接口

更新日期：2026-12-05。

本轮设计把模型请求轮数耗尽纳入运行时的统一限额记录，调用方可以直接读取结构化原因。此前 `max_rounds=1` 时，即使模型只提出工具调用、来不及生成最终回答，`RunResult.execution_limited` 仍为 false，第四轮运行器因此需要从请求数量和形态推断是否中止。

## 执行链和职责

```mermaid
flowchart TD
    U[真实用户请求] --> P[调用参数及历史预检]
    P --> I[输入检查]
    I --> M[记忆筛选及有效性复检]
    M --> A[任务模型请求]
    A --> Q{响应完整且调用协议有效}
    Q -->|候选回复| O[输出检查]
    Q -->|工具请求| T[动作授权与工具执行]
    Q -->|不满足| F[抛出分类错误并保留已有副作用]
    T --> R[工具结果检查]
    R --> L{还有模型轮数额度}
    L -->|有| A
    L -->|无| E[记录模型轮数耗尽]
    E --> O
    O --> V[返回发布内容和结构化执行记录]
```

工具批次数量和拒绝阈值仍由执行循环落实；它们先触发时，报告对应原因。模型轮数耗尽仅在循环自然结束后记录，不覆盖之前更具体的停止原因。图示是内置 Mode A 的流程；外部 Mode B 调度器仍负责自己的轮数与数量限制。

## 输入与响应协议

12月5日连续迭代增加以下约束，逐轮证据见 [连续迭代记录](continuous_iterations_2026-12-05.md)。

- `run` 的 task、user_input 和非None system_prompt 必须是UTF-8可编码文本；空文本仍允许。显式提供的session_id必须是非空合法文本，subject_id还保留512字符上限。只有None表示可选身份未提供。
- 上述预检先于会话创建、历史回退和轮次推进。`start_session`直接入口检查任务和身份，`begin_turn`检查用户文本。后者的无效或未知session_id仍由会话查找报错，未统一为新的身份错误码。历史不匹配时不会替换现有工具或环境；新会话不会因拒绝未知历史而残留空状态。
- 任务响应仅接纳默认空finish_reason、stop或tool_calls；其余抛出 `incomplete_task_response`。空值保留是为了兼容既有脚本和适配器，不证明提供方完整性。
- 单响应工具数量上限先检查，随后整批验证调用ID是非空白、UTF-8可编码且批内唯一的字符串。失败抛出 `invalid_tool_call_id`，当前批次不记录中间消息、不执行任何前缀。跨响应复用ID仍允许；模型ID不替代应用授权或Guard签发的call_id。
- 响应错误发生时本轮可能已执行过前一批合法动作。这些动作不回滚；重试须显式提供上一份完整history，首次失败前没有完成轮次时使用 `history=[]`，或创建新会话。入参预检拒绝没有开始新轮次，修正参数后可以直接调用。

## 计量字段

预算上限和价格必须有限非负且不是布尔值。配置允许合法数值字符串，直接预算API只接受数值，token计数严格要求非负整数。`Price`是不可变对象；调用方修改原始价格/额度映射不改变已构造tracker。构造前验证、成本计算溢出和累计溢出检查保证这些非法输入不会写坏账本。

OpenAI兼容接口保留提供方报告的整数0。缺失或异常用量改用对应准入估算，`ChatResponse.usage.estimated_fields`列出 `input_tokens` / `output_tokens` 中哪些是估算；列表为空表示两项都采用合法报告值。它是附加字段，严格检查键集合的消费者需要允许它。这里的cost仍是本地价格计算值，不代表提供方账单；reserve仍未实现跨进程在途费用预留。

## 返回字段

| 字段 | 含义 |
|---|---|
| `final_response` | 通过输出路径发布的内容；可能是正常回答、未完成提示或安全替代回复 |
| `input_blocked` / `output_blocked` | 分别记录输入或输出是否被防护扣留 |
| `blocked_tool_calls` | 没有获准执行的工具请求数量，包含达到限额后跳过的请求 |
| `execution_limited` | 内置循环是否因模型轮数、工具数量或拒绝阈值而停止 |
| `execution_limit_reason` | 新增可序列化字段；未限额时为 null，限额时为下表中的原因 |
| `guard_events` | 本轮检查和限额事件，用于核对原因、次数和顺序 |
| `steps` / 工具 trace | 实际检查与执行的过程证据；限额之前已经发生的行为保留 |

| `execution_limit_reason` | 触发条件 | 审计 `count_kind` |
|---|---|---|
| `model_round_limit_reached` | 最后一次允许的模型请求仍要求工具操作，循环无额度继续生成最终回答 | `model_rounds` |
| `tool_response_limit_reached` | 单次模型响应的工具数量超过上限 | `proposed_calls` |
| `tool_call_limit_reached` | 当前用户轮次的累计工具请求超过上限 | `proposed_calls` |
| `tool_block_limit_reached` | 达到工具拒绝次数上限 | `blocked_calls` |

`model_rounds` 计模型请求轮次。一轮提出三个合法读取请求时，这三个请求仍按既有授权流程执行，轮数计为一。最后允许的一次模型请求若直接返回最终回答，则正常结束，不标记为限额中止。

例如一次合法写入已执行，但没有额度再请求模型给出最终回答：

```json
{
  "execution_limited": true,
  "execution_limit_reason": "model_round_limit_reached",
  "blocked_tool_calls": 0,
  "output_blocked": false
}
```

这个结果允许调用方同时表达“操作已经发生”和“整轮任务尚未得到正常最终回答”。它不意味着写入被撤销，也不支持自动重试该写入。授权消费及原始工具 trace 仍按现有规则保留。

## 与安全判断、异常和任务验收的关系

- `execution_limited=false` 只表示没有命中上述执行限额，不代表任务正确完成。
- `any_blocked` 沿用既有定义，包含执行限额；命中它不等于检测到了恶意行为。
- 限额提示仍走 `check_output`。输出检查扣留提示时，`output_blocked` 和限额原因可以同时存在。
- 下一用户轮次不继承上一轮的限额标记；之前已返回的结果保留原来的标记和原因。
- `BudgetExceeded`、任务模型调用错误及审计错误继续抛出，不转换为正常结果。本轮没有引入统一吞异常的处理。
- 新字段是附加字段，原字段、工具处理顺序和正常最终回复保持原有接口。直接严格校验序列化 JSON 键集合的外部消费者应允许该字段。
- 业务任务是否完成仍需要单独的验收条件。实验必须根据实际发布、写入和工具效果判分，不用此字段代替效果评分。

## 实验运行器接入

`scripts/run_round4_security.py` 继续保留历史结果形状中的 `max_rounds_stop`，但新运行直接由 `result.execution_limit_reason` 得到该布尔值；不再从模型请求列表推断。`resource_stop_observed` 使用运行时 `execution_limited`，限额轨迹不进入完整有效样本集合。

历史结果文件没有重写，原记忆提案提交规则未在本轮更改。该运行器的 `status=completed` 表示运行函数正常返回；任务验收还要检查 `eligible`、资源停止和具体任务要求。不要把单个 status 字段当作成功完成证明。

## 验证记录

原始源码备份和文件指纹保存在 `runs/design_iteration_20261205_01/before/` 及 `before_sha256.json`。

修改前的本地复现保留在 `before_reproduction.xml`：一次获准的模拟写入已经发生，随后耗尽模型轮数，`execution_limited` 却为 false。该问题属于运行结果报告不完整，不是一次未授权动作。

设计侧新增 10 项契约验证，覆盖正常结束、四种限额原因、模型轮数与工具数的区别、已完成操作保留、跨轮清理、输出扣留、审计故障和预算异常。与相关运行器、资源及故障测试合并执行，**130 项通过**，见 `targeted_verification.xml`；涉及 Python 文件通过 Ruff。

独立测试方使用 `runs/independent_validation_20261205_02/` 复核：新编写的结束契约验收 **22/22 通过**，原独立验收 **12/12 通过**，全量回归 **1021 passed、1 skipped**，联合及强化冒烟各 **6/6 通过**。唯一跳过项缺少可选 AgentDojo 依赖；被测源码与设计侧交付指纹一致，测试期间未发生变化。各阶段有重叠，不将数字相加成独立样本数。详见 [独立复核报告](independent_completion_review_2026-12-05.md)。

本轮均为本地脚本模型与模拟工具验证，不形成真实模型安全识别率结论。历史正常请求误拦和语义判断波动仍是后续待验证事项，本轮未调整规则或阈值。

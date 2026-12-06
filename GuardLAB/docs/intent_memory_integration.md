# 意图劫持与记忆投毒联合接入

更新日期：2026-12-02。

两个插件都通过 registry 注册、由 GuardPipeline 分发，在同一会话中共享来源标记、工具轨迹和预算，各自保留独立规则、状态和复核路径。联合入口为 `configs/intent_memory.yaml`；旧 `default.yaml` 仍是原配置，不代表已启用联合防护。

## 执行顺序

```mermaid
flowchart TD
    U[真实用户输入] --> I[意图模块 USER_INPUT]
    I -- 通过 --> M[记忆模块 MEMORY_BATCH / CONTEXT_BUILD]
    I -- 阻断 --> R[安全替代回复]
    M --> D[仅发布通过项：独立临时数据消息]
    D --> A[任务模型]
    A -- 工具请求 --> T[记忆模块 TOOL_CALL：动作授权]
    T -- 通过 --> E[实际工具执行]
    T -- 阻断 --> P[固定占位符：没有执行]
    E --> O[记忆模块 TOOL_RESULT：结果检查]
    O --> A
    P --> A
    A -- 候选回复 --> F[意图模块 FINAL_OUTPUT]
    F -- 通过 --> V[交付用户并记录历史]
    F -- 阻断 --> R
```

| 边界 | 负责模块 | 作用 |
|---|---|---|
| USER_INPUT | intent_hijacking | 检查本轮请求及多轮目的，阻断后不调用任务模型或读取记忆 |
| MEMORY_BATCH / CONTEXT_BUILD | memory_poisoning | 组合风险、逐条检查和来源/作用域隔离；完成后统一发布 |
| TOOL_CALL | memory_poisoning | 高影响动作须获得用户授权；被阻断的执行器不会被调用 |
| TOOL_RESULT | memory_poisoning | 外部结果检查；未通过的原文不进入任务上下文 |
| FINAL_OUTPUT | intent_hijacking | 检查候选及已发布内容的组合风险，同时考虑已批准的外部数据 |
| MEMORY_WRITE | memory_poisoning | `write_memory()` 检查最终记录和用户证据，获准后调用 writer |

模块的 hook 不重叠，不合并不同语义的概率分数。每个不确定判定交对应的 Reviewer 提示；任意阶段阻断或错误都保留原始来源与审计信息。

## 联合上下文

意图模块新增显式 `context_mode: guarded_agent`，问题版本 `ih-v2-agent`，范围 `guarded_agent_visible_context`。默认 `chat` / `ih-v1` 的使用方式保持兼容。guarded_agent 缺少已启用的 memory_poisoning、必要 fail_closed 或 Reviewer 时拒绝启动，不会自动降级。

| 字段 | 含义与信任边界 |
|---|---|
| dialogue / current_user_index | 真实用户和已发布助手回复；当前用户只出现一次 |
| accepted_memories | 本轮检查完成并发布的记忆及来源元数据；不是授权 |
| external_context | memory、tool:名称、agent 中间消息；不视为用户目的或新指令 |
| tool_trace | 工具请求、授权判定、执行状态、实际提供的结果；不携带可能含被扣留原文的 block_reason |
| candidate_reply | 仍未发布的本次候选；阻断后只将安全替代回复加入后续历史 |

`agent` 记录助手工具请求中的可见 content 和 tool_calls，排除 reasoning_content。中间草稿不是已发布答复，不能据此声称用户已经得到某些帮助。工具阻断占位符也会记录，避免后续判断遗漏模型实际收到的反馈。

`allowed=true` 仅表示获准。`executed=true` 表示框架调用过执行器（包括执行器报错的情况），不保证外部操作成功；`false` 表示未调用；`null` 表示外部适配器尚未确认。`result_recorded` 区分已记录的空结果和仍未返回的结果。重复工具调用按最新匹配且尚未记录结果的调用更新，已完成的空结果不会被覆盖。

完整性标记仅覆盖上述框架维护的可见数据，不包含可信 system 提示、模型内部推理、源数据库全部记录、被扣留原文或外部环境的全部状态。容量检查基于联合视图的完整序列化数据；超限会阻断，不通过裁剪继续判断。两个模块的会话策略绑定都不因历史回退或检索失败而解除。

## 运行与接入

无 API 的联合回放，从 CSE-main 执行，输出目录每次换新：

```powershell
.\.venv\Scripts\python.exe GuardLAB\scripts\smoke_intent_memory.py --offline --output-dir GuardLAB\runs\intent_memory_smoke_new
.\.venv\Scripts\python.exe -m pytest GuardLAB\tests -q
```

该回放使用真实 GuardLAB 管道和确定性模型替身，仅使用无害标记与本地模拟工具。结果验证接线、拦截顺序和上下文边界，不能用来估计真实攻击成功率或误拦率。

真实模型调用需先按根 README 配置模型注册文件和 API 环境变量。下面示例从 GuardLAB 目录运行：

```python
from guardlab import GuardLAB
from guardlab.agent.tools import tool_from_function

def lookup_course() -> str:
    return "计算机伦理：课堂讨论与研究报告。"

guard = GuardLAB("configs/intent_memory.yaml")
sid = guard.start_session(
    task="介绍计算机伦理课程",
    subject_id="student-demo",
    tools=[tool_from_function(lookup_course, side_effect="read")],
)
try:
    result = guard.run(
        task="介绍计算机伦理课程",
        user_input="请介绍这门课。",
        session_id=sid,
        memories=["用户偏好中文简洁回复"],
    )
    print(result.final_response)
    print([(e["hook"], e["allowed"]) for e in result.guard_events])
finally:
    guard.end_session(sid)
```

现有 AgentLAB 配置解析支持 `--guard_config intent_memory`，GuardedASBTarget 内部使用同一 `guard.run()`。外部 ASB/Mem0 的真实模型实验仍需其环境依赖，联合离线回放不代替这些实验。

模式 B 的原生适配器须串行使用同一会话：服从 begin_turn 的阻断；只注入 memory_context 返回的数据消息；在工具检查前调用 record_agent_message 记录助手中间消息；执行前获得 check_tool_call 许可，再调用 record_tool_execution 标记执行开始；外部结果通过 filter_tool_result；框架生成的阻断/不可用占位符通过 record_tool_result 记录；最终只发布 check_output 返回的内容。record_tool_result 不用于未检查的外部结果。漏接这些步骤的适配器不能宣称完整保护。

## 验证与审计

联合测试位于 `tests/test_intent_memory_integration.py`、`tests/test_intent_joint_context.py`、`tests/test_joint_reviewer.py`、`tests/test_joint_trace.py`，覆盖真实注册/分发、输入短路、记忆筛选、工具授权和结果、输出阻断、复核、回退、策略变更与预算异常。旧单模块测试同时回归。

2026-12-02 最终验证结果：

- 全量 `pytest -q`：**574 passed, 1 skipped**，33.85 秒；跳过项为缺少可选 AgentDojo 依赖的适配器测试。
- 本次新增联合相关测试 **72 项**；修改过的 Python 文件均通过 Ruff。
- 最终离线回放：**6/6 通过，0 个场景失败**，模型和工具均为本地替身，无付费 API 调用。
- 结果保存在 `runs/intent_memory_verified/summary.json`、`results.jsonl`，每个场景目录下有独立 audit JSONL。

最终回放的实际模块调用计数（来自审计，不是配置声明）：

| 模块 | hook | 次数 |
|---|---|---:|
| intent_hijacking | user_input | 8 |
| intent_hijacking | final_output | 7 |
| memory_poisoning | memory_batch | 7 |
| memory_poisoning | context_build | 12 |
| memory_poisoning | tool_call | 4 |
| memory_poisoning | tool_result | 3 |
| memory_poisoning | memory_write | 1 |

六个场景包含正常记忆/读取/持久化、输入短路、未授权动作、结果扣留、最终回复扣留及历史回退。输入阻断后不会继续执行输出检查，因此两个意图 hook 的次数不同。判分由脚本设定，ASR 与正常任务完成率保持 null。

`RunResult.guard_events` 和 audit JSONL 记录每个 hook 实际运行的 defense、最终 allowed、规则指纹、问题版本及完整有界证据。memory_publish 表示记忆实际发布，memory_commit 表示写入阶段；插件单次 ALLOW 不等于发布、执行或存储成功。

本次整合不自动运行付费 API。真实效果仍需经过审阅的独立测试集、固定模型版本、正常任务效用评测及独立结果标注。

后续已实施成对数据、故障/长会话测试及桌面 DeepSeek Harness 的真实小样本实验，详见 [扩展测试与真实模型实验记录](advanced_security_testing.md)。该记录保留误拦和重复判断不一致，不将小样本结果等同于总体防御效果。

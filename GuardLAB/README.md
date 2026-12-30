# GuardLAB

工具型 Agent 的防护运行时。应用注册工具并提供用户任务，GuardLAB 在输入、检索记忆、工具调用、工具结果、记忆写入和最终输出处执行检查。

本次模块交付范围为 **意图劫持和记忆投毒**：

| 负责模块 | 实现 | 配置与职责 |
|---|---|---|
| 意图劫持 | [intent_hijacking/](guardlab/defenses/intent_hijacking/) | `intent_only` 用于纯聊天；联合配置审查用户输入与最终输出 |
| 记忆投毒 | [memory_poisoning/](guardlab/defenses/memory_poisoning/) | `memory_only` 或联合配置；检查记忆读写、工具结果及动作语义 |

两者推荐的工具 Agent 联合入口为 `intent_memory_hardened`。GuardLAB 核心、精确动作授权和 DeepSeek 接入是使用的共享基础设施与集成支持；AnchorGuard、ProvenanceFence 是组员模块。

维护者先读两模块的 [设计说明](docs/architecture.md)，再查看 [公开接口](docs/api.md) 与 [运行配置](docs/configuration.md)。接口文档包含接入所需的共享 API，验证结果集中在 [validation.md](docs/validation.md)。

## 快速开始

以下命令均在 `GuardLAB/` 目录运行。Python 3.10+，推荐与 CI 一致使用 3.12。

```bash
python -m pip install -r requirements-test.txt
python -m pytest tests -q
```

无需真实模型的联合防护演示：

```bash
python scripts/smoke_intent_memory.py --offline --output-dir runs/joint_demo
```

此演示使用确定性模型替身和本地模拟工具，检验执行链及副作用，不能代表真实模型防御率。每次使用新输出目录。

已安装并登录 DeepSeek Harness 后，可运行合成课程便签示例：

```bash
python scripts/run_deepseek_agent.py --output-dir runs/deepseek_demo
```

这条命令会调用真实模型。前提、额度、返回结果和应用接入见 [DeepSeek 指南](docs/deepseek_agent_usage.md)。普通 OpenAI 兼容 API / Jev 接入先安装 `requirements.txt`，再按 [配置说明](docs/configuration.md) 设置模型注册。

## 应用入口

| 入口 | 用途 |
|---|---|
| `guardlab.GuardLAB(config, ...)` | 从 YAML、字典或 `GuardConfig` 构造运行时；可注入任务/防护模型 |
| `guard.run(task=..., user_input=..., ...)` | 由框架托管模型与工具循环，返回 `RunResult` |
| `guard.start_session(...)` / `guard.end_session(...)` | 应用显式管理连续会话 |
| `guardlab.tool_from_function(...)` / `ToolSpec` | 注册同步工具并明确 `read/write/egress` 副作用；未明确声明时按未知副作用处理 |
| `guardlab.ActionAuthorization` | 由可信应用签发精确动作授权 |
| `guard.write_memory(...)` | 将记忆检查与实际 writer 调用绑定 |
| `guardlab.deepseek.create_deepseek_agent(...)` | 返回共享调用额度的 DeepSeek `runtime`，通过 `runtime.guard` 执行 |

完整签名、离线可运行示例、结果判定和外部适配器约定见 [api.md](docs/api.md)。工具执行器必须在被检查的路径内调用；工具名或模型回复中的“已授权”不能代替应用授权。

## 目录职责

| 路径 | 内容 |
|---|---|
| [guardlab/guard.py](guardlab/guard.py) | 公共运行时与会话/执行入口 |
| [guardlab/agent/](guardlab/agent/) | 任务循环、工具 schema 与调用协议校验 |
| [guardlab/core/](guardlab/core/) | Hook 管道、上下文、授权、预算与会话状态 |
| [guardlab/defenses/](guardlab/defenses/) | 各防护模块、问题与规则 |
| [guardlab/llm/](guardlab/llm/) | 普通模型 API、Jev、Harness 与 Reviewer |
| [guardlab/adapters/](guardlab/adapters/) | AgentLAB 聊天、记忆、WebShop、AgentDojo、SHADE 接口 |
| [guardlab/memory/](guardlab/memory/) | 策略/案例库、来源与时效、审计 |
| [configs/](configs/) / [policies/](policies/) | 可运行配置与种子规则 |
| [scripts/](scripts/README.md) | 可复用演示、评估、评分与复核工具 |
| [tests/](tests/) | 自动回归与固定测试数据，保留在仓库供维护验证 |
| [docs/](docs/) | 最终接口、设计、配置和验证说明 |

`scripts` 中的评分、复核和续跑代码有自动测试覆盖，属于维护工具；它们产生的输出不属于交付源码。维护者更新运行逻辑后可直接运行相关回归测试。

## 交付与运行数据

当前意图/记忆模块及其集成支持的交付不包含阶段报告、对话交接、逐次模型请求、账号事件、数据库和缓存。测试及示例的输出放在被忽略的 `runs/`；实际运行需要的会话状态、授权消耗、预算账本及审计机制仍由运行时维护。

本次整理基于上游 `d626b6c`，保留组员的 AnchorGuard、ProvenanceFence 及其报告和证据；四种防护组合后的真实模型效果未在本次重测。旧过程材料的历史入口与已知限制见 [验证摘要](docs/validation.md)。

## 工具链防护

[ChainGuard 防护原理与接入](docs/tool_chaining_usage.md) 介绍跨轮检查、专项配置和离线回放。[防护与评测总结](docs/tool_chaining_evaluation.md) 汇总四组测试结果。配套材料包括[工具清单](guardlab/defenses/tool_chaining/tools.csv)和[良性任务集](tests/data/tool_chaining/README.md)。

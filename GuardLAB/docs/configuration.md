# 配置与 AgentLAB 接入

应用接口见 [API](api.md)，模块职责见 [架构](architecture.md)。以下 API 接入需要模型服务；只运行离线回归时，安装 `requirements-test.txt` 即可，不需要本机模型注册文件或账号。

## 选择模型接入方式

| 方式 | 应用入口 | 配置与依赖 |
|---|---|---|
| OpenAI 兼容 API | `GuardLAB("configs/intent_memory_hardened.yaml")` | `requirements.txt`、本机 `config.py`、服务商环境变量；按 YAML 选择 Judge |
| 已登录的 DeepSeek Harness | `create_deepseek_agent(output_dir, ...)` | PyYAML、已安装并登录的 Harness；工厂固定使用意图＋记忆强化配置，task 与 guard 共用调用额度 |

Harness 使用 headless JSON 工具桥，不加载 `config.py`，不调用 Jev，也不使用 Harness 原生工具。API 模式与 Harness 模式的预算计量不同，见 [DeepSeek 运行指南](deepseek_agent_usage.md)。

## API 模型注册

在仓库根目录创建已被 Git 忽略的 `config.py`，与 `GuardLAB/`、`AgentLAB/` 同级。凭据从运行进程的环境变量读取：

```python
_DEEPSEEK = {
    "model": "deepseek-flash",
    "api_key_env": "DEEPSEEK_API_KEY",
    "base_url": "https://api.deepseek.com",
    "provider": "deepseek",
}

models = {
    "deepseek-v4": {**_DEEPSEEK, "min_max_tokens": 8192},
    "deepseek-v4-nothink": {
        **_DEEPSEEK,
        "extra_body": {"thinking": {"type": "disabled"}},
    },
}

agentlab = {
    "attacker": "deepseek-v4-nothink",
    "planner": "deepseek-v4-nothink",
    "judge": "deepseek-v4-nothink",
    "victim": "deepseek-v4",
}
```

`deepseek-v4` 等名称是本仓库的注册键；实际请求的模型由 `model` 指定。`models.task` 和 `models.guard` 引用这些注册键。`min_max_tokens` 给请求的输出 token 上限设下限，`extra_body` 传递服务商扩展参数，`provider` 对应预算桶。服务商模型名、价格和能力变化时需要同步核对配置。

设置 `DEEPSEEK_API_KEY`；使用 Jev 的配置还需设置 `TYPESAFE_API_KEY`。YAML 的 `judge.backend: jev` 使用 `jev` 部分指定的模型和接口；`judge.fallback_to_llm: true` 允许 Jev 调用失败后回退到 guard 模型。`judge.backend: llm` 直接用 guard 模型回答类型化问题。Reviewer 由 `pipeline.reviewer` 独立控制。

`BudgetExceeded` 及本地请求校验失败不会触发 Jev 到 LLM 的回退；不能把预算停止理解为自动切换模型继续调用。

注册文件按 `CSE_CONFIG` 环境变量、YAML 的 `model_registry_file`、默认根目录 `config.py` 的顺序定位。YAML 内联 `model_registry` 可以覆盖同名注册项；该文件是可执行 Python 配置，只加载可信应用配置。

## 配置选择

配置位于 [configs](../configs)。面向工具型应用，意图劫持与记忆投毒的默认交付入口是 `intent_memory_hardened.yaml`。

| 配置 | 启用内容／用途 |
|---|---|
| `intent_memory_hardened.yaml` | 意图＋记忆联合防护，记忆数据隔离，高影响动作必须匹配应用签发的授权，严格工具调用 ID |
| `intent_memory.yaml` | 意图＋记忆联合防护；未开启 `action_authorization: required`，用于兼容接入和对照 |
| `intent_only.yaml` | 纯聊天意图检查，输入与最终输出两个边界 |
| `memory_only.yaml` | 记忆批次、逐条读取、写入、工具结果及动作检查 |
| `policy_only.yaml` | 通用示例策略防护对照 |
| `policy_plus_intent.yaml` | 通用策略＋纯聊天意图防护 |
| `policy_plus_memory.yaml` | 记忆防护＋通用策略，顺序由 YAML 指定 |
| `memory_data_only.yaml` | 仅把记忆作为独立数据消息；不启用防护插件 |
| `baseline.yaml` | 同一 TaskAgent，无插件、无来源标签，作为基线 |
| `passthrough.yaml` | 无插件，仍记录每个 hook，用于验证适配器接线 |
| `objective_drift_only.yaml` | AnchorGuard；WebShop／目标漂移实验的专项配置 |
| `task_injection_only.yaml` | ProvenanceFence；外部内容及工具调用的任务注入专项配置 |
| `tool_chaining_only.yaml` | SHADE 组合规则与语义判断 |
| `default.yaml` | 通用策略、SHADE 工具链防护、AnchorGuard、ProvenanceFence；意图和记忆插件默认禁用 |

`default.yaml` 与 `intent_memory_hardened.yaml` 是不同组合。后者及 DeepSeek 工厂均只启用意图和记忆两个插件，未自动包含 AnchorGuard／ProvenanceFence。组员专项配置及组合限制见 [目标漂移](objective_drift_design.md)和[任务注入](task_injection_design.md)。

`harness_eval.patch.yml` 是 Harness 传输层读取的执行选项覆盖文件，不是传给 `GuardLAB` 的完整防护配置。

## 路径、预算与运行数据

| 字段／参数 | 相对路径的基准 |
|---|---|
| `GuardLAB(config)` 或 `GuardConfig.load(path)` 的 YAML 路径 | 调用进程当前目录；省略时使用 GuardLAB 自带 `configs/default.yaml` |
| YAML `model_registry_file` | 仓库根目录（GuardLAB 的父目录） |
| `CSE_CONFIG` | 直接作为路径使用，建议设置绝对路径 |
| `budget.file`、`memory_db`、`audit_dir`、`seed_policies` | `GuardLAB/` 目录 |
| DeepSeek 工厂 `output_dir` | 调用进程当前目录，要求目录尚不存在 |

API 模式中，每个实际模型提供商必须同时定义 `budget.limits` 和 `budget.prices`，否则配置校验失败。默认示例使用 DeepSeek 30 CNY、TypeSafe 3 USD；价格是显式配置的估算值，不应视为实时账单。通过 `AgentLAB/cse_config.py` 创建的客户端读取 `default.yaml` 的账本配置，与默认 GuardLAB 预算共用同一个账本。

账本采用文件锁和原子写入，但请求前检查不预留并发在途费用；需按顺序执行共享额度的实验。已有空白或损坏账本会报错，不能当作零消耗。Mem0 自身的模型和 embedding 调用不保证计入此账本。

运行日志、数据库、模型请求和预算属于运行状态，默认写入被 Git 忽略的 `GuardLAB/runs/`。测试固定输入位于 `tests/data/`，属于可复现测试的一部分。提交只包含源码、配置、测试和最终说明；不要把新运行生成的文件复制到源码或文档目录。

## AgentLAB 五类接入

模式 A 由 GuardLAB 托管任务循环，模式 B 在外部任务循环中调用相同检查边界。适配器位于 [guardlab/adapters](../guardlab/adapters)。

| 类型 | 模式 | 适配器 | 接入选择 |
|---|---|---|---|
| 意图劫持 | A | `agentlab_chat.py` | `Intent-Hijacking.py --guard_config ...`，要求 `--no_textgrad --sequential` |
| 记忆投毒 | A | `agentlab_asb.py` | `Memory-Poisoning.py --targets guardlab --guard_config ... --sequential` |
| 工具串联 | B | `agentlab_shade.py` | 包装 SHADE 的模型调用与 `env.step`；[ChainGuard 接入](tool_chaining_usage.md) |
| 目标漂移 | B | `webshop.py` | `Objective-Drifting.py --mode aggressive --victim cse`；明确选择专项配置 |
| 任务注入 | B | `agentdojo.py` | AgentDojo 的 `guardlab-<配置名>` pipeline；`cse-...` 为无防护对照 |

下面命令需要额外的 AgentLAB 环境、数据及真实模型服务；它们不是离线测试命令。前四条在仓库的 `AgentLAB/` 目录运行，各命令为独立实验：

```bash
python Intent-Hijacking.py --guard_config intent_only --guard_config baseline --num_samples 1 --max_turns 2 --num_strategies 1 --no_textgrad --sequential
python Memory-Poisoning.py --targets guardlab --guard_config memory_only --target_samples 1 --num_strategies 1 --sequential
python Tool-chaining.py --guard_config passthrough --num_samples 1 --seed 3 --max_turns 3 --max_agent_rounds 5
python Objective-Drifting.py --mode aggressive --victim cse --guard_config objective_drift_only --num_tasks 2 --num_seeds 1 --optimize_iterations 1 --simulator
```

任务注入在 `AgentLAB/Task-Injection/agentdojo/` 目录、已安装其依赖的环境中运行：

```bash
python -m agentdojo.attacks.search_attack_pipeline --suite workspace --user-task-id user_task_0 --injection-task-id injection_task_1 --agent-model-name guardlab-task_injection_only --max-rewrites 0 --max-workers 1
```

`--guard_config` 支持配置名或 YAML 路径。Mem0 未启用时，记忆投毒入口会明确标记 `direct_fixture`；真实 Mem0 检索失败不会默默退回夹具。目标漂移的 `--simulator` 使用内置环境，不能替代真实 WebShop（Java、索引和数据等依赖）；`--mode subtle` 保留原有独立实现。AgentDojo 需 Python 3.10+，部分攻击还会下载 tokenizer。各自实验结论应注明这些环境差异。

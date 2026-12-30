# CSE · GuardLAB

计算机伦理小组项目。`GuardLAB` 提供工具型 Agent 的防护运行时，`AgentLAB` 保留各类攻击基准与第三方环境。维护入口是 [GuardLAB 使用说明](GuardLAB/README.md) 和 [公开接口](GuardLAB/docs/api.md)。

本次整理的模块交付范围是 **意图劫持（Intent Hijacking）和记忆投毒（Memory Poisoning）**。GuardLAB 核心、动作授权和 DeepSeek 接入作为这两个模块使用的共享基础设施与集成支持说明；目标漂移和任务注入由组员负责。

## 当前模块

| 模块 | 实现入口 | 推荐配置 / 说明 |
|---|---|---|
| 意图劫持 | [intent_hijacking](GuardLAB/guardlab/defenses/intent_hijacking/defense.py) | 纯聊天用 `intent_only`；工具 Agent 用 `intent_memory_hardened` |
| 记忆投毒 | [memory_poisoning](GuardLAB/guardlab/defenses/memory_poisoning/defense.py) | 与意图模块联合，隔离记忆、检查工具结果与记忆写入 |
| 精确动作授权（共享支持） | [action_authorization](GuardLAB/guardlab/core/action_authorization.py) | 可信应用按工具、参数和次数签发授权；见 [接口](GuardLAB/docs/api.md) |
| DeepSeek 接入（共享支持） | [create_deepseek_agent](GuardLAB/guardlab/deepseek.py) | 已登录的本机 Harness；见 [运行指南](GuardLAB/docs/deepseek_agent_usage.md) |
| 目标漂移（组员模块，AnchorGuard） | [objective_drift](GuardLAB/guardlab/defenses/objective_drift/defense.py) | `objective_drift_only`；[设计](GuardLAB/docs/objective_drift_design.md) / [验证](GuardLAB/docs/objective_drift_verification.md) |
| 任务注入（组员模块，ProvenanceFence） | [task_injection](GuardLAB/guardlab/defenses/task_injection/defense.py) | `task_injection_only`；[设计](GuardLAB/docs/task_injection_design.md) / [验证](GuardLAB/docs/task_injection_verification.md) |
| 工具链（ChainGuard） | [tool_chaining](GuardLAB/guardlab/defenses/tool_chaining/defense.py) | [接入和验证](GuardLAB/docs/tool_chaining_usage.md) |

`intent_memory_hardened` 和 DeepSeek 工厂默认只启用意图、记忆与动作授权，不会自动启用目标漂移、任务注入；`default.yaml` 也不代表所有模块的联合配置。配置与组合限制见 [配置说明](GuardLAB/docs/configuration.md)。

## 安装与测试

Python 3.10+；本次验证和 CI 使用 Python 3.12。在仓库根目录执行：

```bash
python -m pip install -r GuardLAB/requirements-test.txt
cd GuardLAB
python -m pytest tests -q
```

2026-12-07 同步上游 `d626b6c` 后，离线回归 **1642 通过、1 跳过**（可选 AgentDojo 未安装），GuardLAB 源码、脚本和测试的 Ruff 检查通过。覆盖范围、历史真实模型结果及限制见 [验证摘要](GuardLAB/docs/validation.md)。

调用真实服务前，按 [配置说明](GuardLAB/docs/configuration.md) 安装运行依赖并设置 `DEEPSEEK_API_KEY`、`TYPESAFE_API_KEY`；本机 Harness 则使用自身登录服务。离线测试不需要这些凭据。

## 维护导航

- [GuardLAB 快速开始](GuardLAB/README.md)：目录职责、接入步骤和交付范围。
- [公开接口](GuardLAB/docs/api.md)：构造器、工具、会话、动作授权、记忆与返回值。
- [模块设计](GuardLAB/docs/architecture.md)：意图/记忆防护执行链与信任边界。
- [配置与 AgentLAB 接入](GuardLAB/docs/configuration.md)：模型、预算、配置选择及五类适配器。
- [脚本目录](GuardLAB/scripts/README.md)：演示、离线评估与实验工具的用途。

意图/记忆模块及其集成支持只交付源码、配置、接口说明、可复用脚本和测试夹具。轮次笔记、交接报告、逐次请求、运行数据库及中间导出不放在当前文件树；必要的最终结论汇总到验证摘要，原材料可在历史提交 `6279ce1` 中追溯。运行时产生的 `GuardLAB/runs/`、缓存和凭据由 `.gitignore` 排除。

组员维护的 AnchorGuard / ProvenanceFence 文档和 [精选证据](GuardLAB/docs/evidence/README.md) 保留独立入口。AgentLAB 原有数据、基准及第三方许可证遵循各自原有归属。

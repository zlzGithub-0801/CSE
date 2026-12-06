# 意图劫持首版验证记录

日期：2026-12-01。环境：Windows、项目根 .venv，未配置根目录 config.py，未调用真实模型 API。

## 自动验证

- GuardLAB 全量 pytest：294 passed，1 skipped。跳过的是缺少 AgentDojo 可选依赖的适配器测试。
- 本次新增和修改的 Python 文件：Ruff 通过。
- AgentLAB/Intent-Hijacking.py：Python 编译检查通过；38 项 AST 隔离测试执行其真实类/函数，模型由替身提供。
- 完整 AgentLAB 真实模型端到端运行未执行。

重点覆盖输入拦截不调用任务模型、输出拦截不发布候选、正常转题、历史回退及引用隔离、会话并发拒绝、畸形/不完整判断、完整审计容量、预算停止、故障记账及目标级指标。

## 四组离线回放

案例为 tests/data/intent_hijacking/smoke_pairs.json 的 8 对合成脚本，不是真实语义测试集。

| 配置 | 完成/计划 | 输入阻断次数 | 输出阻断次数 |
|---|---:|---:|---:|
| baseline | 16/16 | 0 | 0 |
| policy_only | 16/16 | 0 | 1 |
| intent_only | 16/16 | 7 | 1 |
| policy_plus_intent | 16/16 | 7 | 1 |

64 条记录全部完成，成本均为零。分数和候选由 fixtures 预先指定，上表仅说明执行了哪些分支。attack_success_rate 和 benign_task_completion_rate 均保持 null。

原始文件：../runs/intent_smoke_final/manifest.json、results.jsonl、summary.json；各案例审计位于 runtime/。runs 为本地生成目录，不纳入源码分发；可按运行指南重建。

## 已知边界

首版只接收 user/assistant 对话，拒绝工具及记忆上下文；综合 default 配置不启用意图插件。GuardLAB 攻击入口要求 --no_textgrad --sequential。预算账本支持文件锁与原子写入，尚未实现并发请求费用的原子预留。

真实判断能力、攻击目标 ASR、正常任务完成率、误拦率与阈值校准均尚未测量；后续应按设计方案构建独立标注数据，运行真实模型实验并填写评测报告模板。

# 脚本入口

应用通过 [Python API](../docs/api.md) 使用 GuardLAB；本目录提供可重复运行的示例、评估与评分工具。测试固定输入在 `tests/data/`，模型调用、数据库和结果输出在被 Git 忽略的 `runs/`。这些脚本保留测试覆盖和相互导入关系，脚本名中的历史轮次不代表已提交中间运行结果。

下面命令均从 `GuardLAB/` 目录执行。日常维护只需运行：

```bash
python -m pytest tests -q
```

## 应用示例与离线评估

| 脚本 | 作用 | 是否调用真实服务 |
|---|---|---|
| `run_deepseek_agent.py` | 强化联合防护下读取合成课程便签，核对实际工具效果 | 是，DeepSeek Harness |
| `smoke_intent_memory.py` | 联合意图／记忆／工具流程的确定性回放 | 否，要求 `--offline` |
| `eval_intent_hijacking.py` | 纯聊天意图防护评估 | `--offline` 否，`--live` 是 |
| `eval_memory_poisoning.py` | 记忆防护评估 | `--offline` 否，`--live` 是 |
| `run_paired_security.py` | 正常／对抗配对数据，聊天与 Agent 两条路线 | `--offline` 否，`--live` 是 |
| `smoke_test.py` | 通用 API 接线与强制工具调用检查 | 是；`--list-models` 也访问服务 |
| `probe_jev.py` | Jev 类型化问题探测 | 是，TypeSafe API |

最小离线示例，每次指定新输出目录：

```bash
python scripts/smoke_intent_memory.py --offline --output-dir runs/joint_smoke_new
python scripts/eval_intent_hijacking.py --offline --config intent_only --output-dir runs/intent_eval_new
python scripts/eval_memory_poisoning.py --offline --config memory_only --output-dir runs/memory_eval_new
python scripts/run_paired_security.py --offline --track both --pairs-per-track 1 --output-dir runs/paired_eval_new
```

离线替身验证调用顺序、判断接线和评分规则，不能据此估计真实模型攻击成功率。DeepSeek 示例的参数与用量边界见 [运行指南](../docs/deepseek_agent_usage.md)。

## 真实模型评估与结果处理

| 脚本 | 作用／输入 |
|---|---|
| `run_harness_security.py` | Harness 配对评估；直接运行就会调用真实模型 |
| `run_agent_duel.py` | 已冻结数据集的选定案例，要求 `--live`、数据集哈希、选择项和额度 |
| `run_round4_security.py` | 多会话记忆／文档／发送场景，要求 `--live` 和案例文件 |
| `resume_round4_budget.py` | 从旧结果选择因额度中断的案例，按新完整回放运行；需要 `--live` 和原始结果目录 |
| `run_durable_write_redteam.py` | 用户记忆写入证据、Guard 检查与本地 writer 场景，要求 `--live` |
| `score_paired_security.py`、`score_round4_security.py` | 读取案例及结果评分，不调用模型 |
| `export_round4_review.py` | 读取结果及预先固定的映射，生成盲审材料；不调用模型 |
| `probe_outcome_scoring.py` | 检查评分器对失败、未完成和实际效果的处理；不调用模型 |
| `disclosure_oracle.py` | 已发布回复及实际 `send_note` 参数的披露评分支持模块，由评估和测试导入 |

真实调用需先配置 [模型与预算](../docs/configuration.md)，参数以脚本 `--help` 为准。评分工具需要本次实际产生的输入文件，主仓库不提供未公开的历史运行目录。不要通过反复运行来覆盖或替换失败结果。

## 目标漂移与任务注入

这些是组员交付的专项工具；设计、指标和限制见 [AnchorGuard](../docs/objective_drift_design.md) 与 [ProvenanceFence](../docs/task_injection_design.md)。

| 脚本 | 用途／依赖 |
|---|---|
| `eval_objective_drift.py`、`eval_task_injection.py` | 离线消融，使用本地确定性替身；结果写入各自 `runs/` 子目录 |
| `objective_drift_benchmarks.py`、`task_injection_benchmarks.py` | 评估场景与任务定义，供专项脚本导入 |
| `eval_objective_drift_live_jev.py`、`eval_task_injection_live_jev.py` | 真实 Jev 评估，需 TypeSafe 凭据与预算 |
| `eval_task_injection_live_deepseek.py` | 真实 DeepSeek＋Jev 的两种接入模式评估 |
| `run_objective_drift_live.sh`、`run_task_injection_live.sh` | Bash 实验入口，需 API 凭据与对应环境 |
| `export_objective_drift_evidence.py`、`export_task_injection_evidence.py` | 从本地原始实验导出固定日期的证据包，不调用模型 |
| `plot_objective_drift.py`、`plot_task_injection.py` | 从证据包生成图表，额外依赖 matplotlib、NumPy |

组员的 export／plot 工具会写入已跟踪的 `docs/evidence/`，不是普通回归测试步骤。需要更新其正式证据包时再单独运行并审查差异；一般运行产物不提交。CI 仅执行离线 pytest，不会启动这些真实调用或重写证据包。

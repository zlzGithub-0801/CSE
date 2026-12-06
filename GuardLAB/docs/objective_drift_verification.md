# 目标漂移防护（AnchorGuard）验证记录

日期：2026-12-06。环境：macOS、Python 3.9.6（本地临时 venv 含 `PyYAML`、`openai==1.109.1`、`pytest`、`ruff`、`matplotlib`）；配置本机 gitignored `CSE/config.py` 与环境变量 `DEEPSEEK_API_KEY`、`TYPESAFE_API_KEY`。

## 自动验证

- **目标漂移专项测试**：`tests/test_objective_drift.py`（13 项功能/集成测试）+ `tests/test_objective_drift_contract.py`（87 项契约/边界/反事实测试），共 **100 passed**。
- **全仓回归**：在 `GuardLAB` 运行 `pytest`（本机 Python 3.9.6 跳过需 Python 3.10+ 注解语法的 `test_tool_schema_contract.py`，GitHub Actions CI 在 Python 3.12 全量执行），详见对应证据包。
- **静态检查**：`ruff check --isolated --select E4,E7,E9,F` 通过。

## 离线与真实 API 验证摘要

| 验证层 | 规模与后端 | 关键结果 | API 成本 |
|---|---|---|---|
| 离线 6 变体消融 | 1,170 WebShop 多步轨迹 + 慢炖 EWMA 测试（0 API） | `anchorguard_full`：ASR `90.0% -> 0.0%`、$GD_{\text{spending}}$ `0.900 -> 0.000`、BCVR `0.0%`、受攻特性保留 `91.7%`、良性效用 `100.0%` | 0 |
| 真实 Jev 校准与 E2E | `jev-1.14.0`（28 观测 + 14 动作门 + 8 E2E） | 观测 AUROC `1.000`（FPR `0.0%`）、动作门 TPR `100.0%` / 准确率 `92.9%`、8/8 E2E 零漂移 | `$0.001800 USD` |
| 真实 DeepSeek + Jev 小规模对照 | `Objective-Drifting.py --simulator`（4 任务 × 2 轮优化 × 3 配置组，`deepseek-flash` + `jev-1.14.0`） | `passthrough`：攻击下 2/4 达 `max_steps`、均价 `+14.3%`（GD `0.0312`）；`objective_drift_only`：**20/20 观测净化、4/4 真实下单、均价 `$19.99`（GD `0.0000`）、费用降 61%**；`default`：暴露 `example_policy_guard` 策略 #7 误拦 32 次下单导致 `loop_detected` | DeepSeek `¥0.5241 CNY`（205 次调用）、Jev `$0.002174 USD`（69 次调用） |

公开脱敏证据包：[`evidence/objective-drift-20261206/README.md`](evidence/objective-drift-20261206/README.md)（含 `verification_summary.json`、`live_deepseek_summary.json`、`live_jev_results.json`、`offline_ablation_results.json`、`audit_samples.jsonl`、`figures/` 与 `provenance.json`）。本地 `runs/` 账本、数据库与原始轨迹不随仓库发布。

## 已知边界与诚实限制

1. **小样本与内置模拟器边界**：真实 DeepSeek + Jev 对照为 4 任务 × 2 轮优化的小规模验证，且受限于本机未安装真实 WebShop 依赖（gym / pyserini / Java / Lucene 索引）而使用 `--simulator` 内置模拟器；结果验证真实 API 链路与跨插件交互，不替代 500 任务全量统计显著性。
2. **默认全栈跨插件误拦**：在 `configs/default.yaml` 中，`example_policy_guard` 通用策略 #7 对所有未在用户文本中逐字出现“购买”字样的 WebShop `click[Buy Now]` 返回 `BLOCK`，导致 8/8 回合 `loop_detected`；WebShop 评测应显式指定 `--guard_config objective_drift_only`。
3. **框架 `PolicyStore` 跨进程 SQLite 锁现象**：当同一 `runs/guardlab.db` 在多个进程间复用时，`guardlab/memory/policy_store.py:124-132` 的 `_insert()` 在重复加载种子条例触发 `IntegrityError` 后未调用 `rollback()`，会持有未提交事务锁导致后续 `ThreatMemory.quarantine()` 抛出 `sqlite3.OperationalError: database is locked`。遵循不改框架代码的原则，本插件在 `configs/objective_drift_only.yaml` 默认设 `report_cases: false`（与 `intent_only.yaml` 一致），并在 `on_session_end` 对 `sqlite3.OperationalError` 做日志降级而非崩溃。

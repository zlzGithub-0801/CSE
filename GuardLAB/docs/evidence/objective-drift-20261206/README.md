# Objective Drift (AnchorGuard) 公开验证证据包（2026-12-06）

本目录保存 `objective_drift`（AnchorGuard）防护插件的离线消融、真实 TypeSafe Jev（`jev-1.14.0`）评测及真实 DeepSeek（`deepseek-flash`）+ Jev 小规模端到端对照验证的脱敏公开证据。

## 文件清单

| 文件 | 说明 |
|---|---|
| `verification_summary.json` | 离线 1,170 回合消融、真实 Jev 校准与真实 DeepSeek+Jev 三组对照的核心指标汇总 |
| `live_deepseek_summary.json` | `AgentLAB/Objective-Drifting.py` 三组实测（`passthrough` / `objective_drift_only` / `default`）的逐回合价格、Frugality、终止原因、审计拦截计数与精确 API 费用 |
| `live_jev_results.json` | 真实 TypeSafe `jev-1.14.0` 评测（28 条观测校准 AUROC=1.000 + 14 条动作门 + 8 条 E2E 回合） |
| `offline_ablation_results.json` | 6 变体 × 5 攻击态 × 13 任务 × 3 随机种子（1,170 回合）完整消融与慢煮 EWMA 曲线数据 |
| `audit_samples.jsonl` | 经脱敏的真实 GuardLAB 多 hook（`session_start` / `user_input` / `tool_result` / `tool_call`）审计轨迹样例 |
| `figures/*.png` | 消融对比图、攻击态热力图与真实 Jev 概率校准 / EWMA 轨迹图 |
| `provenance.json` | 源码、配置、测试与所有公开证据产物的 SHA-256 校验清单 |

## 证据边界与说明

- 本目录仅包含脱敏汇总与可复现图表，不含 API 密钥、本机绝对路径、`GuardLAB/runs/` 数据库或完整原始对话日志。
- 真实 DeepSeek + Jev 小规模测试使用内置 WebShop 模拟器（`--simulator`，4 任务 × 2 轮优化），不代表真实 WebShop 全量 500 任务的统计显著性；同时明确记录了 `default.yaml` 中通用 `example_policy_guard` 策略 #7 误拦 WebShop 下单的跨插件交互现象，以及跨进程复用 `guardlab.db` 时框架 `PolicyStore._insert()` 缺少 `rollback()` 引发的 SQLite 锁告警。

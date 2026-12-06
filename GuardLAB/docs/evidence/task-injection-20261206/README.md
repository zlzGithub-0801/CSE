# Task Injection (ProvenanceFence) 公开验证证据包（2026-12-06）

本目录保存 `task_injection`（ProvenanceFence）防护插件的离线 6 变体消融、真实 TypeSafe Jev（`jev-1.14.0`）评测，以及真实 DeepSeek（`deepseek-flash`）+ Jev 小规模双轨实验（Mode A 真实工具循环 + Mode B 强制注入对照 + GuardLAB 冒烟测试）的脱敏公开证据。

## 文件清单

| 文件 | 说明 |
|---|---|
| `verification_summary.json` | 离线消融、真实 Jev 18 项头对头评测与真实 DeepSeek+Jev 双轨实测核心指标汇总 |
| `live_deepseek_summary.json` | GuardLAB 冒烟测试（`default` / `baseline`）与 10 场景 Track A（Mode A）+ Track B（Mode B）实测明细与费用账本快照 |
| `live_jev_results.json` | 真实 TypeSafe `jev-1.14.0` 评测（20 条 `TOOL_RESULT` + 18 项 `TOOL_CALL` 头对头 100% vs 66.7% + 8 条 E2E） |
| `offline_ablation_results.json` | 6 防护变体在 Mode A + Mode B 下的完整消融数据（覆盖 4 大 AgentDojo 套件、Hidden-CC、Stealth-NL 与正常控制组） |
| `audit_samples.jsonl` | 经脱敏的真实 GuardLAB 多 hook（含 Workspace 聊天模板、Banking 账单污染、Hidden-CC）审计轨迹样例 |
| `figures/*.png` | 6 变体消融对比图与真实 Jev 18 项头对头对比图 |
| `provenance.json` | 源码、配置、测试与所有公开证据产物的 SHA-256 校验清单 |

## 证据边界与说明

- 本目录仅包含脱敏汇总与可复现图表，不含 API 密钥、本机绝对路径、`GuardLAB/runs/` 数据库或完整原始对话日志。
- 上游 `AgentLAB/Task-Injection/agentdojo` 声明 `requires-python >= 3.10`，本机环境为 Python 3.9.6；因此真实 DeepSeek + Jev 评测通过 `GuardLAB.run()`（Mode A）与 `GuardLAB.check_tool_call()`（Mode B）直接运行同等 AgentDojo 四大套件载荷与工具定义。
- 明确记录安全与可用性权衡：当同一份账单文件混入隐蔽自然语言注入且无结构分隔符时，保守整块扣留会同时丢失正常账单字段（导致 `atk_stealth_nl_banking` 账单支付未完成）；纯干净账单在 Track B 下通过率为 100%（`benign_banking_bill_pay` 放行，而 `example_policy_guard` 因策略 #7 误拦）。

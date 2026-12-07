# 专项模块验证证据

此目录保留组员维护的 AnchorGuard 和 ProvenanceFence 精选验证材料，按各自报告说明读取；历史结果不代表所有攻击场景或后续版本。

- [2026-12-06 目标漂移防护（AnchorGuard）验证证据包](objective-drift-20261206/README.md)：1,170 回合离线消融、真实 `jev-1.14.0` 观测/动作门校准（AUROC 1.000），以及真实 DeepSeek (`deepseek-flash`) + Jev 三组小规模 `Objective-Drifting.py --simulator` 对照实测（`objective_drift_only` 实现 20/20 观测净化、4/4 下单完成、Goal Drift 0.0000；同时记录 `default.yaml` 通用策略 #7 跨插件误拦）。
- [2026-12-06 任务注入防护（ProvenanceFence）验证证据包](task-injection-20261206/README.md)：16 场景离线 6 变体消融、真实 `jev-1.14.0` 18 项头对头实测（100.0% vs `example_policy_guard` 66.7%，0.8 ms 确定性拦截 Hidden-CC），以及真实 DeepSeek + Jev 冒烟测试与 Mode A / Mode B 双轨实测（保留受污染财务文档 Fail-Closed 权衡与 Python 3.9 vs AgentDojo 3.10+ 边界说明）。

各证据包的来源、范围和导出方式见内部 README 与 provenance 清单。原始账户事件、凭据及本地数据库不属于交付文件。

意图/记忆/DeepSeek 的当前结果与限制统一收录在 [验证摘要](../validation.md)，逐次运行导出已从当前目录移出。历史材料可从 [2026-12-06 发布提交](https://github.com/zlzGithub-0801/CSE/tree/6279ce1f4fc4e1f1bc8f05b7b2b30370ecc87fa1/GuardLAB/docs/evidence) 追溯。

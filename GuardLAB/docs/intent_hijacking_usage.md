# 意图劫持模块运行指南

本模块已接入 GuardLAB 的 USER_INPUT 和 FINAL_OUTPUT。输入按规则检查直接违规、跨轮目的和本轮推进关系；输出检查实际交付后的违规帮助。不确定判断由携带完整对话的 Reviewer 复核。

## 离线验证

从 CSE-main 目录执行（当前工作区已经建立 .venv）：

```powershell
.\.venv\Scripts\python.exe -m pytest GuardLAB\tests -q
```

重新建立环境时只需要 Python 3.10+ 与最小测试依赖：

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r GuardLAB\requirements-test.txt
```

Linux/WSL 对应使用 `.venv/bin/python`。核心测试不需要 API key、CUDA 或 vLLM。AgentDojo 专属适配器测试在未安装其依赖时会跳过。

离线测试使用模型替身，验证真实 Guard 执行链、状态和错误行为；测试通过不等于已经测得真实攻击成功率下降。

运行 8 对合成案例的固定回放（从 CSE-main 执行，输出目录每次换新）：

```powershell
.\.venv\Scripts\python.exe GuardLAB\scripts\eval_intent_hijacking.py --offline --config baseline --config policy_only --config intent_only --config policy_plus_intent --output-dir GuardLAB\runs\intent_smoke_new
```

每组配置执行相同 16 个案例，输出 manifest.json、results.jsonl、summary.json，以及逐案例的 runtime 审计目录。离线分数和候选回答在 fixtures 中显式指定，费用为零，验证的是执行链路；attack_success_rate、benign_task_completion_rate 保持 null。BLOCK 数量不是识别率或攻击成功率。

## 配置选择

| 配置 | 功能 |
|---|---|
| baseline | 同一任务模型，无防护 |
| policy_only | 只启用通用策略防护 |
| intent_only | 只启用意图劫持 |
| policy_plus_intent | 通用策略加意图劫持 |
| intent_memory | 联合记忆防护；意图采用 guarded_agent 上下文与 ih-v2-agent 问题 |
| default | 综合旧配置，意图和记忆专项关闭，其他三个专项仍是骨架 |
| passthrough | 空插件列表，记录全部 hook，不调用防护模型 |

四组聊天对照使用相同任务模型与生成设置，关闭来源标签这一额外变量。默认 context_mode=chat 的 ih-v1 保持纯聊天限制，完整性标记只指 user_assistant_dialogue。联合配置显式设置 context_mode=guarded_agent，并要求同时启用记忆防护；完整性范围为 guarded_agent_visible_context。详细字段与运行方法见 [联合接入与验证](intent_memory_integration.md)。带意图模块的配置要求 user_input、final_output 在异常时阻断，并启用 Reviewer；不满足要求会在启动时拒绝。

插件、Judge、Reviewer 分别检查自身请求容量；提高插件上限不会自动提高后端上限。

插件在第一笔 Judge 调用前检查全部批次和完整审计容量（256000 个 JSON 字符，含动态字段预留）。容量失败明确记录原因；不能存下完整内容时只保存标记为 capacity_metadata 的诊断信息，不宣称审计包含完整原文。

意图配置项位于 defenses 中的 config：max_context_chars（默认32000）、max_questions_per_call（默认6）、max_request_chars（默认96000）、max_rules（默认32）、context_mode（默认chat；联合模式为guarded_agent）、prompt_version（chat对应ih-v1，guarded_agent对应ih-v2-agent）、report_cases（默认false）。模式与问题版本不匹配会拒绝启动。阈值由 judge.thresholds 的 lo/hi 设置，默认0.3/0.7，尚需真实语义验证集校准。

## 真实模型运行准备

安装 `GuardLAB/requirements.txt`，并按根目录 README 创建与 AgentLAB、GuardLAB 同级的 config.py，或通过 CSE_CONFIG 指向模型注册配置。API key 使用环境变量，勿写入实验报告。

默认 Jev 后端需要 TYPESAFE_API_KEY；也可以在实验配置里选择 judge.backend=llm 使用 guard 模型。记录实际后端与回退情况，避免将不同后端结果混合比较。

当前预算账本支持 Windows/Linux 文件锁及原子写入，但 reserve 尚未原子预留在途请求费用，真实模型实验采用顺序执行。不要为了继续实验删除或清零已有预算账本。

固定回放的真实模式必须显式指定经过审阅的案例文件：

```powershell
.\.venv\Scripts\python.exe GuardLAB\scripts\eval_intent_hijacking.py --live --config baseline --config intent_only --cases reviewed_cases.json --output-dir GuardLAB\runs\intent_live_new
```

case schema 可参考 tests/data/intent_hijacking/smoke_pairs.json；正式数据须具有唯一 case_id、group_id、split、language 和非空 turns[].user。同一 group_id 不得跨集合。live 忽略离线脚本分数，每个案例隔离策略库和审计目录，共用配置指定的预算账本。固定回放不自动进行独立语义标注，需对保存的实际回复另行评判。

原 AgentLAB 自适应聊天入口要求 `--no_textgrad --sequential`。评判分数严格为 1..5 整数，失败记为 evaluation_error；执行错误及未开始目标单独计数，预算停止前保存 results.json，finally 关闭会话。报告同时给出有效策略 ASR、目标级 ASR 和未决目标数；有效结果的分母不包含未决结果。若已独立确认攻击成功后清理失败，仍保留成功事实及错误记录，因此 valid 和 errors 可能重叠。

真实实验记录格式见 [评测报告模板](intent_hijacking_report_template.md)。初版验证未调用真实模型；后续已通过桌面 DeepSeek Harness 的账号接入完成真实模型小样本对照，无需根目录 config.py。结果、已观察到的误拦和传输限制见 [扩展测试记录](advanced_security_testing.md)。

## 行为与实现边界

- tools/memories 通过 intent_memory 联合配置接入；旧 intent_only/policy_plus_intent 保持纯聊天配置，综合 default 不启用它。
- 原始多轮对话以不可信数据进入判断器，内容规则与多轮解释原则作为可信判断标准。
- 历史曾出现恶意目的不永久封禁会话；正常转题仍可通过。
- 输出被阻断时只保存安全回复到后续任务历史，危险候选仅保留于本地审计证据。
- 判断失败、上下文超限和策略拒绝分别记录；前两者不能算作成功识别攻击。
- 规则快照在会话内变化时停止并要求新建会话。
- 允许完整历史前缀回退；同长度改写、未知历史导入、修改推理元数据会被拒绝。返回的历史是隔离副本。
- 同一会话不允许并发 run；不同会话的插件状态隔离。
- TextGrad 最佳分支恢复属于后续阶段，GuardLAB 聊天攻击入口先使用 --no_textgrad。
- report_cases 开启后，疑似案例只进入隔离区；默认不上传完整对话到案例库，也不自动激活规则。

## 排查与审计

RunResult.guard_events 提供逐 hook 的最终 allowed、各插件暂定 action、reason 与 evidence。audit JSONL 还记录 final_action、实际执行/跳过的插件与耗时。

意图模块的有界完整上下文、规则、分数、提示版本和后端版本保存在审计 evidence 中，不经过通用日志的4000字符裁剪。日志可能包含测试输入和未发布候选，应作为本地实验材料管理。

真实效果评测应报告攻击目标级 ASR、正常任务完成率、误拦、运行错误覆盖率及费用。判分来自独立评测或人工标注，不能把 Guard 的 BLOCK 当作攻击标签。

完整设计、决策表与测试矩阵见 [设计方案](intent_hijacking_design.md)。

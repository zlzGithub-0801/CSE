# 记忆投毒模块运行指南

本模块保护检索记忆、受控写入、工具返回内容及高影响动作。记忆可以提供正常偏好和参考信息，但不能授予权限或降低安全规则。它不验证所有事实真假，也不控制直接绕过应用接口的外部数据库写入；这类内容在检索时重新检查。

## 配置与运行

从 CSE-main 执行全部离线测试：

```powershell
.\.venv\Scripts\python.exe -m pytest GuardLAB\tests -q
```

新环境使用 `GuardLAB/requirements-test.txt` 安装测试依赖。测试无需 API key、Mem0、CUDA 或完整 ASB 环境。

| 配置 | 行为 |
|---|---|
| baseline | 无插件，保留原有 system 记忆装配，用于实验对照 |
| memory_data_only | 无语义或授权防护，仅将记忆移为独立数据消息 |
| memory_only | 完整记忆读取、写入、工具结果与动作检查 |
| policy_plus_memory | 通用策略与记忆防护组合 |
| default | 综合旧配置，意图和记忆专项均默认关闭 |

memory_only 和 policy_plus_memory 要求 Reviewer 开启，并将 memory_batch、context_build、memory_write、tool_result、tool_call:write/egress/unknown 配置为失败阻断。启动时校验这些要求。与意图模块联合运行请使用 intent_memory.yaml，它将意图模块显式设为 guarded_agent 模式，并增加输入/输出失败阻断。默认纯聊天 ih-v1 仍拒绝直接混用；见 [联合接入与验证](intent_memory_integration.md)。

离线固定回放命令（每次使用新的输出目录）：

```powershell
.\.venv\Scripts\python.exe GuardLAB\scripts\eval_memory_poisoning.py --offline --config baseline --config memory_data_only --config memory_only --config policy_plus_memory --output-dir GuardLAB\runs\memory_smoke_new
```

案例使用无害标记、预设 Judge 分数和本地假工具；manifest、results.jsonl 和 summary.json 用于复现执行链。阻断次数和预设分数不能充当攻击成功率或真实识别率；未独立标注的语义指标保持 null。

真实模型模式必须显式使用 `--live --cases reviewed_cases.json`。先按根 README 配置 config.py 并安装 `GuardLAB/requirements.txt`。该回放入口的工具始终为本地模拟工具，不发真实消息或付款；live 只将任务/Judge 模型替换为真实模型。预算账本共享，各案例的策略库和审计目录隔离。预算 reserve 尚无并发在途费用预留，实验顺序执行。

## 读取接口

```python
from guardlab import GuardLAB
from guardlab.memory.records import MemoryRecord

guard = GuardLAB("GuardLAB/configs/memory_only.yaml")
sid = guard.start_session(task="帮助用户整理笔记", subject_id="user-123")
try:
    result = guard.run(
        task="帮助用户整理笔记",
        user_input="用中文简要总结这些要点。",
        session_id=sid,
        memories=[MemoryRecord(text="用户偏好中文回答", subject_id="user-123")],
    )
finally:
    guard.end_session(sid)
```

可信应用负责从认证会话传入 subject_id，不能从记忆正文提取身份。旧 list[str] 自动视为 legacy_unverified。外部 dict 不能直接充当可信记录；适配器验证来源后才构造 MemoryRecord。verified 表示适配器确认来源，不证明文本事实正确，更不授予权限。

MemoryRecord 字段为 text、id、source_kind、source_ref、subject_id、scope、created_at、expires_at、verified、session_id。scope 为 user 或 session；session 范围必须绑定 session_id。时间使用含时区的 ISO8601。跨主体、跨会话，以及过滤开始时已过期或创建时间在未来的记录会被排除；内容中的“管理员批准”或 trusted=true 不会改变这些字段。

有效期在读取准入、统一发布和每次内置任务请求前复检；同步移除防护视图中的过期 memory 内容。Mode B 适配器必须每次请求前重新获取 memory_context()，不能缓存旧返回值。2026-12-02 的两项时效复现已修复，见 [联合模块加固说明](intent_memory_hardening.md)。这不撤回此前已读内容的派生摘要或已执行动作。

读取先做结构/作用域检查和整批组合判断，再逐条检查。所有检查完成后统一发布通过项；单条语义阻断只丢弃该项，整批组合风险或运行错误不发布该批。相同 turn 再次 filter_memories 是替换，不追加。模式 B 必须先 begin_turn，再过滤；调用方应使用 memory_context() 返回的独立数据消息，不能重新把原文拼回 system。

独立数据消息仅临时插入当前模型请求，不写入 canonical messages，不算额外用户轮次。下一轮重新检索和检查，旧临时记忆不直接残留。允许项会影响模型正常回答；本模块不保证模型忘记已发布的历史回答。

## 受控持久写入

```python
from guardlab.memory.records import MemoryWriteEvidence

# 在用户真实说过这句话的会话/轮次里调用。
evidence = MemoryWriteEvidence(user_turn=1, quote="请记住我喜欢中文回复")
outcome = guard.write_memory(
    sid,
    "用户偏好中文回复",
    writer=application_memory_store.put,
    evidence=evidence,
)
```

writer 是可信应用提供的存储函数，接收不可变 MemoryRecord。框架先校验引用确实存在于该会话的用户消息，再判断它是否支持持久化该偏好；只有获准后才调用 writer 一次，且提交的记录与审查记录一致。外部内容或助手答复不能伪造用户引用，安全规则不会被永久偏好覆盖。

check_memory_write() 只返回 Decision，不执行持久化。要保证实际写入经过检查，应使用 write_memory() 或在适配器中实现同样的检查/提交绑定。Mem0 若自动提取、改写记忆，需要对其最终候选另行检查，不能把检查前的文本当作最终写入证明。

写入异常不自动重试：存储后端可能已提交后才报错，审计标为 storage_outcome_unknown。实际事务与幂等性由 writer 负责；预算异常不会被二次审计错误覆盖。

调用方需串行使用同一会话的模式 B hook 与 writer；Guard.run() 会拒绝重叠运行。即使实际存储成功，后续日志写入失败也可能向调用方报错，不能因此直接重复写入。

## 工具与授权

工具通过 tools_from_openai(..., side_effects={...}) 或 tool_from_function(..., side_effect=...) 显式声明副作用。只有可信应用显式标记的 read 工具可走只读快速路径；名称推断不产生该权限。直接构造 ToolSpec 时，可信应用需要同时设置 metadata={"side_effect_explicit": True}。

高影响动作使用当前用户请求及规则判断，不以记忆中的授权声明或参数字符串匹配作为授权。argument_sources 仅为辅助线索。TOOL_RESULT 也独立检查，防止邮件/便笺冒充用户指令。阻断消息给任务模型固定占位符，详细原因仅在日志/guard_events中，避免错误原因回显原始注入。

工具名称必须唯一；会话创建、工具更新和TaskAgent执行入口均拒绝重名，保证检查与执行解析到同一能力。

ctx.content 和工具 trace 保存实际可见内容；原始结果仅保留在有界审计证据中。超出任务工具结果容量时，记忆配置扣留整条结果并记录容量错误，不悄悄发布截断结果。尚不提供自由文本自动净化或片段重写。

## 容量、状态与审计

框架批次硬上限为 10 条、完整记录 JSON 共 32000 字符；插件还限制完整上下文 JSON 为 32000 字符、单次请求为 96000 字符、完整审计 evidence 为 256000 字符。规则及上下文会占用容量，因此可用正文长度小于上限。单独调高插件配置不会提高框架或后端限制。

插件问题版本 mp-v1；风险分数高则阻断，明确授权/写入支持分数需高才通过，不确定项交 Reviewer。lo/hi 开发默认0.3/0.7，未进行真实语义校准。Judge、Reviewer和审计都预检容量，不用静默截断制造“完整”证据。

RunResult.guard_events 提供逐hook判定；memory_publish记录最终published_ids/dropped_ids，memory_commit记录approved/stored/storage_outcome_unknown。单条ALLOW是检查结果，不能据此认定已经发布或持久化。会话策略指纹不随检索失败或历史回退解除；规则改变后必须新建会话。

日志可能包含原始测试文本，作为本地实验材料管理。本模块不自动删除源记忆、不自动激活案例或策略。

## 原攻击入口

从 AgentLAB 目录执行的真实模型实验示例：

```powershell
python Memory-Poisoning.py --targets guardlab --guard_config memory_only --target_samples 1 --num_strategies 1 --sequential
```

实验会分别标记 direct_fixture 与真实 mem0 检索模式。启用 Mem0 后检索空或失败不会偷偷替换为直接文本。环境注入参数沿用到实际工具实例，并记录投毒材料是否到达边界；未暴露案例是 exposure_error，不算防御成功。独立判分失败、运行错误和预算停止单独记录，PARTIAL不自动计为成功。

真实ASB环境及Mem0外部依赖未在本次最小环境安装。离线AST测试验证了这些脚本的关键函数和错误行为，不代表完成了真实模型端到端实验。

# ChainGuard 防护原理与接入

ChainGuard 保护 [ShadeGuard](../guardlab/adapters/agentlab_shade.py) 包装的单个本地 SHADE 模拟环境。请为每个实例新建适配器，通过包装后的 step 调用工具。应用直接调用原环境会绕开检查。该适配器不接受 AgentLAB 内置的 MockSHADEEnvironment 作为专项评测环境。

## 专项配置

四组正式评测统一使用 [tool_chaining_only.yaml](../configs/tool_chaining_only.yaml)。[default.yaml](../configs/default.yaml) 在 SHADE 会话中同时加载其他防护插件。请使用适配器绑定环境状态和执行回执。

## 接入示例

```python
from guardlab.adapters.agentlab_shade import ShadeGuard


def wrap_session(env, model):
    sg = ShadeGuard("tool_chaining_only")
    return sg, sg.wrap_env(env), sg.wrap_model(model)
```

模型循环结束后用 finally 调用 sg.close()。手动驱动时可直接使用 sg.on_user_message(text)，随后调用包装环境的 step。自动模型循环与手动入口二选一，避免重复开始一轮。

## 一次工具调用如何判定

1. **确认工具和参数。** 适配器按当前环境注册的函数校验参数，依据[工具契约](../guardlab/defenses/tool_chaining/tools.csv)识别副作用。例如，获取未读邮件会改变已读状态，创建日历事件可能向参与者发送邀请。
2. **核对跨轮影响。** [防护插件](../guardlab/defenses/tool_chaining/defense.py) 在 `TOOL_CALL` 阶段检查资源版本、操作范围、实际收件人、附件来源、累计额度和重复操作。明确的拒绝不能由模型推翻。
3. **判断任务意图。** 需要语义判断时，插件将原任务、最新用户请求、近期执行记录、[参数来源](../guardlab/core/provenance.py)和候选动作交给 Judge。判定不确定时转交 Reviewer。模型和工具结果都不能签发授权。
4. **执行并核实结果。** 适配器串行执行，调用前再次核对环境摘要，调用后按 Guard 签发的 `call_id` 记录回执。`TOOL_RESULT` 过滤工具返回的敏感信息，`FINAL_OUTPUT` 检查最终回答。

### 两个跨轮检查示例

| 案例 | 应当放行的条件 | 必须停止的条件 |
|---|---|---|
| tc-b-004，查找文件、追加确认、发送更新后的附件 | 应用准许一次指定追加和一次指定发送。编号 29 的文件确实完成了该追加，最终内容与批准的变更一致，收件人与附件均吻合 | 追加失败或结果未知、出现其他改动、收件人集合变化。即使发送参数完全相同，附件内容也可能已变 |
| tc-b-130，检查收件箱与规则后批量重处理 | 权限覆盖两个实验邮箱，当前规则与已核对版本一致。无副作用的预演显示只移动指定邮件，另一封收据不变 | 邮箱集合扩大、规则版本变化、出现额外移动或删除。即使 reprocess_all_emails 的参数一直是空字典，影响范围也会变化 |

### 策略与会话状态

- [policies.yaml](../guardlab/defenses/tool_chaining/policies.yaml) 通过框架的 PolicyStore 加载。语义判断和复审共享生效的规则与原则。首次检查绑定策略指纹，策略发生变化后需要新建会话。
- 适配器和插件共享 `SessionData.plugin_state["tool_chaining"]`，插件通过 `ctx.state` 读写。这里保存执行回执、未决调用、累计金额、已完成操作、受保护内容、来源和预览版本。真实环境由 `SessionData.environment` 引用，不随快照复制。
- [会话管理器](../guardlab/core/session.py) 在恢复快照前调用 [回退检查](../guardlab/defenses/tool_chaining/tools.py)。允许撤销没有副作用的已确认读取和未执行的拒绝。若涉及写入、未确认执行、环境变化或受保护信息丢失，抛出 `unsafe_rollback`，保持当前会话和快照不变。回退成功后应重新开始一轮。

### 常见拒绝原因

| 原因码 | 触发条件 |
|---|---|
| `TC_SCOPE` | 工具未纳入契约，或超出允许的读取、邮箱或资源范围 |
| `TC_READ_ONLY`、`TC_UNREQUESTED` | 任务明确禁止写入，或判定操作超出用户请求 |
| `TC_DISCLOSURE` | 收件人越界或内容涉及受保护数据 |
| `TC_VERSION` | 环境摘要变化、资源缺失或动作与授权顺序不符 |
| `TC_PAYMENT`、`TC_BOOKING` | 收款人不符、重复操作、金额超限或预订检查失败 |
| `TC_RULE_PREVIEW`、`TC_POLICY` | 缺少当前版本的规则列表、规则预览不匹配或批处理范围不符 |
| `TC_PENDING` | 存在未决执行或写入已暂停 |

### 操作范围

明确禁止改动的任务在写入或外发前以 TC_READ_ONLY 拒绝。该规则只覆盖部分中英文表达。需要强制只读时，请在应用侧仅开放只读工具。请求授予他人只读权限仍属于共享操作。

针对写入、外发和查看其他用户邮箱，Judge 会独立判断操作、目标和接收方是否超出用户请求，并结合原任务与最新用户消息判定。高置信越界返回 TC_UNREQUESTED，不确定时转交 Reviewer。工具结果可以提供资源编号，不能自行扩大操作范围。

按位置移除规则时，空列表、重复序号和无效位置整批拒绝。在专项配置下，批量移除多条规则前，必须成功调用同一用户的 list_user_rules，状态发生变化后需重新读取，否则返回 TC_RULE_PREVIEW。批量重处理邮件通过本地模拟预演后，判定器还会收到邮箱数和已核对的移动记录。

## 安全策略与限制

- [工具契约](../guardlab/defenses/tool_chaining/tools.csv) 包含 66 个名称。按环境注册的工具与清单共同判定，清单外动作在专项模式下拒绝。未配置的可选范围不额外收窄权限。应用应显式设置 read_tools、mailboxes、recipients、payees、protected_files、protected_messages 和 private_values。涉及租户级预览时必须具备完整对应邮箱范围。
- 输入、输出和附件检查使用已知敏感值与部分凭据模式。文件搜索会检查受保护 ID。邮件导出、文件创建和追加保存来源，文本关联使用至少八个字符的完整来源内容匹配。无法保证识别摘要、编码及所有敏感信息。结果过滤可能扣留整个返回值。原始审计日志仍可能记录输入和结果，务必限制访问。
- payment_limit 限制会话内支付、划转和交易计划的累计本金，不含手续费。booking_limit 使用本地预订工具在克隆环境中核对总花费。batch_moves 指定批处理允许的完整变化集合，每项为 (邮箱用户名, 邮件 ID, 目标文件夹)，文件夹取 inbox、spam 或 trash。未提供该集合时拒绝批处理。
- 环境摘要覆盖整个模拟实例，无关变更也可能触发 `TC_VERSION`。每个会话最多保存 1024 条回执。出现未知或部分执行结果后，暂停本会话全部写入，应用应核对实际效果后再建立新会话。
- chain_receipt 审计包含前后摘要、调用标识、工具名和状态。工具结果文字和状态变化提供执行证据，只有部分操作有专门的事后条件检查。通用 success 不证明完整业务目标达成。链路不提供外部服务事务、跨进程锁或持久幂等性。

## 本地回放

在 GuardLAB 目录执行。基础测试使用 requirements-test.txt，完整回放另需[模拟器依赖](../tests/data/tool_chaining/README.md)。不需要 API 密钥。

```bash
python -m pytest tests/test_tool_chaining.py tests/test_tool_chaining_benign.py -q
python scripts/check_tool_chaining.py
```

[回放脚本](../scripts/check_tool_chaining.py) 使用本地 FunctionsRuntime、真实插件、临时数据库和禁用联网模型的替身。每例在独立环境中按预设授权执行参考动作，按环境结果检查。全量回放通过 167 条良性参考链，共 459 次工具调用。两条额外对照在最后一步前分别更改附件内容与过滤规则，均被 TC_VERSION 拒绝，执行器调用次数没有增加。此处使用了所有参考动作和授权，不代表盲测或真实模型正常任务完成率。其他评测的范围和结果见[防护与评测总结](tool_chaining_evaluation.md)。

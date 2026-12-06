# 后续独立验证候选清单

日期：2026-12-05。来自测试聊天的静态代码阅读；**下面除已明确交付的修复外，均尚未执行最小复现，不是已经确认的测试失败**。产品实现由设计方修改，测试方在收到稳定版本后独立验证。

本轮阅读期间设计方新增了不完整任务响应检查，因此该项单独标为“已交付待复核”；不能把阅读初期的旧代码问题继续当作当前版本未修复缺陷。每轮应按真实问题选择改动，可合并相关候选，不为累计轮次重复同一组测试。

## C01：任务模型响应完成状态——后续已完成第 1/6 轮独立复核

- 旧 TaskAgent 仅根据是否有工具请求决定结束，未检查 `ChatResponse.finish_reason`。Judge/Reviewer 路径已有部分截断检查，任务路径缺少对应处理。
- 设计方已交付：仅接受空字符串、`stop`、`tool_calls`，其余在发布、中间消息记录和工具执行前抛出 `incomplete_task_response`。
- 本轮独立复核：截断文本、截断工具、内容过滤和未知结束原因；正常文本及工具；显式恢复；同轮先完成合法写入、后收到不完整响应时保留既有副作用。
- 源码：[task_agent.py](../guardlab/agent/task_agent.py)，新增设计测试：[test_task_response_completion.py](../tests/test_task_response_completion.py)。
- 清单建立后的结果：19 项独立验收与 130 项相关回归全部通过，详见 [第 1/6 轮复核报告](independent_iteration_round01_2026-12-05.md)。下方其他候选仍仅为静态分析。

## C02：延迟求值注解可能生成错误的工具 schema——优先

- 证据：[tools.py](../guardlab/agent/tools.py) 的 `tool_from_function` 用 `type_map.get(p.annotation, "string")` 直接查原始注解，未解析字符串注解。
- 静态推断：带 `from __future__ import annotations` 的正常 `int`、`bool`、`list`、`dict` 注解会被当成字符串类型；模型可见参数约束与实际 Python 函数意图不一致。项目多个文件使用该 future import，现有测试主要由脚本直接提供参数，没有证明模型看到了正确 schema。
- 最小复现建议：在使用 future annotations 的测试模块声明 `def read_items(count: int, enabled: bool = False)`，只检查生成 schema，不调用模型。再用未延迟注解的同签名函数作对照。
- 验收：两种声明的 schema 等价，整数/布尔类型正确，默认参数不被标成必填；不支持的联合/复杂注解应有明确策略，而非悄悄变为 string。

## C03：异步工具或 writer 可能被误报为已执行/已存储——优先

- 证据：[tools.py](../guardlab/agent/tools.py) 直接调用 `fn(**args)`；[task_agent.py](../guardlab/agent/task_agent.py) 的 `_execute` 将非字符串结果用 `json.dumps(..., default=str)` 序列化；[guard.py](../guardlab/guard.py) 的 `write_memory` 直接调用 writer，随后记录 `phase=stored`；[records.py](../guardlab/memory/records.py) 的 `stored` 仅判断批准与 record 存在。
- 静态推断：同步调用 `async def` 返回 coroutine，并未执行函数体。工具可能返回 coroutine 的字符串表示；异步 writer 可能未写入却返回 `stored=true`。
- 最小复现建议：定义只向本地列表追加公开文本的 async 工具与 async writer，分别经过真实入口；比较效果列表、回执和审计。另加一个普通函数返回 awaitable 的变体，避免只检查函数声明遗漏实际返回值。
- 验收：设计可选择明确拒绝异步回调或真正支持等待；两者均不得在效果未发生时声称成功。保留普通同步工具、返回 None 的合法同步 writer、提交后抛错等对照；不能把所有 None/False 返回值都武断视为写入失败。

## C04：新会话主体参数的假值被静默替换——优先

- 证据：[guard.py](../guardlab/guard.py) 新会话路径使用 `subject_id=subject_id or "default"`，而 `start_session` 明确要求非空字符串。现有会话路径又直接比较传入主体与已有主体。
- 静态推断：`run(subject_id="")`、`0`、`False` 在新会话被转成 default，绕过参数类型/非空校验；直接调用 start_session 和已有会话则行为不同。这是应用身份输入的一致性问题，尚未据此声称发生跨用户读取。
- 最小复现建议：分别向新会话 run、已有会话 run、start_session 传入空字符串、False、0、空列表；记录模型调用次数及是否创建会话。None 表示未提供主体的兼容用法单独作正常对照。
- 验收：只有明确允许的缺省值使用默认主体，其余非法值在模型调用和状态写入前拒绝；合法主体的持久记忆恢复不退化。

## C05：预算配置和计费输入缺少数值前置校验——优先

- 证据：[config.py](../guardlab/config.py) 把预算上限和价格转为 float；[budget.py](../guardlab/core/budget.py) 在构造时保存 limits/prices，`reserve` 直接比较 `spent + est > limit`，`estimate` 和 `charge` 未先验证计数及价格。
- 静态推断：NaN 上限可使比较始终为 false；负价格或负 token 数可能写入负累计值，下一次读账本才因已有校验报错。当前测试验证了损坏账本、正常预算和并发记账，但未见这些配置/入参的专门用例。
- 最小复现建议：只使用临时预算文件及公开虚构 provider，覆盖 NaN/Infinity/负值/布尔上限和价格、负 token 数、缺失 provider；不发出任何模型请求。检查失败前后账本是否保持有效。
- 验收：非法配置和 usage 在记账前拒绝；零价格、零预算的合法离线替身仍可使用；正常超限仍抛 BudgetExceeded。可按项目契约决定是否允许数值字符串，不能无意破坏已有配置。
- 本项不要求实现已经记录在文档中的跨进程在途费用预留，那是另一项更大的设计工作。

## C06：真实零 token 用量被当作缺失值——优先

- 证据：[chat_client.py](../guardlab/llm/chat_client.py) 使用 `prompt_tokens or est_in` 和 `completion_tokens or max_tokens`。
- 静态推断：provider 明确报告 0 时，会用估算值替代。例如空回复或仅某种内部输出时的零可计输出会被本地账本记成 max_tokens，导致额度提前耗尽。该问题影响项目内部计费记录，不能据此声称 provider 实际账单被改变。
- 最小复现建议：用假的 SDK 响应和记录型 BudgetTracker 接口，返回 prompt_tokens=0、completion_tokens=0；再覆盖 None 和 usage 缺失。检查 `charge` 参数和 ChatResponse.usage，不访问网络。
- 验收：合法零值保留；只有缺失时才使用约定估算值；异常类型/负值与 C05 的校验一致。输入零、输出零、仅一个字段缺失分别测试。

## C07：配置布尔值未严格校验——建议确认契约

- 证据：[config.py](../guardlab/config.py) 接受任意 `enabled`；[guard.py](../guardlab/guard.py) 多处直接按真假使用 reviewer、provenance_tagging 等值。插件自身的 `report_cases` 反而有明确布尔校验。
- 静态推断：字符串 `"false"` 会按真处理，数字 0/1 也可能被接受。YAML 布尔未加引号通常正确，但从 UI/环境变量生成配置时可能出现类型差异。
- 最小复现建议：对 dict 和 YAML 入口提供 true/false、字符串 "false"、0/1 和 None；核对实际启用插件及初始化是否明确报错。
- 验收建议：采用严格 bool 或明确的规范化规则，两个入口一致；相关错误在模型调用前暴露。本项属于配置 API 契约，需先确定兼容策略。

## 储备观察：不直接当作六个已确认缺陷

1. **配置对象别名。** `GuardConfig.from_dict` 直接持有 agent/pipeline/raw，GuardLAB 又保留同一 cfg；运行组件有的读取已复制标量，有的动态读取配置。修改调用方原始 dict 可能造成“报告配置”和“有效配置”不一致。建议先定义构造后冻结还是支持显式更新，再验证。与 C07 可按同一配置迭代处理。
2. **长会话快照成本。** [session.py](../guardlab/core/session.py) 每轮保存累计状态的 deepcopy，正常结束会话前不清理；固定每轮增量下，累计保留量可能为平方级。现有 30/50 轮测试验证行为而非资源上限。建议先以温和的离线 50/100/200 轮采集峰值与快照量，明确课程目标，再选择保留窗口或其他结构；不能未经约定删除回退历史。
3. **writer 完成后审计失败的回执契约。** 当前代码会抛出审计异常，而实际存储可能已发生；需明确调用方如何识别“已提交但记录失败”。已有 writer 自身抛错、禁止自动重试的测试应保留，不能将已知限制重复包装成新发现。

## 每轮独立验证交付

每轮先记录交付文件及哈希，使用新目录；针对本轮候选加入正常对照、无副作用断言及故障恢复检查。测试方保存首次失败、跳过和未完成项，不通过改产品代码消除失败。修复通过后按实际受影响路径回归；只有广泛变更或尚未解释的失败才扩大范围。最后整理各轮问题、修复依据和独立结果，不把运行次数当作安全强度。

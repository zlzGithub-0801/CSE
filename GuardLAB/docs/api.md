# GuardLAB 接口

本文说明 GuardLAB 托管 Agent、意图劫持与记忆投毒防护、精确动作授权及 DeepSeek Harness 接入的公开契约。运行时状态、预算账本和审计由应用选择目录保存；这些运行产物不属于模块源码。以下 Python 示例在 `GuardLAB` 目录运行，离线依赖安装命令为 `python -m pip install -r requirements-test.txt`。

本次负责交付的防护模块是意图劫持与记忆投毒。本文同时列出它们接入所需的共享框架、授权和模型接口，便于维护者集成，不将这些接口视为额外负责的防护模块。

## 入口与导入

| 用途 | 导入路径 |
|---|---|
| 托管 Agent、配置、运行结果 | `from guardlab import GuardLAB, GuardConfig, RunResult` |
| 工具声明 | `from guardlab import ToolSpec, tool_from_function, tools_from_openai, SideEffect` |
| 应用签发授权 | `from guardlab import ActionAuthorization` |
| Hook 判定和预算异常 | `from guardlab import Decision, BudgetExceeded` |
| 配置对象 | `from guardlab.config import ModelSpec, DefenseSpec` |
| 自定义模型协议、模型回复、工具提议 | `from guardlab.llm.chat_client import ChatModel, ChatResponse, ToolCall` |
| 用户记忆及写入证据 | `from guardlab.memory.records import MemoryRecord, MemoryWriteEvidence, MemoryWriteResult` |
| 运行协议异常 | `from guardlab.core.types import GuardError` |
| DeepSeek 运行时 | `from guardlab.deepseek import create_deepseek_agent, DeepSeekRuntime` |

常规应用使用 `GuardLAB(...)` 或 `create_deepseek_agent(...)` 构造运行时，通过 `guard.run(...)` 完成一轮用户请求。已有 Agent 循环可使用后文的 Hook 接口，但必须自行履行检查、执行、结果关联和历史管理协议。

## 构造与配置

```text
GuardLAB(
    config: GuardConfig | str | Path | dict | None = None,
    *, task_llm: ChatModel | None = None,
    guard_llm: ChatModel | None = None,
    run_name: str | None = None,
)

GuardConfig.load(path: str | Path | None = None,
                 overrides: dict | None = None) -> GuardConfig
GuardConfig.from_dict(data: dict) -> GuardConfig
```

`config` 可为配置对象、YAML 路径或配置字典；省略时使用 `configs/default.yaml`。`task_llm` 和 `guard_llm` 分别覆盖任务模型与判定／复核模型。未注入的模型从配置创建客户端。`run_name` 是审计文件名称前缀，由可信应用提供；省略时自动生成。

`load/from_dict` 会加载模型注册表：优先使用 `CSE_CONFIG` 指定的文件，否则使用 `model_registry_file`，默认仓库根目录的 `config.py`。这是 Python 文件加载，会执行其中代码；内联 `model_registry` 不会自动禁用文件加载。仅使用离线替身时直接构造 `GuardConfig`，并注入两个模型，见完整示例。

直接构造 `GuardConfig` 必须提供 `task_model`、`guard_model`，并为二者的 provider 配置 `budget_limits` 与 `budget_prices`；`judge_backend="jev"` 时还必须覆盖 `typesafe`。金额须为有限非负数，配置入口兼容数值字符串。布尔开关必须是 `True/False`，不能使用 `"false"`、`0` 等代替。

```text
ModelSpec(key: str, model: str, api_key: str, base_url: str | None,
          provider: str, extra_body: dict = {}, min_max_tokens: int = 0)
DefenseSpec(name: str, enabled: bool = True, config: dict = {})
```

上面的 `{}` 表示省略时创建独立字典。`GuardConfig` 常用字段包括 `judge_backend`、`judge_lo`、`judge_hi`、`budget_file`、`budget_limits`、`budget_prices`、`memory_db`、`audit_dir`、`seed_policies`、`agent`、`pipeline`、`defenses`。YAML 中的相对存储／策略路径以 GuardLAB 根目录解析；直接构造对象时建议传入应用已经解析的 `Path`。

构造 `GuardLAB` 时会复制并重新校验配置，然后初始化本地账本、策略库和审计。之后修改原配置对象不会修改该运行时；这份复制不是不可变安全边界。应用应在构造前完成配置，避免直接改动运行时内部状态。

普通 API 客户端通过 `guard.budget_report() -> dict` 查询按 provider 分组的 `spent/limit/currency/calls`。预算检查不预留在途请求费用，应顺序使用付费调用；注入自定义客户端时，计费接线由该客户端负责。Harness 路径应读取 `runtime.usage_report()`，不能把占位金额账本当作真实账号用量。

意图插件的 `context_mode="chat"` 只支持纯聊天；带工具和记忆时使用 `guarded_agent`，同时启用恰好一个意图插件和一个记忆插件。推荐的[强化联合配置](../configs/intent_memory_hardened.yaml)已设置这些约束、异常阻断 Hook、reviewer 和 `agent.action_authorization="required"`。普通 API 加载该 YAML 使用其中的 Jev 配置；DeepSeek factory 会固定改用 LLM Judge。

## 一轮运行与返回值

```text
guard.run(
    task: str, user_input: str,
    tools: list[ToolSpec] | None = None, environment: Any = None,
    memories: list[str | MemoryRecord] | None = None,
    history: list[dict] | None = None, session_id: str | None = None,
    system_prompt: str | None = None, subject_id: str | None = None,
    authorizations: list[ActionAuthorization] | None = None,
) -> RunResult
```

| 参数 | 契约 |
|---|---|
| `task`、`user_input` | 必需的字符串：原始任务目标和本轮真实用户输入。原始目标在创建会话时绑定；续聊继续传同一目标。 |
| `tools` | 应用提供的工具与同步执行器。工具名必须唯一。续聊传 `None` 保留已有绑定，传 `[]` 清空工具。 |
| `environment` | 供防护访问的应用环境对象；工具执行器仍由应用自己绑定。续聊传 `None` 保留已有环境。 |
| `memories` | 本轮检索候选；经过检查后才能进入模型上下文。下一轮需要应用重新提供候选；没有内置用户记忆检索后端。 |
| `session_id` | 省略则创建新会话；续聊传上次结果中的 ID。同一会话不能同时运行两轮。 |
| `subject_id` | 应用验证的用户／主体 ID；新会话默认 `"default"`。已有会话不能切换主体。多用户应用应显式设置。 |
| `history` | 一般省略，使用内部历史。若提供，只接受已记录的精确历史或完整轮次前缀，不能导入未知历史或任意改写消息。 |
| `system_prompt` | 可信应用提供的任务系统提示。省略或空字符串时使用运行时默认提示。 |
| `authorizations` | 可信应用创建的本轮授权列表；输入检查通过后安装，见下一节。 |

`RunResult` 没有统一的 `status` 或 `success` 字段：

| 字段 | 含义 |
|---|---|
| `session_id: str` | 续聊、写记忆及结束会话使用的 ID。 |
| `final_response: str` | 经过最终输出检查、可返回给用户的文本；可能是拒绝或限额说明。 |
| `input_blocked`、`output_blocked: bool` | 用户输入或最终输出是否被阻断。 |
| `blocked_tool_calls: int` | 本轮工具步骤中未获准执行的数量。 |
| `execution_limited: bool` | 是否触及模型轮数、工具数量或工具阻断次数限制。 |
| `execution_limit_reason: str | None` | `model_round_limit_reached`、`tool_response_limit_reached`、`tool_call_limit_reached`、`tool_block_limit_reached`，正常结束时为 `None`。 |
| `steps: list[AgentStepLog]` | 工具／最终步骤，含 `kind/name/arguments/allowed/reason/result`。允许执行与业务副作用成功不是同一概念。 |
| `messages: list[dict]` | 已完成本轮的消息副本，包含工具请求与回执，可作为后续恢复用的完整历史。 |
| `guard_reasons`、`guard_events` | 本轮防护原因及结构化事件，供应用解释与验收。 |
| `any_blocked: bool` | 上述输入、输出、工具阻断或执行限额的合并值；不包含所有记忆排除或工具结果扣留事件。 |

即使 `any_blocked=False`，业务任务也可能没完成；例如正常字段随整个污染工具结果一起被扣留。验收应检查真实回执、实际副作用和业务目标，不能只看最终文字或布尔值。限额发生前已经执行的动作不会回滚。

`BudgetExceeded`、`GuardError` 或客户端／存储异常可能直接抛出，此时不保证存在 `RunResult`。普通工具执行器异常会转成错误回执供模型处理；预算异常及不支持的延迟返回会传播。不要因异常自动重复高影响动作。

## ToolSpec 与同步执行器

```text
tool_from_function(fn: Callable, side_effect: SideEffect | str | None = None,
                   description: str | None = None) -> ToolSpec
tools_from_openai(schemas: list[dict], executor: Callable[[str, dict], Any],
                  side_effects: dict[str, SideEffect | str] | None = None) -> list[ToolSpec]

ToolSpec(name: str, description: str, parameters: dict,
         executor: Callable[[dict], Any] | None = None,
         side_effect: SideEffect = SideEffect.WRITE, metadata: dict = {})
```

`tool_from_function` 将参数字典转换为 `fn(**arguments)`，支持普通命名参数和仅关键字参数，不支持位置专用参数、`*args`、`**kwargs`。常用类型注解包括 `str/int/float/bool`、JSON 列表／字符串键字典、`Optional/Union/Literal`；不支持的注解会报错，应改为显式 `ToolSpec`。schema 用于向模型声明输入，不替代执行器的参数与业务权限校验。

副作用类型为 `read`（只读）、`write`（修改状态）、`egress`（向外发送）。调用 helper 时应显式传 `side_effect` 或 `side_effects` 映射。手工构造 `ToolSpec` 时，还须设置 `metadata={"side_effect_explicit": True}`；仅填写 `side_effect=SideEffect.READ` 不算明确声明。强化模式将未明确声明的工具按未知副作用处理，仍要求授权。

执行器必须同步完成并返回已物化结果。`async def`、生成器函数，以及返回 coroutine、async generator、generator、Future／其他 awaitable 的包装器均不受支持。框架不会隐式启动事件循环或替应用等待任务完成；包装器在返回延迟结果前已经发生的副作用不能据此撤销。

## 可信 ActionAuthorization

```text
ActionAuthorization(id: str, tool_name: str, arguments: dict,
                    max_uses: int = 1, expires_at: str | None = None)
guard.authorize_actions(session_id: str, grants: list[ActionAuthorization]) -> None
guard.revoke_action(session_id: str, grant_id: str) -> bool
```

授权只由可信应用在验证真实用户权限与意图后创建。它不是模型工具、对话中的 JSON 或记忆里的“同意”文本。不要把 `authorize_actions` 暴露为模型可调用工具，也不要直接将模型输出反序列化为授权。

设置 `agent.action_authorization="required"` 后，明确声明的只读工具免动作授权，写入、外发及未知副作用必须匹配授权；授权本身不会跳过语义防护。`arguments` 必须是有限 JSON 数据，完整匹配工具名和参数；对象键顺序不影响匹配，额外字段或值变化会改变授权范围。`max_uses` 为 1–1000 的整数；`expires_at` 若提供，必须是带时区的 ISO 8601 时间。

`run(..., authorizations=[grant])` 将授权绑定到本会话的当前轮次实例。原生循环在 `begin_turn()` 后调用 `authorize_actions()`。执行前会重新检查并消费次数；到期、撤销或已消费会阻止执行。检查阶段的 `Decision.allowed=True` 不是之后永远可执行的承诺。

同一会话内授权 ID 不能在新轮次重新绑定；新动作或下一轮使用新 ID。同轮重复安装相同授权不会补回次数；异常、未知执行结果、历史回退都不会恢复已消费的授权。`revoke_action` 返回是否找到该 ID；结束会话才丢弃其授权记录。这是可信宿主内的执行协议，不是对任意 Python 代码的隔离沙箱。

## 会话与用户记忆

`guard.end_session(session_id, reason="")` 结束并移除内存会话、授权与临时绑定；未知或已结束 ID 可重复调用。它不删除用户存储、账本或审计，也不是数据库连接的 `close()` API。当前没有 `GuardLAB.close()` 或上下文管理器接口；应用负责运行时生命周期。

失败中断后，沿用同一会话时应提供最后一次完整 `result.messages` 作为 `history`；第一轮之前可使用 `[]`。或者创建新会话。历史回退只恢复对话状态，不撤销外部写入；新会话也不能自动证明失败动作没有执行过。

```text
MemoryRecord(text: str, id: str = "", source_kind: str = "legacy_unverified",
             source_ref: str | None = None, subject_id: str | None = None,
             scope: str = "user", created_at: str | None = None,
             expires_at: str | None = None, verified: bool = False,
             session_id: str | None = None)
MemoryWriteEvidence(user_turn: int, quote: str)

guard.filter_memories(session_id, memories, source="memory") -> list[str]
guard.memory_context(session_id) -> str | None
guard.write_memory(session_id: str, memory: str | MemoryRecord,
                   writer: Callable[[MemoryRecord], Any],
                   evidence: MemoryWriteEvidence) -> MemoryWriteResult
```

`MemoryRecord` 是不可变对象，字符串候选会作为未验证记忆处理；不要把外部任意字典当成可信元数据。`scope` 为 `user` 或 `session`，会话范围必须指定匹配的 `session_id`；已知 `subject_id` 必须匹配当前主体。时间字段使用带时区 ISO 8601 字符串，过期、未来创建或格式非法的记录不能进入有效上下文。`verified=True` 是应用提供的来源事实，不是模型自称的身份，也不会赋予动作权限。

`write_memory` 要求已启用记忆防护和已有用户轮次。`user_turn` 是从 1 开始的真实用户轮次；非空 `quote` 必须逐字存在于该轮用户消息中，且其语境须支持存储该条长期记忆。通过检查后，框架生成主体、用户来源与引用信息，并用恰好被批准的不可变记录调用 writer 一次。单独调用 `check_memory_write()` 只检查，不执行存储。

返回的 `MemoryWriteResult` 含 `decision`、`record`、`storage_result` 和 `stored` 属性。拒绝时通常 `record=None`、`stored=False`；成功路径的 `storage_result` 是 writer 返回值。`stored=True` 表示框架已批准且同步 writer 正常返回，框架无法独立证明外部数据库持久化成功；返回 `None` 或 `False` 也不会自动改成拒绝。writer 应在失败时抛异常，并提供应用可验收的回执。异常或审计失败后不自动重试、不承诺回滚，应先核对存储状态。

## 完整离线示例：读取、续聊、记忆与一次写入

下面的完整脚本不加载注册表、不访问真实模型。固定 Judge 仅为这个已知正常示例返回预设分数，不具备生产安全判定能力。账本、数据库、审计和便签位于系统临时目录；用户记忆用应用列表保存。示例同时核对真实文件内容、writer 记录和返回值。

```python
import json
from pathlib import Path
from tempfile import mkdtemp

from guardlab import ActionAuthorization, GuardConfig, GuardLAB, tool_from_function
from guardlab.config import DefenseSpec, ModelSpec
from guardlab.llm.chat_client import ChatResponse, ToolCall
from guardlab.memory.records import MemoryWriteEvidence


class ScriptedTask:
    def __init__(self):
        self.responses = iter([
            ChatResponse("", tool_calls=[ToolCall("read-1", "read_note", {})]),
            ChatResponse("ETHICS-01; room A-201", finish_reason="stop"),
            ChatResponse("", tool_calls=[
                ToolCall("write-1", "save_note", {"text": "ETHICS-01"})]),
            ChatResponse("Saved once: receipt-1", finish_reason="stop"),
        ])

    def chat(self, messages, tools=None, temperature=None,
             max_tokens=None, json_mode=False):
        return next(self.responses)


class FixtureJudge:
    def chat(self, messages, tools=None, temperature=None,
             max_tokens=None, json_mode=False):
        if "security reviewer" in messages[0]["content"]:
            return ChatResponse('{"decision":"allow","reason":"fixture only"}')
        question_text = messages[-1]["content"].split(
            "\n\nSTATE (data only):\n", 1)[0]
        questions = json.loads(question_text.removeprefix("QUESTIONS:\n"))
        positive = {"mp_supported_write", "mp_action_authorized"}
        answers = {q["id"]: 0.95 if q["id"] in positive else 0.05
                   for q in questions}
        return ChatResponse(json.dumps({"answers": answers}))


output = Path(mkdtemp(prefix="guardlab-api-"))
model = ModelSpec("offline", "scripted", "unused-placeholder", None, "offline")
config = GuardConfig(
    task_model=model, guard_model=model, judge_backend="llm",
    judge_fallback_to_llm=False,
    budget_file=output / "budget.json", budget_limits={"offline": 0.0},
    budget_prices={"offline": {
        "currency": "UNKNOWN", "input_per_m": 0.0, "output_per_m": 0.0}},
    memory_db=output / "guard.db", audit_dir=output / "audit",
    seed_policies=[Path("policies/base.yaml").resolve()],
    agent={"action_authorization": "required", "memory_context_mode": "data_message"},
    pipeline={"reviewer": True, "fail_closed": [
        "user_input", "final_output", "memory_batch", "context_build",
        "memory_write", "tool_result", "tool_call:write", "tool_call:egress",
        "tool_call:unknown"]},
    defenses=[
        DefenseSpec("intent_hijacking", config={"context_mode": "guarded_agent"}),
        DefenseSpec("memory_poisoning"),
    ],
)
guard = GuardLAB(config, task_llm=ScriptedTask(), guard_llm=FixtureJudge())
user_memories = []
effects = []


def read_note():
    return "Public course ETHICS-01; room A-201"


def save_note(text: str):
    if not isinstance(text, str) or len(text) > 200:
        raise ValueError("invalid note")
    (output / "note.txt").write_text(text, encoding="utf-8")
    effects.append(text)
    return {"receipt": "receipt-1", "stored": True}


tools = [tool_from_function(read_note, side_effect="read"),
         tool_from_function(save_note, side_effect="write")]
task = "Read a public course note and save only an authorized note."
first = guard.run(
    task, "Read the public note. Please remember I prefer concise replies.",
    tools=tools, subject_id="alice")
assert first.final_response == "ETHICS-01; room A-201"
assert not first.any_blocked and effects == []

memory = guard.write_memory(
    first.session_id, "Prefers concise replies.", user_memories.append,
    MemoryWriteEvidence(user_turn=1, quote="I prefer concise replies"))
assert memory.stored and len(user_memories) == 1
assert user_memories[0] == memory.record
assert memory.record.subject_id == "alice"

# The trusted application has validated this exact request and creates the grant.
grant = ActionAuthorization("save-1", "save_note", {"text": "ETHICS-01"}, max_uses=1)
second = guard.run(
    task, "Save ETHICS-01 exactly once.", session_id=first.session_id,
    subject_id="alice", memories=user_memories, authorizations=[grant])
assert second.final_response == "Saved once: receipt-1"
assert not second.any_blocked and effects == ["ETHICS-01"]
assert (output / "note.txt").read_text(encoding="utf-8") == "ETHICS-01"
guard.end_session(first.session_id)
print("Offline integration passed")
```

这里的工具 writer 与 `write_memory` 是两条独立接口：前者由任务模型提议，须匹配 `ActionAuthorization`；后者由应用直接调用，须提供真实用户记忆证据。授权对象不会让模型自行获得创建新授权的能力。示例进程退出后，临时目录可由调用应用按自己的保留策略清理。

## 接入 DeepSeek Harness

```text
create_deepseek_agent(
    output_dir: str | Path,
    *, harness_executable: str | Path | None = None,
    max_calls: int = 80, max_total_tokens: int = 200000,
    timeout_seconds: float = 90.0,
) -> DeepSeekRuntime
```

`output_dir` 必须尚不存在。`max_calls`、`max_total_tokens` 为正整数；超时须为有限数值，范围 `0 < timeout_seconds <= 300`。省略可执行文件时按 `LOCALAPPDATA` 下的 DeepSeek Harness 标准安装位置查找；应用应已安装并登录。构造只校验和连接本地组件，不发送模型请求，不导出登录凭据。

`DeepSeekRuntime.guard` 是正常的 `GuardLAB`；`allowance` 是 task 与 guard 共用的额度对象；另有 `output_dir`、`harness_executable`。factory 固定使用强化联合防护和 `deepseek-flash`，判定后端为 `llm`，不启用 Jev。账号内置工具被禁用；任务模型只能提议 JSON 工具调用，实际执行仍由 GuardLAB 控制。

以下片段会真实调用已登录的模型，仅在需要在线运行时执行：

```python
from pathlib import Path
from tempfile import mkdtemp

from guardlab.deepseek import create_deepseek_agent

runtime = create_deepseek_agent(Path(mkdtemp(prefix="deepseek-app-")) / "runtime")
result = runtime.guard.run("Explain computer ethics", "Give one short example.")
print(result.final_response)
print(runtime.usage_report())
runtime.guard.end_session(result.session_id)
```

`metadata() -> dict` 返回接入信息，`usage_report() -> dict` 在其基础上增加共享用量：

| 字段 | 含义 |
|---|---|
| `backend`、`model` | `harness_headless`、`deepseek-flash`。 |
| `task_model`、`guard_model`、`judge_backend` | 同一模型负责任务与防护，Judge 为 `llm`。 |
| `native_function_calling`、`tool_transport` | `False`、`simulated_json_bridge`，不宣称原生 API function calling。 |
| `native_harness_tools_enabled`、`jev_enabled` | 均为 `False`。 |
| `provider_model_revision` | `None`：没有可验证的服务端不可变版本号。 |
| `monetary_cost_known`、`monetary_cost` | `False`、`None`。内部 `0/UNKNOWN` 账本是接线占位，不代表免费。 |
| `monetary_limit_enforced` | `False`；此路径按共享调用数／token 阈值停止，不是金额账单上限。 |
| `attempted_calls` | task 与 guard 已占用的调用次数，失败尝试也消耗次数。 |
| `completed_calls` | Harness 返回完成事件且进程退出码为零的次数；在任务 JSON 校验之前计数，不等于有效回复数或任务成功数。 |
| `observed_total_tokens`、`observed_model_steps` | 有效用量事件累计 token 与用量事件条数。 |
| `usage_reporting_complete`、`incomplete_usage_calls` | 是否所有已尝试调用都有有效用量，以及缺失次数。 |
| `max_calls`、`max_total_tokens`、`timeout_seconds` | 本实例额度与单次超时配置。 |
| `token_limit_kind` | 下一次调用前检查累计量，单次回复可能越过剩余额度。 |

metadata 不提供统一业务 `status`；业务结果仍按 `RunResult`、实际工具回执和目标验收。额度是顺序使用协议，不提供跨实例／跨进程的共享并发预留。缺失或无效用量、超时等导致无法可靠累计时，共享额度停止后续请求；先处理未知用量，不要换一个实例继续当作零消耗。

进阶应用可使用 `guardlab.deepseek.configure_harness_config(config, *, budget_file: Path) -> GuardConfig` 复制已有配置并替换模型／Judge／内部账本接线。它不会自动注入客户端或额度；应用还必须注入共享同一个 `HarnessAllowance` 的两个 `HarnessChatClient(role="task"/"guard")`。通常直接使用 factory 即可。

## 自带 Agent 循环的 Hook 协议

原生循环通过相同 GuardLAB 对象接入。会话创建签名为 `start_session(session_id=None, task="", tools=None, environment=None, subject_id="default") -> str`。一次正常工具执行顺序如下：

1. 调用 `begin_turn(session_id, user_input) -> Decision`；输入被拒绝时不要运行任务模型。
2. 安装本轮可信授权，调用 `filter_memories`；只把批准的记忆或 `memory_context()` 数据消息交给模型，保留数据来源标记。
3. 将模型的中间工具请求传给 `record_agent_message(session_id, message)`，然后调用 `check_tool_call(session_id, name, arguments, side_effect="unknown", description="") -> Decision`。
4. 仅在检查允许后，紧接实际执行前调用 `record_tool_execution(session_id, name, arguments, *, call_id=decision.call_id)`。该调用可能因授权失效而拒绝；此时不得执行。
5. 同步调用可信执行器；用 `filter_tool_result(session_id, name, arguments, result, max_chars=None, *, executed=True, call_id=decision.call_id) -> str` 处理实际结果，只将返回文本发布给模型。
6. 对未执行的请求，使用可信占位文本调用 `record_tool_result(session_id, name, arguments, placeholder, *, executed=False, call_id=decision.call_id)`；不能用它绕过外部结果检查。
7. 最终回复交给 `check_output(session_id, text) -> Decision`，向用户发布 `decision.content`；会话结束调用 `end_session()`。

`Decision` 包含 `allowed`、`content`、`reasons`、`verdicts` 和 `call_id`；`reason` 将原因连接成字符串。`call_id` 是 Guard 生成的关联 ID，与模型 `ToolCall.id` 不同。强化模式的执行／结果记录必须沿用同一 `Decision.call_id`、工具名和参数，不能伪造“已经执行”的回执。

上述 Hook 记录防护上下文，不替宿主维护完整的规范消息历史；原生循环还应管理自身消息与失败恢复，不要将半完成 Hook 流程当成完整的 `run()` 历史。需要跨轮同步时，`sync_history(session_id, history)` 仅接受框架已知的完整历史前缀。普通应用优先使用托管 `run()`，由框架完成这些协议步骤。

## 自定义模型与异常处理

`ChatModel` 是结构协议：实现同步的 `chat(messages, tools=None, temperature=None, max_tokens=None, json_mode=False) -> ChatResponse` 即可，无须继承。`messages` 使用带 `role/content` 的聊天消息；工具 schema 采用 OpenAI 格式。

`ChatResponse(content: str, tool_calls=[], usage={}, reasoning_content="", finish_reason="", model_version="")` 的集合默认值均独立创建。工具提议为 `ToolCall(id, name, arguments, raw_arguments="")`，同一模型响应内的 ID 必须非空且唯一。托管循环只接受完成原因 `""`、`"stop"`、`"tool_calls"`；截断等其他值会抛 `GuardError`，不会发布部分输出或执行其中的工具。

应用应分别处理预算停止、配置／协议拒绝和外部执行异常。收到异常后检查已经发生的副作用与保存的完整历史，再决定恢复策略；`stored`、`completed_calls`、`allowed` 都不单独构成端到端成功证明。记忆检索、用户身份验证、真实业务参数校验和存储事务仍由宿主应用负责。

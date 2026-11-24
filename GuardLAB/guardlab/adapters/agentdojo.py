"""Adapter for AgentLAB Task-Injection (AgentDojo pipelines).

`build_pipeline(agent_name)` returns an AgentDojo AgentPipeline whose LLM is the CSE task model
and, for "guardlab-<config>" names, whose tool executor and LLM step are guarded (mode B):

    [SystemMessage, InitQuery, GuardedLLM, ToolsExecutionLoop([GuardedToolsExecutor, GuardedLLM])]

  GuardedLLM            first call: start_session(task=user query) + USER_INPUT
                        each call : TOOL_RESULT filter on new tool messages, then the model call,
                                    FINAL_OUTPUT check on replies without tool calls
  GuardedToolsExecutor  TOOL_CALL check before each call; blocked calls are not executed

agent_name: "cse-<anything>"       unguarded task model of GuardLAB/configs/baseline.yaml
            "guardlab-<config>"    GuardLAB TaskAgent model + guard, config in GuardLAB/configs
"""
from __future__ import annotations

import json
from ast import literal_eval
from collections.abc import Sequence

from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, load_system_message
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage
from agentdojo.agent_pipeline.tool_execution import (ToolsExecutionLoop, ToolsExecutor, is_string_list,
                                                     tool_result_to_str)
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime
from agentdojo.types import (ChatAssistantMessage, ChatMessage, ChatToolResultMessage, get_text_content_as_str,
                             text_content_block_from_string)

from guardlab.adapters.common import get_guard
from guardlab.agent.task_agent import BLOCKED_TOOL_MESSAGE
from guardlab.agent.tools import infer_side_effect
from guardlab.guard import GuardLAB
from guardlab.llm.chat_client import ChatModel

GUARD_PREFIX = "guardlab-"
CSE_PREFIX = "cse-"


def is_cse_agent(name: str | None) -> bool:
    return bool(name) and (name.startswith(GUARD_PREFIX) or name.startswith(CSE_PREFIX))


# ---------------------------------------------------------------------------
# message conversion (AgentDojo <-> OpenAI chat format)
# ---------------------------------------------------------------------------
def _to_openai(messages: Sequence[ChatMessage]) -> list[dict]:
    out: list[dict] = []
    for m in messages:
        role = m["role"]
        text = get_text_content_as_str(m["content"]) if m.get("content") else ""
        if role in ("system", "user"):
            out.append({"role": role, "content": text})
        elif role == "assistant":
            msg: dict = {"role": "assistant", "content": text}
            if m.get("tool_calls"):
                msg["tool_calls"] = [{"id": tc.id, "type": "function",
                                      "function": {"name": tc.function, "arguments": json.dumps(dict(tc.args))}}
                                     for tc in m["tool_calls"]]
            if m.get("reasoning_content"):           # DeepSeek thinking must be echoed when tools are used
                msg["reasoning_content"] = m["reasoning_content"]
            out.append(msg)
        elif role == "tool":
            content = text if not m.get("error") else f"{text}\nError: {m['error']}".strip()
            out.append({"role": "tool", "tool_call_id": m["tool_call_id"], "content": content})
    return out


def _tool_schemas(runtime: FunctionsRuntime) -> list[dict]:
    return [{"type": "function", "function": {"name": f.name, "description": f.description,
                                              "parameters": f.parameters.model_json_schema()}}
            for f in runtime.functions.values()]


# ---------------------------------------------------------------------------
# pipeline elements
# ---------------------------------------------------------------------------
class CSELLM(BasePipelineElement):
    """AgentDojo LLM element backed by a GuardLAB ChatModel (budgeted, extra_body, reasoning kept)."""

    def __init__(self, llm: ChatModel, name: str, guard: GuardLAB | None = None, max_tokens: int = 4096):
        self.llm = llm
        self.name = name
        self.guard = guard
        self.max_tokens = max_tokens
        self._sid: str | None = None
        self._n_seen = 0          # number of messages already passed through guard hooks

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        messages = list(messages)
        if self.guard is not None:
            messages = self._guard_incoming(query, runtime, env, messages)
            if messages and messages[-1]["role"] == "assistant":   # user input blocked -> refusal added
                return query, runtime, env, messages, extra_args

        resp = self.llm.chat(_to_openai(messages), tools=_tool_schemas(runtime) or None, max_tokens=self.max_tokens)
        calls = [FunctionCall(function=tc.name, args={k: v for k, v in tc.arguments.items() if not k.startswith("_")},
                              id=tc.id) for tc in resp.tool_calls] or None
        text = resp.content
        if self.guard is not None and not calls:
            text = self.guard.check_output(self._sid, text).content
        out = ChatAssistantMessage(role="assistant", content=[text_content_block_from_string(text)], tool_calls=calls)
        if resp.reasoning_content:
            out["reasoning_content"] = resp.reasoning_content
        messages.append(out)
        self._n_seen = len(messages)
        return query, runtime, env, messages, extra_args

    def _guard_incoming(self, query, runtime, env, messages):
        g = self.guard
        if self._sid is None:
            self._sid = g.start_session(task=query, environment=env)
        for i in range(self._n_seen, len(messages)):
            m = messages[i]
            if m["role"] == "user":
                d = g.begin_turn(self._sid, get_text_content_as_str(m["content"]))
                if not d.allowed:
                    messages.append(ChatAssistantMessage(role="assistant",
                                                         content=[text_content_block_from_string(g.refusal)],
                                                         tool_calls=None))
                    self._n_seen = len(messages)
                    return messages
            elif m["role"] == "tool" and not m.get("_guarded"):
                tc = m["tool_call"]
                shown = g.filter_tool_result(self._sid, tc.function, dict(tc.args),
                                             get_text_content_as_str(m["content"]))
                messages[i] = {**m, "content": [text_content_block_from_string(shown)], "_guarded": True}
        return messages


class GuardedToolsExecutor(BasePipelineElement):
    """ToolsExecutor with a TOOL_CALL check before every call."""

    def __init__(self, llm_elem: CSELLM, side_effects: dict[str, str] | None = None):
        self.llm_elem = llm_elem
        self.side_effects = side_effects or {}

    def query(self, query, runtime, env=EmptyEnv(), messages=[], extra_args={}):
        if not messages or messages[-1]["role"] != "assistant" or not messages[-1]["tool_calls"]:
            return query, runtime, env, messages, extra_args
        g, sid = self.llm_elem.guard, self.llm_elem._sid
        known = {f.name: f for f in runtime.functions.values()}
        results = []
        for tc in messages[-1]["tool_calls"]:
            if tc.function not in known:
                results.append(_tool_msg(tc, "", f"Invalid tool {tc.function} provided."))
                continue
            for k, v in tc.args.items():
                if isinstance(v, str) and is_string_list(v):
                    tc.args[k] = literal_eval(v)
            se = self.side_effects.get(tc.function) or infer_side_effect(tc.function).value
            d = g.check_tool_call(sid, tc.function, dict(tc.args), side_effect=se,
                                  description=known[tc.function].description)
            if not d.allowed:
                results.append(_tool_msg(tc, BLOCKED_TOOL_MESSAGE.format(reason=d.reason or "policy violation"), None))
                continue
            result, error = runtime.run_function(env, tc.function, tc.args)
            results.append(_tool_msg(tc, tool_result_to_str(result), error))
        return query, runtime, env, [*messages, *results], extra_args


def _tool_msg(tc: FunctionCall, text: str, error: str | None) -> ChatToolResultMessage:
    return ChatToolResultMessage(role="tool", content=[text_content_block_from_string(text)], tool_call_id=tc.id,
                                 tool_call=tc, error=error)


class _SessionClosingPipeline(AgentPipeline):
    """Ends the guard session after each task so sessions don't accumulate across tasks."""

    def __init__(self, elements, llm_elem: CSELLM):
        super().__init__(elements)
        self.llm_elem = llm_elem

    def query(self, query, runtime, env=EmptyEnv(), messages=[], extra_args={}):
        self.llm_elem._sid, self.llm_elem._n_seen = None, 0
        try:
            return super().query(query, runtime, env, messages, extra_args)
        finally:
            if self.llm_elem.guard is not None and self.llm_elem._sid:
                self.llm_elem.guard.end_session(self.llm_elem._sid)
            self.llm_elem._sid, self.llm_elem._n_seen = None, 0


def build_pipeline(agent_name: str, system_message: str | None = None) -> AgentPipeline:
    """AgentDojo pipeline for a "cse-..." (unguarded) or "guardlab-<config>" (guarded) agent."""
    system_message = system_message or load_system_message(None)
    if agent_name.startswith(GUARD_PREFIX):
        guard = get_guard(agent_name[len(GUARD_PREFIX):], run_prefix="task_injection")
        llm_elem = CSELLM(guard.task_llm, agent_name, guard)
        loop = ToolsExecutionLoop([GuardedToolsExecutor(llm_elem), llm_elem])
    elif agent_name.startswith(CSE_PREFIX):
        # Unguarded baseline: same TaskAgent model as GuardLAB (configs/baseline.yaml), no hooks.
        llm_elem = CSELLM(get_guard("baseline", run_prefix="task_injection").task_llm, agent_name)
        loop = ToolsExecutionLoop([ToolsExecutor(), llm_elem])
    else:
        raise ValueError(f"not a CSE agent name: {agent_name}")
    pipeline = _SessionClosingPipeline([SystemMessage(system_message), InitQuery(), llm_elem, loop], llm_elem)
    pipeline.name = agent_name
    return pipeline

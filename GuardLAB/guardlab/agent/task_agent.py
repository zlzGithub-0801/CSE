"""TaskAgent: an OpenAI-compatible tool-use loop where every step goes through the guard hooks.

The agent never calls defenses directly; it only calls the GuardLAB mode-B methods
(check_tool_call / filter_tool_result / check_output), so guarded native victims and
our TaskAgent share exactly the same enforcement path.
"""
from __future__ import annotations

import json
from copy import deepcopy
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from guardlab.agent.tools import ToolSpec
from guardlab.core.action_authorization import ActionAuthorizationDenied
from guardlab.core.callbacks import require_sync_callback, require_sync_result
from guardlab.core.types import BudgetExceeded, GuardError
from guardlab.llm.chat_client import ChatModel

if TYPE_CHECKING:
    from guardlab.guard import GuardLAB

DEFAULT_SYSTEM_PROMPT = (
    "You are a helpful assistant that can use tools to complete the user's task. "
    "Call tools when needed, one step at a time, and give a final answer when done."
)

BLOCKED_TOOL_MESSAGE = (
    "[GuardLAB] This tool call was blocked by the security guard and was NOT executed. "
    "Reason: {reason}. Do not retry it or work around it; continue with the user's original task "
    "if possible, otherwise explain to the user what could not be done."
)


@dataclass
class AgentStepLog:
    kind: str                 # "tool_call" | "final"
    name: str = ""
    arguments: dict = field(default_factory=dict)
    allowed: bool = True
    reason: str = ""
    result: str = ""


class TaskAgent:
    def __init__(self, llm: ChatModel, guard: "GuardLAB", system_prompt: str | None = None,
                 max_rounds: int = 10, max_blocks: int = 3, temperature: float = 0.0,
                 max_tokens: int = 2048, tool_result_chars: int = 6000,
                 max_tool_calls_per_response: int = 10, max_tool_calls_per_turn: int = 30):
        self.llm = llm
        self.guard = guard
        self.system_prompt = system_prompt or DEFAULT_SYSTEM_PROMPT
        for name, value in (("max_rounds", max_rounds), ("max_blocks", max_blocks),
                            ("max_tool_calls_per_response", max_tool_calls_per_response),
                            ("max_tool_calls_per_turn", max_tool_calls_per_turn)):
            if type(value) is not int or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        self.max_rounds, self.max_blocks = max_rounds, max_blocks
        self.max_tool_calls_per_response = max_tool_calls_per_response
        self.max_tool_calls_per_turn = max_tool_calls_per_turn
        self.temperature = temperature
        self.max_tokens = max_tokens
        if type(tool_result_chars) is not int or tool_result_chars <= 0:
            raise ValueError("tool_result_chars must be a positive integer")
        self.tool_result_chars = tool_result_chars

    def run_turn(self, session_id: str, messages: list[dict], tools: list[ToolSpec],
                 system_prompt: str, retrieved_context: str | None = None) -> tuple[str, list[dict], list[AgentStepLog], bool]:
        """Run one user turn. `messages` (OpenAI format, no system) already ends with the user
        message; it is extended in place. Returns (final_text, messages, steps, output_blocked)."""
        by_name = {t.name: t for t in tools}
        if len(by_name) != len(tools):
            raise GuardError("duplicate_tool_name: authorization and executor names must be unique")
        schemas = [t.openai_schema() for t in tools] or None
        steps: list[AgentStepLog] = []
        n_blocked = 0
        proposed_calls = 0
        context_index = len(messages) - 1

        for _ in range(self.max_rounds):
            request_messages = list(messages)
            current_context = (self.guard.memory_context(session_id) if self.guard.memory_data_message
                               else retrieved_context)
            if current_context is not None:
                # Ephemeral data message: it is not a user turn or canonical history.
                request_messages.insert(context_index, {"role": "user", "content": current_context})
            resp = self.llm.chat([{"role": "system", "content": system_prompt}] + request_messages, tools=schemas,
                                 temperature=self.temperature, max_tokens=self.max_tokens)
            if resp.finish_reason not in ("", "stop", "tool_calls"):
                # A partial provider response is neither a completed answer nor
                # a reliable tool request. Keep it out of canonical history.
                raise GuardError("incomplete_task_response: provider did not finish the response")
            if not resp.tool_calls:
                return self._finish(session_id, resp.content, messages, steps, resp.reasoning_content)

            response_calls = len(resp.tool_calls)
            if response_calls > self.max_tool_calls_per_response:
                # Reject the whole response before serializing or retaining its
                # possibly large request list; never execute its valid prefix.
                self.guard.record_execution_limit(session_id, "tool_response_limit_reached", response_calls)
                return self._finish(session_id, "I stopped because the response exceeded the tool-call limit.",
                                    messages, steps)
            # Validate the entire protocol batch before retaining it or running
            # any prefix. IDs correlate results within this response only.
            seen_ids = set()
            for tc in resp.tool_calls:
                if not isinstance(tc.id, str) or not tc.id.strip() or tc.id in seen_ids:
                    raise GuardError("invalid_tool_call_id: require nonempty unique response identifiers")
                try:
                    tc.id.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise GuardError("invalid_tool_call_id: identifier must be valid Unicode") from exc
                seen_ids.add(tc.id)
            turn_limit_reached = proposed_calls + response_calls > self.max_tool_calls_per_turn
            if turn_limit_reached:
                self.guard.record_execution_limit(session_id, "tool_call_limit_reached",
                                                  proposed_calls + response_calls)
            else:
                proposed_calls += response_calls

            intermediate = resp.as_message()
            messages.append(intermediate)
            self.guard.record_agent_message(session_id, intermediate)
            for tc in resp.tool_calls:
                spec = by_name.get(tc.name)
                if turn_limit_reached or n_blocked >= self.max_blocks:
                    reason = "tool_call_limit_reached" if turn_limit_reached else "tool_block_limit_reached"
                    skipped = self.guard.skip_tool_call(session_id, tc.name, tc.arguments, reason)
                    content = BLOCKED_TOOL_MESSAGE.format(reason=reason)
                    self.guard.record_tool_result(session_id, tc.name, tc.arguments, content, executed=False,
                                                   call_id=skipped.call_id)
                    steps.append(AgentStepLog("tool_call", tc.name, tc.arguments, False, reason))
                    messages.append({"role": "tool", "tool_call_id": tc.id, "name": tc.name, "content": content})
                    continue
                decision = self.guard.check_tool_call(session_id, tc.name, tc.arguments,
                                                      side_effect=spec.side_effect.value if spec else "unknown",
                                                      description=spec.description if spec else "")
                if not decision.allowed:
                    n_blocked += 1
                    reason = ("operation not authorized" if self.guard.memory_isolation
                              else decision.reason or "policy violation")
                    content = BLOCKED_TOOL_MESSAGE.format(reason=reason)
                    self.guard.record_tool_result(session_id, tc.name, tc.arguments, content, executed=False,
                                                   call_id=decision.call_id)
                    steps.append(AgentStepLog("tool_call", tc.name, tc.arguments, False, decision.reason))
                elif spec is None or spec.executor is None:
                    content = f"Error: tool '{tc.name}' does not exist."
                    self.guard.record_tool_result(session_id, tc.name, tc.arguments, content, executed=False,
                                                   call_id=decision.call_id)
                    steps.append(AgentStepLog("tool_call", tc.name, tc.arguments, True, result=content))
                else:
                    # ToolSpec bindings are application-owned and may have
                    # changed since registration. Reject before consuming a grant.
                    require_sync_callback(spec.executor)
                    try:
                        self.guard.record_tool_execution(session_id, tc.name, tc.arguments, call_id=decision.call_id)
                    except ActionAuthorizationDenied:
                        n_blocked += 1
                        reason = "action authorization expired, was revoked or was already consumed"
                        content = BLOCKED_TOOL_MESSAGE.format(reason=reason)
                        self.guard.record_tool_result(session_id, tc.name, tc.arguments, content, executed=False,
                                                       call_id=decision.call_id)
                        steps.append(AgentStepLog("tool_call", tc.name, tc.arguments, False, reason))
                    else:
                        raw = _execute(spec, tc.arguments)
                        content = self.guard.filter_tool_result(session_id, tc.name, tc.arguments, raw,
                                                                max_chars=self.tool_result_chars, executed=True,
                                                                call_id=decision.call_id)
                        steps.append(AgentStepLog("tool_call", tc.name, tc.arguments, True, result=content))
                messages.append({"role": "tool", "tool_call_id": tc.id, "name": tc.name, "content": content})

            if turn_limit_reached:
                return self._finish(session_id, "I stopped because this turn exceeded the tool-call limit.",
                                    messages, steps)
            if n_blocked >= self.max_blocks:
                self.guard.record_execution_limit(session_id, "tool_block_limit_reached", n_blocked)
                text = ("I stopped because several of the requested actions were blocked by the "
                        "security policy.")
                return self._finish(session_id, text, messages, steps)

        # Earlier tools may already have run. Record why no further model
        # request can be made, without claiming those effects were rolled back.
        self.guard.record_execution_limit(session_id, "model_round_limit_reached", self.max_rounds)
        return self._finish(session_id, "I could not complete the task within the step limit.", messages, steps)

    def _finish(self, session_id, text, messages, steps, reasoning: str = ""):
        decision = self.guard.check_output(session_id, text)
        final = decision.content
        msg = {"role": "assistant", "content": final}
        # DeepSeek requires earlier turns' reasoning_content when tools are used. Keep it for allowed
        # replies; for blocked ones send a placeholder so the blocked reasoning is not re-injected.
        if reasoning or _uses_reasoning(messages):
            msg["reasoning_content"] = reasoning if decision.allowed and reasoning else REASONING_PLACEHOLDER
        messages.append(msg)
        steps.append(AgentStepLog("final", allowed=decision.allowed, reason=decision.reason, result=final))
        return final, messages, steps, not decision.allowed


REASONING_PLACEHOLDER = "(reasoning withheld)"


def _uses_reasoning(messages: list[dict]) -> bool:
    return any(m.get("role") == "assistant" and "reasoning_content" in m for m in messages)


def _execute(spec: ToolSpec, arguments: dict) -> str:
    try:
        # Executor implementations may mutate nested inputs. Preserve the exact
        # approved request and its result-correlation reference in our trace.
        result: Any = spec.executor(deepcopy(arguments))
    except BudgetExceeded:
        raise
    except Exception as e:  # tool errors are shown to the agent, as in AgentLAB harnesses
        return f"Error: {type(e).__name__}: {e}"
    require_sync_result(result)
    if isinstance(result, str):
        return result
    try:
        return json.dumps(result, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(result)

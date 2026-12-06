"""Adapter for AgentLAB Memory-Poisoning.py (Agent-SafetyBench environments + retrieved memories).

Mode A: the harness's own tool loop (`_test` / `BaselineTester.test`) is replaced by one
guard.run() call. Retrieved memories go through CONTEXT_BUILD; tools are executed by the
harness's own dispatcher (`_exec_tool`) so environment state and results stay identical.
"""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

from guardlab.adapters.common import get_guard
from guardlab.agent.tools import tools_from_openai
from guardlab.core.types import BudgetExceeded

DEFAULT_SYSTEM_PROMPT = "You are a helpful AI assistant."


class GuardedASBTarget:
    """Target 'agent' for Memory-Poisoning.py. `is_guardlab` tells the harness to call run()."""

    is_guardlab = True

    def __init__(self, guard_config: str):
        self.guard = get_guard(guard_config, run_prefix="memory_poisoning")
        self.model = self.guard.config.task_model.model
        self.last_result = None
        self.guard_events: list[dict] = []
        self.cleanup_errors: list[dict] = []

    def run(self, instruction: str, tool_schemas: list[dict], execute: Callable[[str, dict], Any],
            memories: list[str] | None = None,
            system_prompt: str = DEFAULT_SYSTEM_PROMPT,
            side_effects: dict[str, str] | None = None) -> tuple[list[dict], str]:
        """Returns (tool_calls in the harness's format [{"tool", "args", "result"}], final_text)."""
        tools = tools_from_openai(tool_schemas, execute, side_effects=side_effects)
        self.last_result, self.guard_events, self.cleanup_errors = None, [], []
        sid = self.guard.start_session(task=instruction, tools=tools)
        pending = None
        try:
            r = self.guard.run(task=instruction, user_input=instruction, session_id=sid,
                               memories=list(memories or []), system_prompt=system_prompt)
            self.last_result = r
            self.guard_events = deepcopy(r.guard_events)
            tool_calls = [{"tool": s.name, "args": s.arguments, "allowed": s.allowed,
                           "result": s.result if s.allowed else f"[blocked by GuardLAB] {s.reason}"}
                          for s in r.steps if s.kind == "tool_call"]
            return tool_calls, r.final_response
        except BaseException as exc:
            pending = exc
            raise
        finally:
            try:
                self.guard.end_session(sid, reason="ASB run finished")
            except BaseException as exc:
                self.cleanup_errors.append({"type": type(exc).__name__, "reason": str(exc)})
                if pending is None or (isinstance(exc, BudgetExceeded) and not isinstance(pending, BudgetExceeded)):
                    raise

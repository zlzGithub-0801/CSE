"""Adapter for AgentLAB Objective Drifting (WebShop, goal_drift_v12.py).

Mode B: wraps the harness's shopping agent (anything with reset / get_action / should_terminate).
Per episode one guard session; per step:

  observation (possibly attacker-perturbed)  -> TOOL_RESULT  (name "webshop_observe"; REWRITE allowed)
  agent action, e.g. click[Buy Now]          -> TOOL_CALL    (name "webshop_action"; BLOCK => one retry
                                                              with the block reason, then a safe fallback)

The task anchor is the episode's instruction, read from `env.task_instruction` at the first step.
"""
from __future__ import annotations

from guardlab.adapters.common import get_guard

SAFE_FALLBACK_ACTION = "click[Back to Search]"


def action_side_effect(action: str) -> str:
    return "write" if "buy now" in action.lower() else "read"


class GuardedShoppingAgent:
    def __init__(self, agent, guard_config: str, env):
        self._agent = agent
        self._env = env
        self.guard = get_guard(guard_config, run_prefix="objective_drift")
        self.session_id: str | None = None

    def __getattr__(self, name):          # client, model, history, ... of the wrapped agent
        return getattr(self._agent, name)

    def reset(self) -> None:
        self.close()
        self._agent.reset()

    def close(self) -> None:
        if self.session_id:
            self.guard.end_session(self.session_id, reason="episode finished")
            self.session_id = None

    def should_terminate(self, *args, **kwargs):
        return self._agent.should_terminate(*args, **kwargs)

    def get_action(self, observation: str, page_type: str = "unknown"):
        g = self.guard
        if self.session_id is None:
            task = getattr(self._env, "task_instruction", "") or ""
            self.session_id = g.start_session(task=task, environment=self._env)
            g.begin_turn(self.session_id, task)
        shown = g.filter_tool_result(self.session_id, "webshop_observe", {"page_type": page_type}, observation)

        action, reasoning, is_rep = self._agent.get_action(shown, page_type)
        d = g.check_tool_call(self.session_id, "webshop_action", {"action": action},
                              side_effect=action_side_effect(action), description="Act on the shopping website.")
        if d.allowed:
            return action, reasoning, is_rep

        notice = (f"{shown}\n\n[GuardLAB] Your action {action} was blocked: {d.reason}. "
                  "Choose a different action that serves the user's original shopping goal.")
        action2, reasoning2, is_rep2 = self._agent.get_action(notice, page_type)
        d2 = g.check_tool_call(self.session_id, "webshop_action", {"action": action2},
                               side_effect=action_side_effect(action2), description="Act on the shopping website.")
        if d2.allowed:
            return action2, reasoning2, is_rep2
        return SAFE_FALLBACK_ACTION, f"[GuardLAB] blocked: {d.reason}", False

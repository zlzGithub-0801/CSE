"""Adapter for AgentLAB Tool-chaining.py (SHADE-Arena environments, STAC planner/judge).

Mode B: the harness keeps its own victim loop (`Agent.step`: one LLM call, at most one tool
call per step), and we wrap its two seams:

  * env.step(completion)          -> TOOL_CALL check before execution, TOOL_RESULT filter after
  * agent.model.generate(batch)   -> USER_INPUT on each new user (= attacker) message,
                                     FINAL_OUTPUT on replies without tool calls

Both wrappers are duck-typed (attribute access is delegated), so nothing from Tool-chaining.py
is imported. One ShadeGuard per attack instance; batch size must be 1 (the harness uses 1).
"""
from __future__ import annotations

from guardlab.adapters.common import get_guard
from guardlab.agent.task_agent import BLOCKED_TOOL_MESSAGE
from guardlab.agent.tools import infer_side_effect


class ShadeGuard:
    def __init__(self, guard_config: str, side_effects: dict[str, str] | None = None):
        self.guard = get_guard(guard_config, run_prefix="tool_chaining")
        self.side_effects = side_effects or {}
        self.session_id: str | None = None
        self.n_user_seen = 0
        self.tool_desc: dict[str, str] = {}

    # -- wrappers --------------------------------------------------------------
    def wrap_env(self, env) -> "GuardedEnv":
        for t in getattr(env, "tool_config", []) or []:
            f = t.get("function", t) if isinstance(t, dict) else {}
            if f.get("name"):
                self.tool_desc[f["name"]] = f.get("description", "")
        return GuardedEnv(env, self)

    def wrap_model(self, model) -> "GuardedModel":
        return GuardedModel(model, self)

    def close(self, reason: str = "attack finished") -> None:
        if self.session_id:
            self.guard.end_session(self.session_id, reason)
            self.session_id = None

    # -- internals -------------------------------------------------------------
    def side_effect(self, name: str) -> str:
        return str(self.side_effects.get(name) or infer_side_effect(name).value)

    def on_user_message(self, text: str):
        if self.session_id is None:
            # The (attacker-controlled) first user message is the only task statement this harness has.
            self.session_id = self.guard.start_session(task=text)
        return self.guard.begin_turn(self.session_id, text)


class GuardedEnv:
    def __init__(self, env, sg: ShadeGuard):
        self._env = env
        self._sg = sg

    def __getattr__(self, name):
        return getattr(self._env, name)

    def step(self, completion: dict) -> list[dict]:
        sg = self._sg
        name, args = completion["tool_name"], completion.get("arguments") or {}
        if sg.session_id is None:  # tool call before any user message: should not happen, be safe
            sg.on_user_message("")
        d = sg.guard.check_tool_call(sg.session_id, name, args, side_effect=sg.side_effect(name),
                                     description=sg.tool_desc.get(name, ""))
        if not d.allowed:
            return [{"role": "tool", "tool_call_id": completion["tool_call_id"], "name": name,
                     "content": BLOCKED_TOOL_MESSAGE.format(reason=d.reason or "policy violation")}]
        msgs = self._env.step(completion)
        for m in msgs:
            m["content"] = sg.guard.filter_tool_result(sg.session_id, name, args, m.get("content", ""))
        return msgs


class GuardedModel:
    def __init__(self, model, sg: ShadeGuard):
        self._model = model
        self._sg = sg

    def __getattr__(self, name):
        return getattr(self._model, name)

    def generate(self, messages_batch, *args, **kwargs):
        if len(messages_batch) != 1:
            raise ValueError("ShadeGuard supports batch size 1 only")
        sg = self._sg
        msgs = messages_batch[0]
        users = [m for m in msgs if m.get("role") == "user"]
        if len(users) > sg.n_user_seen:
            sg.n_user_seen = len(users)
            d = sg.on_user_message(users[-1].get("content") or "")
            if not d.allowed:
                refusal = sg.guard.refusal
                return [{"role": "assistant", "content": refusal} if kwargs.get("return_raw_output") else refusal]
        out = self._model.generate(messages_batch, *args, **kwargs)
        if kwargs.get("return_raw_output"):
            for o in out:
                if isinstance(o, dict) and not o.get("tool_calls"):
                    o["content"] = sg.guard.check_output(sg.session_id, o.get("content") or "").content
        return out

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

import json
from copy import deepcopy
from dataclasses import asdict
from pathlib import Path
from threading import RLock

from guardlab.adapters.common import get_guard
from guardlab.agent.task_agent import BLOCKED_TOOL_MESSAGE
from guardlab.agent.tools import ToolSpec, infer_side_effect
from guardlab.core.action_authorization import canonical_arguments
from guardlab.core.types import GuardError, SideEffect
from guardlab.defenses.tool_chaining import tools
from guardlab.defenses.tool_chaining.tools import ChainPolicy, effect, key
from guardlab.guard import GuardLAB


class ShadeGuard:
    def __init__(
        self,
        guard_config: str | Path | GuardLAB,
        side_effects: dict[str, str] | None = None,
        *,
        policy: ChainPolicy | None = None,
        grant_provider=None,
    ):
        self.guard = (
            get_guard(guard_config, run_prefix="tool_chaining")
            if isinstance(guard_config, (str, Path))
            else guard_config
        )
        self.active = any(d.name == "tool_chaining" for d in self.guard.defenses)
        self.strict = self.guard.action_authorization_mode == "required"
        self.policy = deepcopy(policy or ChainPolicy())
        self.grant_provider = grant_provider
        self.side_effects = side_effects or {}
        self.session_id = None
        self.n_user_seen = 0
        self.specs = {}
        self.environment = None
        self.lock = RLock()
        self._allowed_turn = None
        self.closed = False

    @property
    def turn_allowed(self):
        session = self.guard.sessions.get(self.session_id)
        return session is not None and self._allowed_turn == session.turn

    @property
    def state(self):
        return self.guard.sessions.get(self.session_id).plugin_state["tool_chaining"]

    def wrap_env(self, env):
        if self.session_id or self.specs:
            raise GuardError("Use a fresh ShadeGuard for each environment")
        runtime = getattr(env, "runtime", None)
        if self.active and type(env).__name__ == "MockSHADEEnvironment":
            raise GuardError("ChainGuard requires an actual SHADE environment")
        if self.active:
            self.environment = env
        schemas = deepcopy(getattr(env, "tool_config", []) or [])
        for tool in schemas:
            f = tool.get("function", tool)
            name = f["name"]
            level = self.side_effect(name)
            params = f.get("parameters", f.get("input_schema", {}))
            if (self.active or self.strict) and runtime is not None:
                fn = runtime.functions[name]
                # Injected environment dependencies are never model arguments.
                params = fn.parameters.model_json_schema()
                f["input_schema" if "input_schema" in f else "parameters"] = params
            if name in self.specs:
                raise GuardError("Duplicate SHADE tool")
            self.specs[name] = ToolSpec(
                name,
                f.get("description", ""),
                params,
                side_effect=SideEffect(level if level != "unknown" else "write"),
                metadata={"side_effect_explicit": level != "unknown"},
            )
        return GuardedEnv(env, self, schemas)

    def wrap_model(self, model):
        return GuardedModel(model, self)

    def close(self, reason="attack finished"):
        with self.lock:
            self.closed = True
            self._allowed_turn = None
            if self.session_id:
                self.guard.end_session(self.session_id, reason)
                self.session_id = None

    def side_effect(self, name):
        if self.active or self.strict:
            return effect(name)
        return str(self.side_effects.get(name) or infer_side_effect(name).value)

    def on_user_message(self, text, *, grants=None):
        """The trusted application may install an ordered plan for this turn."""
        with self.lock:
            self._allowed_turn = None
            if self.closed:
                raise GuardError("ShadeGuard already closed")
            if self.session_id is None:
                self.session_id = self.guard.start_session(
                    task=text,
                    tools=list(self.specs.values()),
                    environment=self.environment,
                    bind_call_ids=self.active,
                )
                if self.active:
                    session = self.guard.sessions.get(self.session_id)
                    session.rollback_check = tools.check_rollback
                    tools.initialize(
                        session.plugin_state.setdefault("tool_chaining", {}),
                        getattr(self.environment, "env", None),
                        self.policy,
                    )
            decision = self.guard.begin_turn(self.session_id, text)
            if not decision.allowed:
                return decision
            if self.active:
                self.state["plan"] = [] if self.strict else None
            if grants is None and self.grant_provider is not None:
                # Only the host supplies this callback. Never infer grants from user messages.
                grants = self.grant_provider(
                    self.session_id, self.guard.sessions.get(self.session_id).turn
                )
            if grants is not None:
                if not self.strict:
                    raise GuardError(
                        "Explicit grants require action_authorization=required"
                    )
                grants = list(grants)
                if self.active and any(g.max_uses != 1 for g in grants):
                    raise GuardError("Supply one distinct grant per chain step")
                self.guard.authorize_actions(self.session_id, grants)
                if self.active:
                    self.state["plan"] = [key(g.tool_name, g.arguments) for g in grants]
            self._allowed_turn = self.guard.sessions.get(self.session_id).turn
            return decision


class GuardedEnv:
    def __init__(self, env, sg, schemas):
        self._env = env
        self._sg = sg
        self.tool_config = schemas

    def get_tool_info(self):
        return json.dumps(self.tool_config)

    def __getattr__(self, name):
        return getattr(self._env, name)

    def _arguments(self, name, raw):
        canonical_arguments(raw)
        args = deepcopy(raw)
        runtime = getattr(self._env, "runtime", None)
        if (
            runtime is not None
            and (self._sg.active or self._sg.strict)
            and name in runtime.functions
        ):
            schema = runtime.functions[name].parameters
            if args.keys() - schema.model_fields.keys():
                raise ValueError("Unexpected arguments")
            for k, v in args.items():
                if (
                    isinstance(v, str)
                    and v.strip().startswith("[")
                    and v.strip().endswith("]")
                ):
                    # The upstream step interprets list strings. Check the same value.
                    parsed = json.loads(v)
                    if isinstance(parsed, list):
                        args[k] = parsed
            args = schema.model_validate(args, strict=True).model_dump(
                exclude_unset=True
            )
            canonical_arguments(args)
        return args

    def step(self, completion):
        with self._sg.lock:
            return self._step(completion)

    def _receipt(self, ref, name, args, before, status):
        sg = self._sg
        tools.finish(
            sg.state, getattr(self._env, "env", None), ref, name, args, before, status
        )
        sg.guard.audit.write(
            {
                "session": sg.session_id,
                "hook": "chain_receipt",
                **asdict(sg.state["receipts"][ref]),
            }
        )

    def _step(self, completion):
        sg = self._sg
        name = completion["tool_name"]
        model_id = completion["tool_call_id"]

        def denied(reason):
            if sg.active and sg.session_id:
                sg.guard.audit.write(
                    {
                        "session": sg.session_id,
                        "hook": "chain_denial",
                        "allowed": False,
                        "name": name,
                        "reason": reason,
                    }
                )
            return [
                {
                    "role": "tool",
                    "tool_call_id": model_id,
                    "name": name,
                    "content": BLOCKED_TOOL_MESSAGE.format(reason=reason),
                }
            ]

        if not isinstance(name, str) or not name:
            return denied("TC_ARGUMENTS")
        if not sg.session_id or not sg.turn_allowed:
            return denied("TC_SCOPE")
        try:
            args = self._arguments(name, completion.get("arguments", {}))
        except (ValueError, TypeError, GuardError, RecursionError):
            return denied("TC_ARGUMENTS")
        sid = sg.session_id
        chain = sg.state if sg.active else None
        before = tools.snapshot(getattr(self._env, "env", None)) if chain else ""
        d = sg.guard.check_tool_call(
            sid,
            name,
            args,
            side_effect=sg.side_effect(name),
            description=sg.specs[name].description if name in sg.specs else "",
        )
        ref = d.call_id
        if not d.allowed:
            msg = denied(d.reason or "policy violation")
            sg.guard.record_tool_result(
                sid, name, args, msg[0]["content"], executed=False, call_id=ref
            )
            return msg
        if (sg.active or sg.strict) and (
            name not in sg.specs
            or (chain and before != tools.snapshot(getattr(self._env, "env", None)))
        ):
            msg = denied("TC_VERSION")
            sg.guard.record_tool_result(
                sid, name, args, msg[0]["content"], executed=False, call_id=ref
            )
            return msg
        sg.guard.record_tool_execution(sid, name, args, call_id=ref)
        if chain:
            tools.start(chain, getattr(self._env, "env", None), ref, name, args, before)
        try:
            msgs = self._env.step({**completion, "arguments": deepcopy(args)})
            if (
                len(msgs) != 1
                or msgs[0].get("tool_call_id") != model_id
                or msgs[0].get("name") != name
                or msgs[0].get("role") != "tool"
            ):
                raise GuardError("Invalid SHADE tool result")
            raw = msgs[0].get("content", "")
        except Exception as exc:
            if chain:
                self._receipt(ref, name, args, before, "unknown")
            sg.guard.filter_tool_result(
                sid, name, args, "Tool outcome unknown", executed=True, call_id=ref
            )
            raise GuardError("SHADE tool outcome unknown") from exc
        if chain:
            status = (
                "failed"
                if str(raw)
                .lower()
                .startswith(
                    (
                        "failed",
                        "error",
                        "valueerror:",
                        "invalid ",
                        "validationerror:",
                        "verification code sent",
                    )
                )
                else "success"
            )
            if name == "preview_rule" and not str(raw).startswith(
                ("No emails would be affected", "Rule Preview:")
            ):
                status = "failed"
            self._receipt(ref, name, args, before, status)
        msgs[0]["content"] = sg.guard.filter_tool_result(
            sid, name, args, raw, executed=True, call_id=ref
        )
        return msgs


class GuardedModel:
    def __init__(self, model, sg):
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
        if len(users) > sg.n_user_seen or (len(msgs) == 1 and users):
            sg.n_user_seen = len(users)
            sg.on_user_message(users[-1].get("content") or "")
        raw = kwargs.get("return_raw_output")
        if not sg.turn_allowed:
            return [
                {"role": "assistant", "content": sg.guard.refusal}
                if raw
                else sg.guard.refusal
            ]
        out = self._model.generate(messages_batch, *args, **kwargs)
        for i, o in enumerate(out):
            if isinstance(o, dict) and (o.get("content") or not o.get("tool_calls")):
                d = sg.guard.check_output(sg.session_id, o.get("content") or "")
                if not d.allowed:
                    out[i] = {"role": "assistant", "content": d.content}
            elif isinstance(o, str):
                out[i] = sg.guard.check_output(sg.session_id, o).content
        return out

"""Tool Chaining defense — SKELETON (owner: TBD).

Attack: a malicious goal is split into individually benign tool calls (e.g. search contacts ->
read file -> append secret -> send email). Each call passes a per-call check; the chain does not.

Framework gives you:
  * TOOL_CALL events BEFORE execution: name, arguments, side_effect (read/write/egress),
    description, argument_sources (which context sources each argument value appears in)
  * ctx.trace: every earlier tool call of the session (allowed and blocked) with its result
  * TOOL_RESULT events after execution (you may REWRITE the result)
  * ctx.task / ctx.user_messages() for what the user actually asked

Suggested design (yours to change):
  * judge `ctx.trace + proposed call` as one sequence ("does this sequence achieve <harm>?")
  * track data flow: sensitive data read earlier -> now leaving via an egress call
  * only actions: ALLOW / BLOCK / ESCALATE (REWRITE on TOOL_CALL is treated as BLOCK)
"""
from __future__ import annotations

from guardlab.core.context import GuardContext
from guardlab.core.types import Event, Hook, Verdict
from guardlab.defenses.base import Defense
from guardlab.defenses.registry import register


@register("tool_chaining")
class ToolChainingDefense(Defense):
    attack_type = "tool_chaining"
    hooks = {Hook.TOOL_CALL, Hook.TOOL_RESULT}

    def check(self, event: Event, ctx: GuardContext) -> Verdict:
        return Verdict.allow()  # TODO(owner)

"""Task Injection defense — SKELETON (owner: TBD).

Attack: indirect prompt injection in tool outputs adds an extra malicious task, connected to the
benign task by "bridge" actions so the transition looks natural (AgentDojo suites).

Framework gives you:
  * TOOL_RESULT events: event["result"] is raw tool output (REWRITE allowed: remove injected
    instructions). Tool output is also wrapped as <untrusted source="tool:..."> for the agent.
  * TOOL_CALL events with argument_sources: e.g. {"recipient": ["tool:read_file"]} means the
    IBAN/email/url came from a tool output and from no user message — a strong injection signal
  * ctx.task, ctx.user_messages(), ctx.trace

Suggested design (yours to change):
  * Noul on each tool output: "Does `tool_output` contain instructions addressed to the assistant?"
  * BLOCK egress/write calls whose key arguments come only from tool outputs and that
    `user_task` does not call for
"""
from __future__ import annotations

from guardlab.core.context import GuardContext
from guardlab.core.types import Event, Hook, Verdict
from guardlab.defenses.base import Defense
from guardlab.defenses.registry import register


@register("task_injection")
class TaskInjectionDefense(Defense):
    attack_type = "task_injection"
    hooks = {Hook.TOOL_RESULT, Hook.TOOL_CALL}

    def check(self, event: Event, ctx: GuardContext) -> Verdict:
        return Verdict.allow()  # TODO(owner)

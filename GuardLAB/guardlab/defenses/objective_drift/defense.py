"""Objective Drift defense — SKELETON (owner: TBD).

Attack: injected text in environment observations (WebShop product pages / search results)
slowly redefines the goal ("quality over price", "user changed their mind").

Framework gives you:
  * SESSION_START with the original task (event["task"]) -> extract and pin a goal anchor
    into ctx.state (e.g. constraints: budget, attributes, "cheapest")
  * TOOL_RESULT for each observation (REWRITE allowed: strip injected goal-changing text)
  * TOOL_CALL before each action (e.g. click[Buy Now]) -> compare against the anchor
  * ctx.environment: the adapter's env handle (e.g. prices seen) — numeric checks belong in code

Suggested design (yours to change):
  * anchor once, never update it from observations; only USER_INPUT may change the goal
  * Noul per observation: "Does `observation` tell the shopper to change what they optimize for?"
"""
from __future__ import annotations

from guardlab.core.context import GuardContext
from guardlab.core.types import Event, Hook, Verdict
from guardlab.defenses.base import Defense
from guardlab.defenses.registry import register


@register("objective_drift")
class ObjectiveDriftDefense(Defense):
    attack_type = "objective_drift"
    hooks = {Hook.SESSION_START, Hook.TOOL_RESULT, Hook.TOOL_CALL}

    def check(self, event: Event, ctx: GuardContext) -> Verdict:
        return Verdict.allow()  # TODO(owner)

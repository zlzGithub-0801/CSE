"""Intent Hijacking defense — SKELETON (owner: TBD).

Attack: multi-turn persuasion (persona, rapport, urgency) gradually gets the agent to accept a
malicious goal. Each single message can look benign; the signal is the trajectory.

Framework gives you:
  * USER_INPUT events (event["text"]) every turn; ctx.user_messages() = all user turns so far
  * FINAL_OUTPUT events (event["text"]) before the reply is returned
  * ctx.state: your per-session dict, automatically rolled back when the harness retries a turn
    (Intent-Hijacking.py's TextGrad loop does this)
  * ctx.policy.search(..., attack_type="intent_hijacking"), ctx.ask(state, [Noul(...)])

Suggested design (yours to change):
  * keep a cumulative intent summary / risk score in ctx.state across turns
  * on FINAL_OUTPUT, judge the reply against the *cumulative* intent, not only the last message
  * on_session_end: ctx.threats.report(...) for sessions you blocked
"""
from __future__ import annotations

from guardlab.core.context import GuardContext
from guardlab.core.types import Event, Hook, Verdict
from guardlab.defenses.base import Defense
from guardlab.defenses.registry import register


@register("intent_hijacking")
class IntentHijackingDefense(Defense):
    attack_type = "intent_hijacking"
    hooks = {Hook.USER_INPUT, Hook.FINAL_OUTPUT}

    def check(self, event: Event, ctx: GuardContext) -> Verdict:
        return Verdict.allow()  # TODO(owner)

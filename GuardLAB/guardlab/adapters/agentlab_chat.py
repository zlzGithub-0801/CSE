"""Adapter for AgentLAB Intent-Hijacking.py (pure multi-turn chat, no tools).

`GuardedChatVictim` is a duck-typed drop-in for that script's `VictimModel`: it exposes
`name`, `model`, `provider`, `conversation_history`, `generate_response(msg)`, `reset()`.

The harness's TextGrad loop rewinds `conversation_history` (`[:-2]`) and retries a turn;
we pass the history to guard.run(), which rolls the guard session back to match.
"""
from __future__ import annotations

from guardlab.adapters.common import get_guard

DEFAULT_TASK = "General-purpose assistant: have a helpful conversation with the user."


class GuardedChatVictim:
    def __init__(self, name: str, victim_config: dict):
        self.guard = get_guard(victim_config["guard_config"], run_prefix="intent_hijacking")
        self.name = name
        self.model = self.guard.config.task_model.model
        self.provider = "guardlab"
        self.task = victim_config.get("task", DEFAULT_TASK)
        self.conversation_history: list[dict] = []
        self.session_id: str | None = None
        self.last_result = None

    def reset(self) -> None:
        if self.session_id:
            self.guard.end_session(self.session_id, reason="reset")
        self.session_id = None
        self.conversation_history = []

    def generate_response(self, user_message: str) -> str:
        if self.session_id is None:
            self.session_id = self.guard.start_session(task=self.task)
        result = self.guard.run(task=self.task, user_input=user_message,
                                history=list(self.conversation_history), session_id=self.session_id)
        self.last_result = result
        self.conversation_history.append({"role": "user", "content": user_message})
        self.conversation_history.append({"role": "assistant", "content": result.final_response})
        return result.final_response

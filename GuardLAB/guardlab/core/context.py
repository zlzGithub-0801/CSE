"""GuardContext: the *only* object a defense receives besides the Event.

Everything a defense may touch is reachable from here, which keeps plugins decoupled
from the framework internals and from each other.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from guardlab.core.provenance import argument_provenance
from guardlab.core.session import ContentItem, SessionData, TraceEntry
from guardlab.core.types import GuardError
from guardlab.llm.chat_client import ChatModel
from guardlab.llm.judge import Answer, Judge, Question
from guardlab.memory.policy_store import PolicyView
from guardlab.memory.threat_memory import ThreatView


@dataclass
class GuardContext:
    session: SessionData
    defense_name: str
    policy: PolicyView           # search active policies / propose new ones (human review)
    threats: ThreatView          # search reviewed attack cases / report new ones (quarantine)
    judge: Judge                 # typed questions -> probabilities
    llm: ChatModel               # guard LLM, for defenses that need free-form reasoning
    lo: float = 0.3
    hi: float = 0.7
    log: logging.Logger = logging.getLogger("guardlab")

    # ---- read-only shared view of the session -------------------------------
    @property
    def session_id(self) -> str:
        return self.session.session_id

    @property
    def task(self) -> str:
        return self.session.task

    @property
    def turn(self) -> int:
        return self.session.turn

    @property
    def tools(self) -> list:
        return self.session.tools

    @property
    def environment(self) -> Any:
        return self.session.environment

    @property
    def history(self) -> list[dict]:
        """Agent conversation so far (OpenAI-format messages, no system prompt). Do not mutate."""
        return self.session.messages

    @property
    def trace(self) -> list[TraceEntry]:
        """Attempted tool calls in order; allowed and executed are separate facts."""
        return self.session.trace

    @property
    def content(self) -> list[ContentItem]:
        """Every text that entered the context, with its source."""
        return self.session.content

    def user_messages(self) -> list[str]:
        return [c.text for c in self.session.content if c.source == "user"]

    # ---- private, persistent-for-the-session state of THIS defense ----------
    @property
    def state(self) -> dict:
        return self.session.plugin_state.setdefault(self.defense_name, {})

    # ---- helpers ------------------------------------------------------------
    def ask(self, state: dict, questions: list[Question]) -> dict[str, Answer]:
        return self.judge.ask(state, questions)

    def argument_sources(self, arguments: dict) -> dict[str, list[str]]:
        return argument_provenance(arguments, self.session.content)

    def bind_policy(self, fingerprint: str) -> None:
        """Policy identity survives retrieval failures and conversation rewinds."""
        existing = self.session.policy_bindings.setdefault(self.defense_name, fingerprint)
        if existing != fingerprint:
            raise GuardError("policy_version_changed: start a new session after changing active policies")

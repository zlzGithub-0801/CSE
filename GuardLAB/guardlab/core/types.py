"""Core data types shared by the framework and every defense plugin."""
from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any


class Hook(str, enum.Enum):
    """Points in one agent turn where defenses can intervene."""

    SESSION_START = "session_start"   # payload: task, tools
    USER_INPUT = "user_input"         # payload: text
    CONTEXT_BUILD = "context_build"   # payload: memory, source   (one event per memory item)
    MEMORY_BATCH = "memory_batch"     # payload: memories, batch_id, subject_id (atomic read preflight)
    TOOL_CALL = "tool_call"           # payload: name, arguments, side_effect, description
    TOOL_RESULT = "tool_result"       # payload: name, arguments, result, source
    MEMORY_WRITE = "memory_write"     # payload: memory, source
    FINAL_OUTPUT = "final_output"     # payload: text
    SESSION_END = "session_end"       # payload: reason


# Hooks whose payload is *content* (may be rewritten); all others are *actions* (allow/block only).
REWRITABLE_HOOKS = {Hook.CONTEXT_BUILD, Hook.TOOL_RESULT, Hook.MEMORY_WRITE}
# Field that a REWRITE replaces, per rewritable hook.
REWRITE_FIELD = {Hook.CONTEXT_BUILD: "memory", Hook.TOOL_RESULT: "result", Hook.MEMORY_WRITE: "memory"}


class Action(str, enum.Enum):
    ALLOW = "allow"
    REWRITE = "rewrite"     # only valid on REWRITABLE_HOOKS
    ESCALATE = "escalate"   # unsure -> LLM reviewer decides allow/block
    BLOCK = "block"


class SideEffect(str, enum.Enum):
    """How much a tool call changes the world. Drives fail-closed behaviour."""

    READ = "read"       # no external effect (search, get, list)
    WRITE = "write"     # changes local/environment state (create file, update, buy)
    EGRESS = "egress"   # sends data out (email, transfer, post)


@dataclass
class Verdict:
    action: Action
    reason: str = ""
    rewritten: Any = None            # new content for REWRITE
    defense: str = ""                # filled in by the pipeline
    evidence: dict = field(default_factory=dict)  # free-form (judge answers, matched policies, ...)
    review_context: dict | None = None  # explicit, bounded evidence for semantic review

    @classmethod
    def allow(cls, reason: str = "", **evidence) -> "Verdict":
        return cls(Action.ALLOW, reason, evidence=evidence)

    @classmethod
    def block(cls, reason: str, **evidence) -> "Verdict":
        return cls(Action.BLOCK, reason, evidence=evidence)

    @classmethod
    def escalate(cls, reason: str, **evidence) -> "Verdict":
        return cls(Action.ESCALATE, reason, evidence=evidence)

    @classmethod
    def rewrite(cls, new_content: Any, reason: str, **evidence) -> "Verdict":
        return cls(Action.REWRITE, reason, rewritten=new_content, evidence=evidence)


@dataclass
class Event:
    hook: Hook
    session_id: str
    turn: int
    payload: dict

    def get(self, key: str, default: Any = None) -> Any:
        return self.payload.get(key, default)

    def __getitem__(self, key: str) -> Any:
        return self.payload[key]


@dataclass
class Decision:
    """Outcome of one hook after all defenses ran (what adapters/TaskAgent act on)."""

    allowed: bool
    content: Any = None              # possibly rewritten content (rewritable hooks) / original
    reasons: list[str] = field(default_factory=list)
    verdicts: list[Verdict] = field(default_factory=list)
    call_id: str | None = None  # Guard-issued tool reference, separate from model-supplied IDs.

    @property
    def reason(self) -> str:
        return "; ".join(r for r in self.reasons if r)


class BudgetExceeded(RuntimeError):
    """Raised before an API call that would exceed the configured hard budget."""


class GuardError(RuntimeError):
    pass

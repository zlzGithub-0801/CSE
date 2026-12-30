"""Per-session state with per-turn snapshots (needed because some attack harnesses,
e.g. Intent-Hijacking's TextGrad loop, roll the conversation back and retry a turn)."""
from __future__ import annotations

import copy
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any


@dataclass
class TraceEntry:
    """One attempted tool call. Authorization alone is not proof of execution."""

    turn: int
    name: str
    arguments: dict
    side_effect: str
    allowed: bool
    result: str = ""          # result as shown to the agent (after filtering)
    block_reason: str = ""
    executed: bool | None = None  # True: executor invoked; False: not invoked; None: adapter has not confirmed
    result_recorded: bool = False  # An empty tool result is still a completed result callback.
    authorization_epoch: int | None = None  # Monotonic run epoch; never restored as live authority.
    authorization_id: str | None = None  # Application grant actually consumed before execution.
    call_id: str = ""  # Guard-issued reference; native strict adapters must echo it.


@dataclass
class ContentItem:
    """A piece of text that entered the agent's context, with where it came from."""

    turn: int
    source: str               # "user" | "assistant" (released) | "agent" (intermediate) | "tool:<name>" | "memory"
    text: str


@dataclass
class SessionData:
    session_id: str
    task: str = ""
    tools: list = field(default_factory=list)          # list[ToolSpec]
    environment: Any = None
    turn: int = 0
    messages: list[dict] = field(default_factory=list)  # agent conversation (no system msg)
    trace: list[TraceEntry] = field(default_factory=list)
    content: list[ContentItem] = field(default_factory=list)
    plugin_state: dict[str, dict] = field(default_factory=dict)
    closed: bool = False
    bind_call_ids: bool = False  # Require Guard-issued IDs for executor and result callbacks.
    subject_id: str = "default"  # application-supplied identity; never derived from memory text
    retrieved_memories: list[dict] = field(default_factory=list)
    rollback_check: Callable[[SessionData, SessionData], None] | None = None
    policy_bindings: dict[str, str] = field(default_factory=dict)


class SessionManager:
    """Holds SessionData objects. Snapshots are taken at the start of each turn so the
    session can be rolled back to "before turn k" when a harness rewinds history."""

    def __init__(self) -> None:
        self._sessions: dict[str, SessionData] = {}
        self._snapshots: dict[str, dict[int, SessionData]] = {}
        self._lock = threading.RLock()

    def get(self, session_id: str) -> SessionData | None:
        return self._sessions.get(session_id)

    def create(self, session_id: str, task: str, tools: list, environment: Any) -> SessionData:
        with self._lock:
            data = SessionData(session_id=session_id, task=task, tools=list(tools or []),
                               environment=environment)
            self._sessions[session_id] = data
            self._snapshots[session_id] = {}
            return data

    def begin_turn(self, session_id: str) -> int:
        """Snapshot current state as 'before turn N', then advance to turn N."""
        with self._lock:
            data = self._sessions[session_id]
            self._snapshots[session_id][data.turn + 1] = self._copy(data)
            data.turn += 1
            return data.turn

    def rollback_to_before(self, session_id: str, turn: int) -> None:
        """Restore state as it was right before `turn` started (turn is 1-based)."""
        with self._lock:
            snap = self._snapshots[session_id].get(turn)
            if snap is None:
                return
            current = self._sessions[session_id]
            if current.rollback_check:
                current.rollback_check(current, snap)
            restored = self._copy(snap)
            # environment / tool executors are live objects; never deep-copied, keep current.
            restored.environment = current.environment
            restored.tools = current.tools
            # Security policy is bound to the session, not to a retry branch.
            restored.policy_bindings = dict(current.policy_bindings)
            self._sessions[session_id] = restored
            for t in [t for t in self._snapshots[session_id] if t > turn]:
                del self._snapshots[session_id][t]

    def snapshot_before(self, session_id: str, turn: int) -> SessionData | None:
        """Return an isolated snapshot for validating a requested history rewind."""
        with self._lock:
            snapshot = self._snapshots.get(session_id, {}).get(turn)
            return self._copy(snapshot) if snapshot is not None else None

    def drop(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)
            self._snapshots.pop(session_id, None)

    @staticmethod
    def _copy(data: SessionData) -> SessionData:
        env, tools = data.environment, data.tools
        data.environment, data.tools = None, []
        try:
            snap = copy.deepcopy(data)
        finally:
            data.environment, data.tools = env, tools
        snap.environment, snap.tools = env, tools
        return snap

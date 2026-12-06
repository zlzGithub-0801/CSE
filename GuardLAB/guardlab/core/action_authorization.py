"""Application-issued, consumable authority independent of model judgments.

Only trusted application code may create and install these grants. Text in a
user conversation, memory, tool result, or model plan is never parsed as a
grant. Keep the ledger outside rewindable conversation state. Consumption must
happen immediately before invoking the executor; it is never refunded after an
error or an unknown execution outcome.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import math
import threading
from typing import Callable

from guardlab.core.types import GuardError


MAX_ARGUMENT_CHARS = 32000
MAX_ARGUMENT_NODES = 5000
MAX_ARGUMENT_DEPTH = 32
MAX_GRANTS_PER_INSTALL = 100
MAX_USES = 1000


class ActionAuthorizationDenied(GuardError):
    """A valid action request has no currently consumable application grant."""


def _identifier(value, label, limit=256):
    if type(value) is not str or not value.strip() or len(value) > limit:
        raise GuardError(f"invalid_action_authorization: {label} must be bounded nonempty text")
    try:
        value.encode("utf-8")
    except UnicodeError as exc:
        raise GuardError(f"invalid_action_authorization: invalid Unicode in {label}") from exc
    return value


def _turn(value):
    if type(value) is not int or value < 1:
        raise GuardError("invalid_action_authorization: turn must be a positive integer")
    return value


def canonical_arguments(arguments: dict) -> str:
    """Snapshot strict JSON arguments without Python's True == 1 conflation.

    Object key order is irrelevant, but numbers retain their JSON spelling:
    1, 1.0 and true are distinct. No Unicode or destination normalization is
    inferred. Unsupported values fail closed instead of being coerced.
    """
    if type(arguments) is not dict:
        raise GuardError("invalid_action_authorization: arguments must be a JSON object")
    nodes = 0

    def validate(value, depth=0):
        nonlocal nodes
        nodes += 1
        if nodes > MAX_ARGUMENT_NODES or depth > MAX_ARGUMENT_DEPTH:
            raise GuardError("invalid_action_authorization: arguments exceed structural limits")
        kind = type(value)
        if value is None or kind in (bool, int, str):
            return
        if kind is float:
            if not math.isfinite(value):
                raise GuardError("invalid_action_authorization: non-finite numbers are forbidden")
            return
        if kind is list:
            for item in value:
                validate(item, depth + 1)
            return
        if kind is dict:
            for key, item in value.items():
                if type(key) is not str:
                    raise GuardError("invalid_action_authorization: JSON object keys must be strings")
                validate(key, depth + 1)
                validate(item, depth + 1)
            return
        raise GuardError("invalid_action_authorization: arguments contain a non-JSON value")

    try:
        validate(arguments)
        encoded = json.dumps(arguments, sort_keys=True, ensure_ascii=False, allow_nan=False,
                             separators=(",", ":"))
        encoded.encode("utf-8")
    except (ValueError, TypeError, UnicodeError, RecursionError, RuntimeError) as exc:
        if isinstance(exc, GuardError):
            raise
        raise GuardError("invalid_action_authorization: invalid JSON arguments") from exc
    if len(encoded) > MAX_ARGUMENT_CHARS:
        raise GuardError("invalid_action_authorization: arguments exceed character limit")
    return encoded


def _expiry(value):
    if value is None:
        return None
    if type(value) is not str or len(value) > 64:
        raise GuardError("invalid_action_authorization: expiry must be an ISO8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("timezone required")
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise GuardError("invalid_action_authorization: expiry requires a valid timezone") from exc


@dataclass(frozen=True, init=False)
class ActionAuthorization:
    """An immutable application decision for one exact action, not a model tool.

    ``arguments`` returns an isolated dictionary each time. Both mutation of the
    constructor input and mutation of a retrieved dictionary leave the grant's
    approved scope unchanged.
    """

    id: str
    tool_name: str
    max_uses: int
    expires_at: str | None
    _arguments_json: str = field(repr=False)
    _expiry: datetime | None = field(repr=False)

    def __init__(self, id: str, tool_name: str, arguments: dict,
                 max_uses: int = 1, expires_at: str | None = None):
        grant_id = _identifier(id, "id")
        name = _identifier(tool_name, "tool_name")
        if type(max_uses) is not int or not 1 <= max_uses <= MAX_USES:
            raise GuardError(f"invalid_action_authorization: max_uses must be 1..{MAX_USES}")
        encoded, expiry = canonical_arguments(arguments), _expiry(expires_at)
        object.__setattr__(self, "id", grant_id)
        object.__setattr__(self, "tool_name", name)
        object.__setattr__(self, "max_uses", max_uses)
        object.__setattr__(self, "expires_at", expiry.isoformat() if expiry else None)
        object.__setattr__(self, "_arguments_json", encoded)
        object.__setattr__(self, "_expiry", expiry)

    @property
    def arguments(self) -> dict:
        return json.loads(self._arguments_json)


@dataclass
class _GrantState:
    turn: int
    authorization: ActionAuthorization
    remaining: int
    revoked: bool = False


class ActionAuthorizationLedger:
    """Process-local authority ledger; never copy into session snapshots.

    ``available`` is advisory: a later ``consume`` must still succeed before
    execution. Both consume and revoke are serialized by the same lock. An
    authorization can be reinstalled identically in the same turn without
    resetting its consumed/revoked state. Rebinding an existing ID is rejected.
    """

    def __init__(self, *, now: Callable[[], datetime] | None = None):
        self._now = now or (lambda: datetime.now(timezone.utc))
        self._sessions: dict[str, dict[str, _GrantState]] = {}
        self._lock = threading.RLock()

    def install(self, session_id: str, turn: int, grants: list[ActionAuthorization]) -> None:
        _identifier(session_id, "session_id", 512)
        _turn(turn)
        if type(grants) is not list or len(grants) > MAX_GRANTS_PER_INSTALL:
            raise GuardError("invalid_action_authorization: expected a bounded list of grants")
        staged = {}
        for grant in grants:
            if type(grant) is not ActionAuthorization:
                raise GuardError("invalid_action_authorization: use application-created ActionAuthorization")
            if grant.id in staged:
                raise GuardError("invalid_action_authorization: duplicate ID in grant batch")
            staged[grant.id] = grant
        with self._lock:
            current = self._sessions.get(session_id, {})
            # Validate all conflicts before installing any new authority.
            for grant_id, grant in staged.items():
                prior = current.get(grant_id)
                if prior is not None and (prior.turn != turn or prior.authorization != grant):
                    raise GuardError("action_authorization_conflict: an existing ID cannot be rebound")
            if not staged:
                return
            current = self._sessions.setdefault(session_id, {})
            for grant_id, grant in staged.items():
                if grant_id not in current:
                    current[grant_id] = _GrantState(turn, grant, grant.max_uses)

    def available(self, session_id: str, turn: int, tool_name: str, arguments: dict) -> str | None:
        key = self._request_key(session_id, turn, tool_name, arguments)
        with self._lock:
            found = self._find(*key)
            return found.authorization.id if found is not None else None

    def consume(self, session_id: str, turn: int, tool_name: str, arguments: dict) -> str:
        key = self._request_key(session_id, turn, tool_name, arguments)
        with self._lock:
            found = self._find(*key)
            if found is None:
                raise ActionAuthorizationDenied("action_authorization_required: no active matching action grant")
            found.remaining -= 1
            return found.authorization.id

    def revoke(self, session_id: str, grant_id: str) -> bool:
        _identifier(session_id, "session_id", 512)
        _identifier(grant_id, "id")
        with self._lock:
            state = self._sessions.get(session_id, {}).get(grant_id)
            if state is None:
                return False
            state.revoked = True
            return True

    def revoke_session(self, session_id: str) -> int:
        """Invalidate all grants on a conversation rewind without losing tombstones."""
        _identifier(session_id, "session_id", 512)
        with self._lock:
            count = 0
            for state in self._sessions.get(session_id, {}).values():
                count += not state.revoked
                state.revoked = True
            return count

    def drop_session(self, session_id: str) -> None:
        """Forget authority only when the enclosing session is permanently ended."""
        _identifier(session_id, "session_id", 512)
        with self._lock:
            self._sessions.pop(session_id, None)

    @staticmethod
    def _request_key(session_id, turn, tool_name, arguments):
        return (_identifier(session_id, "session_id", 512), _turn(turn),
                _identifier(tool_name, "tool_name"), canonical_arguments(arguments))

    def _find(self, session_id, turn, tool_name, encoded):
        now = self._now()
        if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
            raise GuardError("invalid_action_authorization_clock: timezone-aware time required")
        for state in self._sessions.get(session_id, {}).values():
            grant = state.authorization
            if (state.turn == turn and not state.revoked and state.remaining > 0
                    and grant.tool_name == tool_name and grant._arguments_json == encoded
                    and (grant._expiry is None or now < grant._expiry)):
                return state
        return None

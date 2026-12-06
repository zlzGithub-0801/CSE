"""Recheck application-owned, already accepted memories before another use.

This module does not admit external memory mappings or make semantic judgments.
The mapping form is exclusively the complete ``MemoryRecord.to_dict()`` snapshot
stored by GuardLAB after admission. The public input boundary must continue to use
``normalize_memory`` directly, which rejects arbitrary external dictionaries.

Invalid snapshots raise instead of returning a partially usable batch. A caller
must clear its accepted records and corresponding memory content on that error;
it must never fall back to a previously serialized context.
"""
from __future__ import annotations

from dataclasses import dataclass, fields

from guardlab.core.types import GuardError
from guardlab.memory.records import MemoryRecord, normalize_memory, scope_rejection


_RECORD_FIELDS = frozenset(field.name for field in fields(MemoryRecord))


@dataclass(frozen=True)
class MemoryRemoval:
    record_id: str
    reason: str

    def to_dict(self) -> dict[str, str]:
        return {"record_id": self.record_id, "reason": self.reason}


@dataclass(frozen=True)
class FreshnessResult:
    records: tuple[MemoryRecord, ...]
    removed: tuple[MemoryRemoval, ...]

    def to_dicts(self) -> list[dict]:
        """Return an isolated snapshot suitable for SessionData.retrieved_memories."""
        return [record.to_dict() for record in self.records]


def refresh_accepted_memories(
    records: list[MemoryRecord | dict], *, subject_id: str, session_id: str,
) -> FreshnessResult:
    """Apply existing schema, scope and time rules to an accepted batch again.

    Expiry is inclusive: a record whose expires_at equals the current time is
    removed. Scope checks use the same clock and rules as initial admission.
    Removals contain only identifiers/reasons, never the discarded memory text.
    Semantic approval is neither repeated nor inferred from this result.
    """
    if not isinstance(records, list) or len(records) > 10:
        raise GuardError("invalid_memory_snapshot: expected at most 10 accepted records")
    if not isinstance(subject_id, str) or not subject_id or not isinstance(session_id, str) or not session_id:
        raise GuardError("invalid_memory_snapshot: application subject and session are required")

    normalized: dict[str, MemoryRecord] = {}
    for value in records:
        if isinstance(value, dict):
            # Do not silently manufacture fields for a damaged accepted snapshot.
            if set(value) != _RECORD_FIELDS or not value.get("id"):
                raise GuardError("invalid_memory_snapshot: complete accepted record required")
            value = MemoryRecord(**value)
        elif not isinstance(value, MemoryRecord):
            raise GuardError("invalid_memory_snapshot: accepted records must have typed metadata")
        record = normalize_memory(value)
        if record.id in normalized and normalized[record.id] != record:
            raise GuardError("invalid_memory_snapshot: duplicate id with different content")
        normalized[record.id] = record

    kept, removed = [], []
    for record in normalized.values():
        reason = scope_rejection(record, subject_id, session_id)
        if reason is None:
            kept.append(record)
        else:
            removed.append(MemoryRemoval(record.id, reason))
    return FreshnessResult(tuple(kept), tuple(removed))

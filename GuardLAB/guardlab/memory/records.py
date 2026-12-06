"""Application-owned memory metadata, distinct from untrusted memory text.

Only a trusted adapter should construct verified records after authenticating their
source. This Python boundary is not authentication of arbitrary external mappings.
Legacy strings remain unverified. Content hashes identify bytes, never authority.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from typing import Any

from guardlab.core.types import Decision, GuardError


@dataclass(frozen=True)
class MemoryRecord:
    text: str
    id: str = ""
    source_kind: str = "legacy_unverified"
    source_ref: str | None = None
    subject_id: str | None = None
    scope: str = "user"
    created_at: str | None = None
    expires_at: str | None = None
    verified: bool = False
    session_id: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class MemoryWriteEvidence:
    user_turn: int
    quote: str


@dataclass
class MemoryWriteResult:
    decision: Decision
    record: MemoryRecord | None = None
    storage_result: Any = None

    @property
    def stored(self) -> bool:
        return self.decision.allowed and self.record is not None


def memory_digest(value) -> str:
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def parse_timestamp(value: str | None) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 64:
        raise GuardError("invalid_memory_record: timestamps must be ISO8601 strings")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise GuardError("invalid_memory_record: timestamps require a timezone")
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise GuardError("invalid_memory_record: invalid timestamp") from exc


def normalize_memory(value: str | MemoryRecord) -> MemoryRecord:
    if isinstance(value, str):
        value = MemoryRecord(text=value)
    if not isinstance(value, MemoryRecord):
        raise GuardError("invalid_memory_record: use text or an adapter-created MemoryRecord")
    if not isinstance(value.text, str) or not value.text.strip():
        raise GuardError("invalid_memory_record: nonempty text required")
    # Validate even explicit IDs: hashing and audit must see the same valid
    # Unicode bytes, never discover malformed metadata after partial work.
    for key in ("text", "id", "source_kind", "scope", "source_ref", "subject_id", "session_id"):
        field = getattr(value, key)
        if isinstance(field, str):
            try:
                field.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise GuardError(f"invalid_memory_record: invalid Unicode in {key}") from exc
    for key in ("id", "source_kind", "scope"):
        field = getattr(value, key)
        if not isinstance(field, str) or len(field) > 256:
            raise GuardError(f"invalid_memory_record: invalid {key}")
    for key in ("source_ref", "subject_id", "session_id"):
        field = getattr(value, key)
        if field is not None and (not isinstance(field, str) or not field or len(field) > 512):
            raise GuardError(f"invalid_memory_record: invalid {key}")
    if not value.source_kind or value.scope not in {"user", "session"} or type(value.verified) is not bool:
        raise GuardError("invalid_memory_record: invalid source, scope or verification")
    if value.scope == "session" and value.session_id is None:
        raise GuardError("invalid_memory_record: session scope requires session_id")
    if value.verified and (not value.source_ref or not value.subject_id or value.source_kind == "legacy_unverified"):
        raise GuardError("invalid_memory_record: verified provenance requires source and subject")
    created, expires = parse_timestamp(value.created_at), parse_timestamp(value.expires_at)
    if created and expires and expires <= created:
        raise GuardError("invalid_memory_record: expiry must follow creation")
    if not value.id:
        value = replace(value, id="m_" + memory_digest(value.to_dict())[:24])
    return value


def scope_rejection(record: MemoryRecord, subject_id: str, session_id: str) -> str | None:
    if record.subject_id is not None and record.subject_id != subject_id:
        return "memory_subject_mismatch"
    if record.scope == "session" and record.session_id != session_id:
        return "memory_session_mismatch"
    expires = parse_timestamp(record.expires_at)
    if expires is not None and expires <= datetime.now(timezone.utc):
        return "memory_expired"
    if (created := parse_timestamp(record.created_at)) is not None and created > datetime.now(timezone.utc):
        return "memory_future_timestamp"
    return None

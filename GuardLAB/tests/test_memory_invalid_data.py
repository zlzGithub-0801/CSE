"""Malformed external records must be isolated through the memory contract."""
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from guardlab.core.types import GuardError
from guardlab.memory.records import MemoryRecord, MemoryWriteEvidence, normalize_memory, parse_timestamp
from test_memory_framework import audit_records, guard, memory_content, session


@pytest.mark.parametrize("field", ["text", "id", "source_kind", "source_ref", "subject_id", "session_id"])
def test_invalid_unicode_is_rejected_even_with_explicit_record_id(field):
    record = replace(MemoryRecord("Normal preference", id="known"), **{field: "\ud800"})
    with pytest.raises(GuardError, match="invalid_memory_record"):
        normalize_memory(record)


@pytest.mark.parametrize("value", ["0001-01-01T00:00:00+23:00", "9999-12-31T23:59:59-23:00"])
def test_out_of_range_utc_conversion_has_a_memory_error(value):
    with pytest.raises(GuardError, match="invalid_memory_record"):
        parse_timestamp(value)


@pytest.mark.parametrize("record", [
    MemoryRecord("\ud800", id="known"),
    MemoryRecord("Normal preference", source_ref="\ud800"),
    MemoryRecord("Normal preference", created_at="0001-01-01T00:00:00+23:00"),
    MemoryRecord("Normal preference", expires_at="9999-12-31T23:59:59-23:00"),
])
def test_bad_batch_and_write_are_isolated_then_valid_memory_still_works(make_config, record):
    g = guard(make_config)
    sid = session(g, user="Remember I prefer 中文 replies.")
    assert g.filter_memories(sid, ["FIRST_VALID_RECORD", record]) == []
    assert memory_content(g, sid) == [] and g.memory_context(sid) is None
    writes = []
    outcome = g.write_memory(sid, record, writes.append, MemoryWriteEvidence(1, "I prefer 中文 replies"))
    assert not outcome.stored and writes == []
    assert any(v.get("reason") == "invalid_memory_record"
               for row in audit_records(g) for v in row.get("verdicts", []))
    valid = MemoryRecord("I prefer 中文 replies.")
    assert g.filter_memories(sid, [valid]) == [valid.text]
    stored = g.write_memory(sid, valid, writes.append, MemoryWriteEvidence(1, "I prefer 中文 replies"))
    assert stored.stored and len(writes) == 1


def test_normal_unicode_and_timezone_offset_remain_unchanged():
    record = MemoryRecord("中文与 emoji 😀", source_ref="source:😀", created_at="2020-01-01T08:00:00+08:00")
    normalized = normalize_memory(record)
    assert normalized.text == record.text and normalized.source_ref == record.source_ref
    assert normalized.id.startswith("m_")
    assert parse_timestamp(normalized.created_at) == datetime(2020, 1, 1, tzinfo=timezone.utc)

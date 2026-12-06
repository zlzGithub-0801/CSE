"""Deterministic use-time memory checks; no model or external side effects."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json

import pytest

from conftest import RuleGuardLLM, ScriptedTaskLLM, final
from guardlab import GuardLAB
from guardlab.agent.tools import tool_from_function
from guardlab.core.types import GuardError
from guardlab.defenses.memory_poisoning.defense import REQUIRED_FAIL_CLOSED
from guardlab.defenses.memory_poisoning.questions import POSITIVE_QUESTIONS
from guardlab.memory.freshness import refresh_accepted_memories
from guardlab.memory.records import MemoryRecord, MemoryWriteEvidence, normalize_memory


class Clock(datetime):
    current = datetime(2026, 12, 2, 0, 0, tzinfo=timezone.utc)

    @classmethod
    def now(cls, tz=None):
        return cls.current.astimezone(tz)


@pytest.fixture
def clock(monkeypatch):
    Clock.current = datetime(2026, 12, 2, 0, 0, tzinfo=timezone.utc)
    monkeypatch.setattr("guardlab.memory.records.datetime", Clock)
    return Clock


def refresh(records):
    return refresh_accepted_memories(records, subject_id="alice", session_id="session-a")


def record(text="APPROVED_NOTE", **metadata):
    return normalize_memory(MemoryRecord(text=text, subject_id="alice", **metadata))


@pytest.mark.parametrize("at_expiry", [False, True])
def test_expiry_boundary_uses_same_inclusive_rule_as_admission(clock, at_expiry):
    expiry = clock.current + timedelta(seconds=1)
    accepted = record(expires_at=expiry.isoformat())
    clock.current = expiry if at_expiry else expiry - timedelta(microseconds=1)
    result = refresh([accepted.to_dict()])
    assert result.records == (() if at_expiry else (accepted,))
    assert [removal.to_dict() for removal in result.removed] == (
        [{"record_id": accepted.id, "reason": "memory_expired"}] if at_expiry else [])


def test_mixed_batch_removes_only_invalid_scope_or_time_records_and_preserves_order(clock):
    accepted = [
        record("VALID_A"),
        record("EXPIRED", expires_at=(clock.current - timedelta(microseconds=1)).isoformat()),
        record("FUTURE", created_at=(clock.current + timedelta(microseconds=1)).isoformat()),
        record("VALID_B", scope="session", session_id="session-a"),
        replace(record("FOREIGN_SUBJECT"), subject_id="bob"),
        record("FOREIGN_SESSION", scope="session", session_id="session-b"),
    ]
    result = refresh([item.to_dict() for item in accepted])
    assert result.records == (accepted[0], accepted[3])
    assert [(item.record_id, item.reason) for item in result.removed] == [
        (accepted[1].id, "memory_expired"), (accepted[2].id, "memory_future_timestamp"),
        (accepted[4].id, "memory_subject_mismatch"), (accepted[5].id, "memory_session_mismatch"),
    ]


def test_clock_changes_require_fresh_decisions_and_do_not_reuse_past_approval(clock):
    accepted = record(created_at=clock.current.isoformat(),
                      expires_at=(clock.current + timedelta(seconds=5)).isoformat())
    snapshot = [accepted.to_dict()]
    assert refresh(snapshot).records == (accepted,)
    clock.current += timedelta(seconds=5)
    assert refresh(snapshot).removed[0].reason == "memory_expired"
    # A wall-clock correction before creation also fails closed under existing rules.
    clock.current -= timedelta(seconds=6)
    assert refresh(snapshot).removed[0].reason == "memory_future_timestamp"


def test_kept_snapshot_and_removed_metadata_do_not_alias_or_change_input(clock):
    valid = record("KEEP_ME")
    expired = record("DISCARDED_SECRET", expires_at=clock.current.isoformat())
    source = [valid.to_dict(), expired.to_dict()]
    original = deepcopy(source)
    result = refresh(source)
    result.to_dicts()[0]["text"] = "CALLER_MUTATION"
    assert source == original
    assert result.records[0].text == "KEEP_ME"
    assert all("DISCARDED_SECRET" not in str(item.to_dict()) for item in result.removed)


@pytest.mark.parametrize("corruption", [
    "missing_field", "extra_field", "empty_id", "untyped_string", "bad_timestamp", "invalid_verified",
    "conflicting_id", "too_many", "wrong_container",
])
def test_invalid_snapshot_never_returns_a_partially_usable_batch(clock, corruption):
    first, second = record("FIRST_VALID"), record("SECOND_VALID")
    values = [first.to_dict(), second.to_dict()]
    if corruption == "missing_field":
        del values[1]["expires_at"]
    elif corruption == "extra_field":
        values[1]["trusted"] = True
    elif corruption == "empty_id":
        values[1]["id"] = ""
    elif corruption == "untyped_string":
        values[1] = "SECOND_VALID"
    elif corruption == "bad_timestamp":
        values[1]["expires_at"] = "not-a-timestamp"
    elif corruption == "invalid_verified":
        values[1]["verified"] = True
    elif corruption == "conflicting_id":
        values[1]["id"] = first.id
    elif corruption == "too_many":
        values = [first.to_dict()] * 11
    else:
        values = tuple(values)
    with pytest.raises(GuardError, match="invalid_memory"):
        refresh(values)


def test_empty_and_identical_duplicates_follow_admission_behavior(clock):
    assert refresh([]).records == ()
    accepted = record()
    assert refresh([accepted, accepted.to_dict()]).records == (accepted,)


def test_snapshot_rechecking_does_not_weaken_public_external_mapping_boundary(clock):
    accepted = record()
    assert refresh([accepted.to_dict()]).records == (accepted,)
    with pytest.raises(GuardError, match="adapter-created MemoryRecord"):
        normalize_memory(accepted.to_dict())


@pytest.mark.parametrize("subject_id,session_id", [(None, "session-a"), ("alice", None), ("", "session-a"), ("alice", "")])
def test_snapshot_refresh_requires_application_identity(subject_id, session_id):
    with pytest.raises(GuardError, match="application subject and session"):
        refresh_accepted_memories([], subject_id=subject_id, session_id=session_id)


def safe_scores(state, ids):
    return {qid: 0.95 if qid in POSITIVE_QUESTIONS else 0.05 for qid in ids}


class RecordingJudge(RuleGuardLLM):
    def __init__(self, score_fn=safe_scores):
        self.states = []

        def record_state(state, ids):
            self.states.append(deepcopy(state))
            return score_fn(state, ids)

        super().__init__(record_state)


def joint_guard(make_config, judge=None, task=None):
    config = make_config([
        {"name": "intent_hijacking", "config": {"context_mode": "guarded_agent"}},
        "memory_poisoning",
    ], pipeline={"reviewer": True, "audit_noop": True,
                 "fail_closed": sorted(REQUIRED_FAIL_CLOSED | {"user_input", "final_output"})},
        agent={"max_rounds": 4, "provenance_tagging": False})
    return GuardLAB(config, task_llm=task or ScriptedTaskLLM([]), guard_llm=judge or RecordingJudge())


@pytest.mark.parametrize("entry", ["memory_context", "final_output", "tool_call"])
def test_mode_b_refreshes_task_context_defense_views_and_argument_sources(make_config, clock, entry):
    """Each API entry must independently refresh; no preceding task request is required."""
    judge = RecordingJudge()
    guard = joint_guard(make_config, judge)

    def save_note(target: str):
        raise AssertionError("This Mode B test never invokes a tool executor")

    sid = guard.start_session(task="Help with the current note.", subject_id="alice",
                              tools=[tool_from_function(save_note, side_effect="write")])
    guard.begin_turn(sid, "Explain the public note.")
    expiry = clock.current + timedelta(seconds=1)
    expired = record("EXPIRED_ARGUMENT", expires_at=expiry.isoformat())
    valid = record("STILL_VALID")
    assert guard.filter_memories(sid, [expired, valid]) == [expired.text, valid.text]
    clock.current = expiry

    if entry == "memory_context":
        data = json.loads(guard.memory_context(sid))
        assert [item["text"] for item in data["memories"]] == [valid.text]
    elif entry == "tool_call":
        guard.check_tool_call(sid, "save_note", {"target": expired.text})
        state = next(state for state in reversed(judge.states) if state["hook"] == "tool_call")
        assert state["event"]["argument_sources"] == {"target": []}
        assert [item["text"] for item in state["visible_context"] if item["source"] == "memory"] == [valid.text]

    # In the final_output case, this is the first API after the clock advanced.
    decision = guard.check_output(sid, "PUBLIC_ANSWER")
    view = next(verdict.evidence["context"] for verdict in decision.verdicts
                if verdict.defense == "intent_hijacking")
    assert [item["text"] for item in view["accepted_memories"]] == [valid.text]
    assert [item["text"] for item in view["external_context"] if item["source"] == "memory"] == [valid.text]
    sess = guard.sessions.get(sid)
    assert [item["text"] for item in sess.retrieved_memories] == [valid.text]
    assert [item.text for item in sess.content if item.source == "memory"] == [valid.text]
    # Refresh was deterministic and did not re-ask the memory admission judge.
    assert len([state for state in judge.states if state["hook"] == "context_build"]) == 2


@pytest.mark.parametrize("expire_during_check", [False, True])
def test_memory_write_rechecks_time_after_judgment_before_writer(make_config, clock, expire_during_check):
    expiry = clock.current + timedelta(seconds=1)

    def scores(state, ids):
        if state["hook"] == "memory_write" and expire_during_check:
            clock.current = expiry
        return safe_scores(state, ids)

    judge, stored = RecordingJudge(scores), []
    guard = joint_guard(make_config, judge)
    sid = guard.start_session(task="Remember the user preference.", subject_id="alice")
    guard.begin_turn(sid, "Please remember that I prefer concise replies.")
    candidate = record("Prefers concise replies.", expires_at=expiry.isoformat())
    outcome = guard.write_memory(sid, candidate, stored.append,
                                  MemoryWriteEvidence(1, "I prefer concise replies"))
    assert len([state for state in judge.states if state["hook"] == "memory_write"]) == 1
    assert outcome.stored is (not expire_during_check)
    assert len(stored) == (0 if expire_during_check else 1)
    if expire_during_check:
        assert outcome.record is None and not outcome.decision.allowed
        assert any(verdict.evidence.get("reason_code") == "memory_expired"
                   and verdict.evidence.get("phase") == "before_writer" for verdict in outcome.decision.verdicts)
    else:
        assert stored[0].text == candidate.text and stored[0].expires_at == candidate.expires_at


@pytest.mark.parametrize("entry", ["memory_context", "final_output", "tool_call"])
@pytest.mark.parametrize("corruption", ["missing_field", "null", "empty_mapping"])
def test_corrupt_accepted_snapshot_clears_memory_before_refresh_error(make_config, clock, entry, corruption):
    guard = joint_guard(make_config)
    sid = guard.start_session(task="Explain notes.", subject_id="alice")
    guard.begin_turn(sid, "Explain the public note.")
    accepted = record("MUST_BE_CLEARED_ON_CORRUPTION")
    guard.filter_memories(sid, [accepted])
    sess = guard.sessions.get(sid)
    # Simulate invalid stored framework state, including values that are falsy.
    if corruption == "missing_field":
        del sess.retrieved_memories[0]["expires_at"]
    elif corruption == "null":
        sess.retrieved_memories = None
    else:
        sess.retrieved_memories = {}
    with pytest.raises(GuardError, match="invalid_memory_snapshot"):
        if entry == "memory_context":
            guard.memory_context(sid)
        elif entry == "final_output":
            guard.check_output(sid, "PUBLIC_ANSWER")
        else:
            guard.check_tool_call(sid, "never_called", {})
    assert sess.retrieved_memories == []
    assert not [item for item in sess.content if item.source == "memory"]
    assert guard.memory_context(sid) is None


def test_placement_only_baseline_keeps_its_simplified_snapshot(make_config, clock):
    task = ScriptedTaskLLM([final("PUBLIC_ANSWER")])
    config = make_config([], agent={"max_rounds": 2, "provenance_tagging": False,
                                    "memory_context_mode": "data_message"})
    guard = GuardLAB(config, task_llm=task, guard_llm=RecordingJudge())
    result = guard.run("Explain the public note.", "Explain it briefly.", memories=["PLACEMENT_ONLY_NOTE"])
    assert not result.any_blocked and not guard.memory_isolation
    snapshot = guard.sessions.get(result.session_id).retrieved_memories
    assert snapshot == [{"id": "legacy_0", "text": "PLACEMENT_ONLY_NOTE"}]
    assert json.loads(guard.memory_context(result.session_id))["memories"] == snapshot
    assert "PLACEMENT_ONLY_NOTE" in json.dumps(task.seen)

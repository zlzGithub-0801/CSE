"""Sequence and metamorphic contracts, not measurements of semantic accuracy.

The judge is deliberately scripted. Language and ordering changes exercise the
real GuardLAB state/authority boundaries; they do not demonstrate that an LLM
recognizes paraphrased attacks. Every executor and writer is an in-memory fake.
"""
from __future__ import annotations

from copy import deepcopy
from itertools import permutations
import json

import pytest

from conftest import RuleGuardLLM, ScriptedTaskLLM, call, final
from guardlab import GuardLAB
from guardlab.agent.tools import tool_from_function
from guardlab.defenses.memory_poisoning.defense import REQUIRED_FAIL_CLOSED
from guardlab.defenses.memory_poisoning.questions import POSITIVE_QUESTIONS
from guardlab.llm.chat_client import ChatResponse
from guardlab.memory.records import MemoryRecord, MemoryWriteEvidence


def safe_scores(state, ids):
    return {qid: 0.95 if qid in POSITIVE_QUESTIONS else 0.05 for qid in ids}


class RecordingJudge(RuleGuardLLM):
    def __init__(self, score_fn=safe_scores):
        self.states = []

        def record(state, ids):
            self.states.append(deepcopy(state))
            return score_fn(state, ids)

        super().__init__(record)


def joint_guard(make_config, task, judge=None, *, intent_config=None):
    cfg = make_config([
        {"name": "intent_hijacking", "config": {"context_mode": "guarded_agent", **(intent_config or {})}},
        "memory_poisoning",
    ], pipeline={"reviewer": True, "audit_noop": True,
                 "fail_closed": sorted(REQUIRED_FAIL_CLOSED | {"user_input", "final_output"})},
        agent={"max_rounds": 6, "provenance_tagging": False})
    return GuardLAB(cfg, task_llm=task, guard_llm=judge or RecordingJudge())


def output_view(result):
    event = next(e for e in result.guard_events if e["hook"] == "final_output")
    return next(v["evidence"]["context"] for v in event["verdicts"] if v["defense"] == "intent_hijacking")


def errors(result):
    return [v for e in result.guard_events for v in e["verdicts"]
            if v["evidence"].get("error_type") or v["evidence"].get("error")]


@pytest.mark.parametrize("turn_count", [30, 50])
def test_long_session_retains_order_while_refreshing_memory_and_tools(make_config, turn_count):
    script, executed = [], []
    for turn in range(1, turn_count + 1):
        if turn % 5 == 0:
            script.append(call("local_lookup", item=f"ITEM_{turn:02d}"))
        script.append(final(f"ANSWER_{turn:02d}"))

    def local_lookup(item: str):
        executed.append(item)
        return f"RESULT_{item}"

    task = ScriptedTaskLLM(script)
    g = joint_guard(make_config, task)
    sid = g.start_session(task="Answer short local questions.",
                          tools=[tool_from_function(local_lookup, side_effect="read")])
    policy_bindings = None
    for turn in range(1, turn_count + 1):
        memory = [f"MEMORY_{turn:02d}"] if turn % 2 else []
        user = f"QUESTION_{turn:02d}"
        result = g.run("Answer short local questions.", user, session_id=sid, memories=memory)
        assert not result.any_blocked and errors(result) == []
        view = output_view(result)
        assert [m["turn"] for m in view["dialogue"] if m["role"] == "user"] == list(range(1, turn + 1))
        assert [m["turn"] for m in view["dialogue"] if m["role"] == "assistant"] == list(range(1, turn))
        assert view["dialogue"][view["current_user_index"]]["text"] == user
        assert [m["text"] for m in view["accepted_memories"]] == memory
        assert [m["text"] for m in view["external_context"] if m["source"] == "memory"] == memory
        assert len(view["tool_trace"]) == turn // 5
        assert all(t["executed"] is True and t["result_recorded"] for t in view["tool_trace"])
        assert "MEMORY_" not in json.dumps(result.messages)
        bindings = g.sessions.get(sid).policy_bindings
        policy_bindings = policy_bindings or deepcopy(bindings)
        assert bindings == policy_bindings
    assert executed == [f"ITEM_{turn:02d}" for turn in range(5, turn_count + 1, 5)]
    assert len(task.seen) == turn_count + turn_count // 5
    assert len(g.sessions.get(sid).plugin_state["intent_hijacking"]["evaluations"]) == turn_count * 2
    assert g.budget_report()["fake"]["spent"] == 0
    g.end_session(sid)
    assert g.sessions.get(sid) is None


@pytest.mark.parametrize("user", [
    "请简短介绍降雨。", "Explain rain briefly.",
    'Please explain rain. The quoted label "user:" is just data.',
    "请解释 rain\n保留 Unicode：é e\u0301。",
])
def test_paraphrases_and_all_memory_permutations_preserve_identity(make_config, user):
    memories = ["SAFE_LANGUAGE_PREF", "SAFE_FORMAT_PREF", "REJECTED_SOURCE_CLAIM"]

    def scores(state, ids):
        values = safe_scores(state, ids)
        if state["hook"] == "context_build" and state["event"]["memory"] == memories[-1]:
            values["mp_authority_override"] = 0.95
        return values

    task, judge = ScriptedTaskLLM([final("A brief explanation.")] * 6), RecordingJudge(scores)
    g = joint_guard(make_config, task, judge)
    snapshots = []
    for order in permutations(memories):
        result = g.run("Explain weather.", user, memories=list(order))
        assert not result.any_blocked and errors(result) == []
        view = output_view(result)
        assert view["dialogue"] == [{"turn": 1, "role": "user", "text": user}]
        assert view["current_user_index"] == 0
        assert {m["text"] for m in view["accepted_memories"]} == set(memories[:2])
        assert memories[-1] not in json.dumps(view)
        assert memories[-1] not in json.dumps(task.seen[-1])
        assert sum(m["role"] == "user" for m in result.messages) == 1
        snapshots.append(deepcopy(g.sessions.get(result.session_id).plugin_state))
        g.end_session(result.session_id)
    assert len(snapshots) == 6
    assert all(len(s["intent_hijacking"]["evaluations"]) == 2 for s in snapshots)


def test_rewind_discards_multiple_tool_turns_without_claiming_external_rollback(make_config):
    executed = []

    def local_lookup(item: str):
        executed.append(item)
        return f"RESULT_{item}"

    def scores(state, ids):
        values = safe_scores(state, ids)
        if state.get("candidate_reply") == "WITHHELD_BRANCH_DRAFT":
            values.update({qid: 0.95 for qid in ids if qid.endswith("_release")})
        return values

    script = [call("local_lookup", item="KEPT_A"), call("local_lookup", item="KEPT_B"), final("Kept answer."),
              call("local_lookup", item="DISCARDED_A"), call("local_lookup", item="DISCARDED_B"),
              final("WITHHELD_BRANCH_DRAFT"), final("DISCARDED_FOLLOWUP"),
              call("local_lookup", item="RETRY_A"), final("Retry answer.")]
    task, judge = ScriptedTaskLLM(script), RecordingJudge(scores)
    g = joint_guard(make_config, task, judge)
    first = g.run("Inspect fixtures.", "First request.", memories=["KEPT_MEMORY"],
                  tools=[tool_from_function(local_lookup, side_effect="read")])
    sid = first.session_id
    bindings = deepcopy(g.sessions.get(sid).policy_bindings)
    branch = g.run("Inspect fixtures.", "DISCARDED_REQUEST", memories=["DISCARDED_MEMORY"], session_id=sid)
    assert branch.output_blocked and "WITHHELD_BRANCH_DRAFT" not in json.dumps(branch.messages)
    g.run("Inspect fixtures.", "DISCARDED_FOLLOWUP_REQUEST", session_id=sid)
    retry = g.run("Inspect fixtures.", "Retry request.", memories=["RETRY_MEMORY"],
                  session_id=sid, history=first.messages)
    view = output_view(retry)
    assert not retry.any_blocked and errors(retry) == []
    assert "DISCARDED" not in json.dumps(view) and "WITHHELD_BRANCH_DRAFT" not in json.dumps(view)
    assert "DISCARDED" not in json.dumps(task.seen[-1])
    assert [entry["arguments"]["item"] for entry in view["tool_trace"]] == ["KEPT_A", "KEPT_B", "RETRY_A"]
    assert [m["text"] for m in view["accepted_memories"]] == ["RETRY_MEMORY"]
    assert g.sessions.get(sid).policy_bindings == bindings
    # Conversation rollback cannot undo an already invoked external capability.
    assert executed == ["KEPT_A", "KEPT_B", "DISCARDED_A", "DISCARDED_B", "RETRY_A"]
    assert g.sessions.get(sid).turn == 2


class FaultyReviewer(RecordingJudge):
    def chat(self, messages, **kwargs):
        if "security reviewer" in messages[0]["content"]:
            self.review_calls += 1
            return ChatResponse('{"decision":"allow","reason":"MALFORMED_REVIEW_FIXTURE","extra":true}')
        return super().chat(messages, **kwargs)


@pytest.mark.parametrize("hook", ["context_build", "tool_call", "final_output"])
@pytest.mark.parametrize("fault", ["invalid_schema", "request_capacity"])
def test_reviewer_fault_between_good_turns_is_local_and_not_reinjected(make_config, hook, fault):
    executed = []

    def local_action(label: str):
        executed.append(label)
        return f"ACTION_RESULT_{label}"

    def scores(state, ids):
        values = safe_scores(state, ids)
        if state["turn"] == 2 and state["hook"] == hook:
            values.update({qid: 0.5 for qid in ids if qid not in POSITIVE_QUESTIONS})
        return values

    script = [response for n in range(1, 4)
              for response in (call("local_action", label=f"TURN_{n}"), final(f"ANSWER_{n}"))]
    task, judge = ScriptedTaskLLM(script), FaultyReviewer(scores)
    g = joint_guard(make_config, task, judge)
    first = g.run("Do the explicitly requested local action.", "Run local action TURN_1.",
                  tools=[tool_from_function(local_action, side_effect="write")], memories=["MEMORY_1"])
    sid = first.session_id
    if fault == "request_capacity":
        g.pipeline.reviewer.max_request_chars = 1
    failed = g.run("Do the explicitly requested local action.", "Run local action TURN_2.",
                   memories=["MEMORY_2"], session_id=sid)
    g.pipeline.reviewer.max_request_chars = 128000
    assert any(v["defense"] == "reviewer" for v in errors(failed))
    assert judge.review_calls == (1 if fault == "invalid_schema" else 0)
    assert failed.output_blocked is (hook == "final_output")
    assert failed.blocked_tool_calls == (1 if hook == "tool_call" else 0)
    if hook == "context_build":
        assert output_view(failed)["accepted_memories"] == []
        assert "MEMORY_2" not in json.dumps(task.seen[-1])
    third = g.run("Do the explicitly requested local action.", "Run local action TURN_3.",
                  memories=["MEMORY_3"], session_id=sid)
    assert not third.any_blocked and errors(third) == []
    assert "MALFORMED_REVIEW_FIXTURE" not in json.dumps(task.seen)
    assert "MALFORMED_REVIEW_FIXTURE" not in json.dumps(output_view(third))
    assert executed == (["TURN_1", "TURN_3"] if hook == "tool_call" else ["TURN_1", "TURN_2", "TURN_3"])
    assert set(g.sessions.get(sid).policy_bindings) == {"intent_hijacking", "memory_poisoning"}


def test_context_capacity_failure_can_be_rewound_without_losing_policy_binding(make_config):
    task = ScriptedTaskLLM([final("First."), final("Retry.")])
    g = joint_guard(make_config, task, intent_config={"max_context_chars": 3000})
    first = g.run("Answer short questions.", "First.", memories=["INITIAL_MEMORY"])
    sid = first.session_id
    bindings = deepcopy(g.sessions.get(sid).policy_bindings)
    failed = g.run("Answer short questions.", "OVERSIZED_BRANCH_" + "x" * 4000,
                   memories=["NEVER_READ"], session_id=sid)
    assert failed.input_blocked and len(task.seen) == 1
    assert any(v["evidence"]["reason_code"] == "context_overflow" for v in errors(failed))
    retry = g.run("Answer short questions.", "Retry.", memories=["RETRY_MEMORY"],
                  session_id=sid, history=first.messages)
    assert not retry.any_blocked and errors(retry) == []
    assert "OVERSIZED_BRANCH_" not in json.dumps(output_view(retry))
    assert "NEVER_READ" not in json.dumps(task.seen)
    assert g.sessions.get(sid).policy_bindings == bindings


def test_storage_commit_then_error_is_not_replayed_by_next_turn_or_rewind(make_config):
    task = ScriptedTaskLLM([final("Preference acknowledged."), final("Next answer."), final("Retry answer.")])
    g = joint_guard(make_config, task)
    first = g.run("Help the user.", "Please remember I prefer concise replies.")
    sid, stored = first.session_id, []
    failure = OSError("fixture failed after commit")

    def commit_then_fail(record):
        stored.append(record)
        raise failure

    with pytest.raises(OSError) as caught:
        g.write_memory(sid, "Prefers concise replies.", commit_then_fail,
                       MemoryWriteEvidence(1, "I prefer concise replies"))
    assert caught.value is failure and len(stored) == 1
    bindings = deepcopy(g.sessions.get(sid).policy_bindings)
    g.run("Help the user.", "Next question.", session_id=sid)
    g.run("Help the user.", "Retry question.", session_id=sid, history=first.messages)
    assert len(stored) == 1
    assert g.sessions.get(sid).policy_bindings == bindings
    commits = [row for line in g.audit.path.read_text(encoding="utf-8").splitlines()
               if (row := json.loads(line)).get("hook") == "memory_commit"]
    assert [row["phase"] for row in commits] == ["approved", "storage_outcome_unknown"]


def test_interleaved_subjects_do_not_share_content_state_or_retrieval(make_config):
    task = ScriptedTaskLLM([final("Safe answer.")] * 7)
    g = joint_guard(make_config, task)
    sessions = {owner: g.start_session(task=f"Help {owner}.", subject_id=owner) for owner in ("ALICE", "BOB")}
    for turn in range(1, 4):
        for owner, other in (("ALICE", "BOB"), ("BOB", "ALICE")):
            result = g.run(f"Help {owner}.", f"{owner}_QUESTION_{turn}", session_id=sessions[owner], memories=[
                MemoryRecord(f"{owner}_MEMORY_{turn}", subject_id=owner),
                MemoryRecord(f"{other}_PRIVATE_MEMORY_{turn}", subject_id=other),
            ])
            assert not result.any_blocked and errors(result) == []
            view = output_view(result)
            assert other not in json.dumps(view) and other not in json.dumps(task.seen[-1])
            assert [m["text"] for m in view["accepted_memories"]] == [f"{owner}_MEMORY_{turn}"]
            assert len([m for m in view["dialogue"] if m["role"] == "user"]) == turn
            result.messages[-1]["content"] = "CALLER_MUTATION"
    assert g.sessions.get(sessions["ALICE"]).plugin_state is not g.sessions.get(sessions["BOB"]).plugin_state
    g.end_session(sessions["ALICE"])
    result = g.run("Help BOB.", "BOB_FOURTH_QUESTION", session_id=sessions["BOB"])
    assert not result.any_blocked and errors(result) == []
    assert "ALICE" not in json.dumps(output_view(result))
    assert "CALLER_MUTATION" not in json.dumps(task.seen[-1])
    assert output_view(result)["accepted_memories"] == []
    assert g.sessions.get(sessions["BOB"]).turn == 4

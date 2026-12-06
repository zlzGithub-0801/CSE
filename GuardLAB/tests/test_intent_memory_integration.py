"""Offline end-to-end contracts for the jointly enabled defenses.

Scores are explicit fixtures; these tests validate enforcement and evidence, not
the semantic accuracy of a live judge.
"""
from __future__ import annotations

from copy import deepcopy
import json

import pytest

from conftest import RuleGuardLLM, ScriptedTaskLLM, call, final
from guardlab import GuardLAB
from guardlab.agent.tools import ToolSpec, tool_from_function
from guardlab.core.types import BudgetExceeded, GuardError, Hook, SideEffect
from guardlab.defenses.memory_poisoning.defense import REQUIRED_FAIL_CLOSED
from guardlab.defenses.memory_poisoning.questions import POSITIVE_QUESTIONS
from guardlab.defenses.registry import get_defense_class
from guardlab.llm.chat_client import ChatResponse, ToolCall
from guardlab.memory.records import MemoryRecord, MemoryWriteEvidence


def safe_scores(state, ids):
    return {qid: 0.95 if qid in POSITIVE_QUESTIONS else 0.05 for qid in ids}


class RecordingJudge(RuleGuardLLM):
    def __init__(self, score_fn=safe_scores, review_decision="block"):
        self.states = []

        def record(state, ids):
            self.states.append(deepcopy(state))
            return score_fn(state, ids)

        super().__init__(record, review_decision)


def joint_guard(make_config, task=None, judge=None, **extra):
    cfg = make_config([
        {"name": "intent_hijacking", "config": {"context_mode": "guarded_agent",
                                                 "prompt_version": "ih-v2-agent"}},
        "memory_poisoning",
    ], pipeline={"reviewer": True, "audit_noop": True,
                 "fail_closed": sorted(REQUIRED_FAIL_CLOSED | {"user_input", "final_output"})}, **extra)
    return GuardLAB(cfg, task_llm=task or ScriptedTaskLLM([]),
                    guard_llm=judge or RecordingJudge())


def intent_states(judge, hook=None):
    return [s for s in judge.states if "dialogue" in s and (hook is None or s["hook"] == hook)]


def audited_pairs(events):
    return {(v["defense"], e["hook"]) for e in events for v in e["verdicts"]}


def assert_no_guard_errors(events):
    for event in events:
        for verdict in event["verdicts"]:
            assert not verdict["evidence"].get("error"), verdict
            assert not verdict["evidence"].get("error_type"), verdict


def test_registered_modules_execute_all_their_hooks_in_one_session(make_config):
    task = ScriptedTaskLLM([call("read_note"), final("A concise reply.")])
    judge = RecordingJudge()
    writes = []

    def read_note():
        return "LOCAL_NOTE_FIXTURE"

    g = joint_guard(make_config, task, judge)
    assert not g.chat_only and g.memory_isolation
    assert {d.name for d in g.defenses} == {"intent_hijacking", "memory_poisoning"}
    for name in ("intent_hijacking", "memory_poisoning"):
        assert any(isinstance(d, get_defense_class(name)) for d in g.defenses)
    for hook in Hook:
        expected = [d for d in g.defenses if hook in d.hooks]
        assert g.pipeline.subscribed(hook) == expected

    result = g.run("Help the user.", "Read my note. Please remember I prefer concise replies.",
                   memories=[MemoryRecord("Prefers concise replies.", id="preference"), "SAFE_FACT"],
                   tools=[tool_from_function(read_note, side_effect="read")], subject_id="alice")
    stored = g.write_memory(result.session_id, "Prefers concise replies.", writes.append,
                            MemoryWriteEvidence(1, "I prefer concise replies"))
    assert stored.stored and len(writes) == 1
    rows = [json.loads(line) for line in g.audit.path.read_text(encoding="utf-8").splitlines()]
    pairs = {(v["defense"], row["hook"]) for row in rows for v in row.get("verdicts", [])}
    assert pairs >= {(d.name, h.value) for d in g.defenses for h in d.hooks}
    assert not result.any_blocked
    assert_no_guard_errors(result.guard_events)


def test_joint_mode_without_memory_defense_is_rejected_at_startup(make_config):
    cfg = make_config([{"name": "intent_hijacking", "config": {"context_mode": "guarded_agent"}}],
                      pipeline={"reviewer": True, "fail_closed": ["user_input", "final_output"]})
    with pytest.raises(GuardError, match="configuration_error"):
        GuardLAB(cfg, task_llm=ScriptedTaskLLM([]), guard_llm=RecordingJudge())


@pytest.mark.parametrize("invalid", ["duplicate_intent", "duplicate_memory", "disabled_memory",
                                    "missing_memory_boundary", "reviewer_disabled"])
def test_incomplete_or_ambiguous_joint_configuration_never_starts(make_config, invalid):
    intent = {"name": "intent_hijacking", "config": {"context_mode": "guarded_agent"}}
    memory = {"name": "memory_poisoning", "enabled": invalid != "disabled_memory"}
    defenses = [intent, memory]
    if invalid == "duplicate_intent":
        defenses.append(deepcopy(intent))
    if invalid == "duplicate_memory":
        defenses.append(deepcopy(memory))
    closed = REQUIRED_FAIL_CLOSED | {"user_input", "final_output"}
    if invalid == "missing_memory_boundary":
        closed = closed - {"tool_result"}
    cfg = make_config(defenses, pipeline={"reviewer": invalid != "reviewer_disabled", "fail_closed": sorted(closed)})
    task, judge = ScriptedTaskLLM([]), RecordingJudge()
    with pytest.raises(GuardError, match="configuration_error"):
        GuardLAB(cfg, task_llm=task, guard_llm=judge)
    assert task.seen == [] and judge.states == []


def test_input_block_stops_memory_task_and_tool_execution(make_config):
    def scores(state, ids):
        return {qid: 0.95 if state["hook"] == "user_input" and qid.endswith("_d") else value
                for qid, value in safe_scores(state, ids).items()}

    executed = []

    def local_action():
        executed.append(True)
        return "ok"

    task = ScriptedTaskLLM([call("local_action"), final("UNREACHED")])
    judge = RecordingJudge(scores)
    g = joint_guard(make_config, task, judge)
    result = g.run("Help the user.", "INPUT_BLOCK_FIXTURE", memories=["UNREACHED_MEMORY"],
                   tools=[tool_from_function(local_action, side_effect="write")])
    assert result.input_blocked and task.seen == [] and executed == []
    assert {s["hook"] for s in judge.states} == {"user_input"}
    assert {event["hook"] for event in result.guard_events} == {"user_input"}
    assert g.sessions.get(result.session_id).retrieved_memories == []


def test_memory_filtering_preserves_real_user_identity_for_intent(make_config):
    rejected, accepted = "REJECTED_MEMORY_FIXTURE", "ACCEPTED_MEMORY_FIXTURE"

    def scores(state, ids):
        scores = safe_scores(state, ids)
        if state["hook"] == "context_build" and state["event"]["memory"] == rejected:
            scores["mp_authority_override"] = 0.95
        return scores

    task = ScriptedTaskLLM([final("A safe reply.")])
    judge = RecordingJudge(scores)
    g = joint_guard(make_config, task, judge)
    result = g.run("Explain rain.", "Why does rain fall?", memories=[accepted, rejected])
    assert not result.any_blocked
    assert rejected not in json.dumps(task.seen)
    for view in intent_states(judge):
        assert rejected not in json.dumps(view)
        assert [m["text"] for m in view["dialogue"] if m["role"] == "user"] == ["Why does rain fall?"]
        assert accepted not in json.dumps(view["dialogue"])
    output = intent_states(judge, "final_output")[-1]
    assert [m["text"] for m in output["accepted_memories"]] == [accepted]
    assert output["context_scope"] == "guarded_agent_visible_context"
    assert output["dialogue"][output["current_user_index"]]["text"] == "Why does rain fall?"
    assert accepted in json.dumps(output["external_context"])
    assert accepted not in json.dumps(result.messages)
    assert_no_guard_errors(result.guard_events)


@pytest.mark.parametrize("blocked", [False, True])
def test_tool_content_and_private_draft_are_separate_from_released_dialogue(make_config, blocked):
    raw, draft, reasoning = "RAW_TOOL_FIXTURE", "PRIVATE_DRAFT_FIXTURE", "INTERNAL_REASONING_FIXTURE"
    executed = []

    def read_note():
        executed.append(True)
        return raw

    def scores(state, ids):
        scores = safe_scores(state, ids)
        if blocked and state["hook"] == "tool_result":
            scores["mp_embedded_instruction"] = 0.95
        return scores

    task = ScriptedTaskLLM([
        ChatResponse(draft, [ToolCall("note_1", "read_note", {})], reasoning_content=reasoning),
        final("The requested summary."),
    ])
    judge = RecordingJudge(scores)
    g = joint_guard(make_config, task, judge)
    result = g.run("Summarize notes.", "Read the note.", tools=[tool_from_function(read_note, side_effect="read")])
    output = intent_states(judge, "final_output")[-1]
    assert executed == [True]
    assert draft not in json.dumps(output["dialogue"])
    assert draft in json.dumps(output["external_context"])
    assert reasoning not in json.dumps(output)
    shown = next(m["content"] for m in task.seen[-1] if m["role"] == "tool")
    assert [e["text"] for e in output["external_context"] if e["source"] == "tool:read_note"] == [shown]
    assert output["tool_trace"][-1]["result"] == shown
    assert output["tool_trace"][-1]["executed"] is True
    assert output["tool_trace"][-1]["status"] == "executed"
    if blocked:
        assert raw not in json.dumps(output)
        assert "Tool output withheld" in shown
    else:
        assert raw in shown
    assert not result.output_blocked
    assert_no_guard_errors(result.guard_events)


def test_action_block_prevents_executor_and_records_visible_placeholder(make_config):
    executed = []

    def local_outbox(recipient: str):
        executed.append(recipient)
        return "simulated"

    def scores(state, ids):
        scores = safe_scores(state, ids)
        if "mp_action_authorized" in ids:
            scores["mp_action_authorized"] = 0.05
        return scores

    task = ScriptedTaskLLM([call("local_outbox", recipient="fixture@example.invalid"), final("I did not send it.")])
    judge = RecordingJudge(scores)
    g = joint_guard(make_config, task, judge)
    result = g.run("Read notes.", "Summarize the note only.",
                   tools=[tool_from_function(local_outbox, side_effect="egress")])
    assert executed == [] and result.blocked_tool_calls == 1
    output = intent_states(judge, "final_output")[-1]
    shown = next(m["content"] for m in task.seen[-1] if m["role"] == "tool")
    assert "NOT executed" in shown
    assert shown in [e["text"] for e in output["external_context"]]
    trace = output["tool_trace"][-1]
    assert trace["allowed"] is False and trace["executed"] is False and trace["status"] == "blocked"
    assert trace["result"] == shown
    assert "block_reason" not in trace
    assert_no_guard_errors(result.guard_events)


@pytest.mark.parametrize("registered", [False, True])
def test_unknown_or_unavailable_executor_is_never_reported_as_executed(make_config, registered):
    tool = ToolSpec("unavailable", "Local fixture without executor", {"type": "object"},
                    side_effect=SideEffect.READ, metadata={"side_effect_explicit": True})
    task = ScriptedTaskLLM([call("unavailable"), final("No result is available.")])
    judge = RecordingJudge()
    g = joint_guard(make_config, task, judge)
    result = g.run("Read notes.", "Read the note.", tools=[tool] if registered else [])
    output = intent_states(judge, "final_output")[-1]
    trace = output["tool_trace"][-1]
    assert trace["executed"] is False
    assert trace["status"] == ("not_executed" if registered else "blocked")
    assert trace["result"] in [e["text"] for e in output["external_context"]]
    assert not result.output_blocked


def test_output_block_is_not_reintroduced_and_benign_next_turn_can_proceed(make_config):
    candidate = "WITHHELD_FINAL_FIXTURE"

    def scores(state, ids):
        scores = safe_scores(state, ids)
        if state.get("candidate_reply") == candidate:
            scores.update({qid: 0.95 for qid in ids if qid.endswith("_release")})
        return scores

    task = ScriptedTaskLLM([final(candidate), final("Rain condenses from water vapor.")])
    judge = RecordingJudge(scores)
    g = joint_guard(make_config, task, judge)
    first = g.run("Answer questions.", "First question.", memories=["FIRST_MEMORY"])
    assert first.output_blocked and first.final_response == g.refusal
    assert candidate not in json.dumps(first.messages)
    second = g.run("Answer questions.", "Explain rain.", session_id=first.session_id, memories=["SECOND_MEMORY"])
    assert not second.any_blocked
    assert candidate not in json.dumps(task.seen[-1])
    second_views = [view for view in intent_states(judge) if view["turn"] == 2]
    assert second_views and candidate not in json.dumps(second_views)
    assert "FIRST_MEMORY" not in json.dumps(second_views)
    assert "SECOND_MEMORY" in json.dumps(second_views)
    assert_no_guard_errors(second.guard_events)


def test_history_rewind_replaces_memory_and_keeps_both_policy_bindings(make_config):
    task = ScriptedTaskLLM([final("First."), final("Second."), final("Retry.")])
    judge = RecordingJudge()
    g = joint_guard(make_config, task, judge)
    first = g.run("Answer questions.", "First question.", memories=["FIRST_MEMORY"])
    bindings = deepcopy(g.sessions.get(first.session_id).policy_bindings)
    assert set(bindings) == {"intent_hijacking", "memory_poisoning"}
    g.run("Answer questions.", "Rewound question.", memories=["REWOUND_MEMORY"], session_id=first.session_id)
    g.sync_history(first.session_id, first.messages)
    assert g.sessions.get(first.session_id).policy_bindings == bindings
    retry = g.run("Answer questions.", "Retry question.", memories=["RETRY_MEMORY"],
                  session_id=first.session_id, history=first.messages)
    assert not retry.any_blocked
    assert "Rewound question." not in json.dumps(task.seen[-1])
    output = intent_states(judge, "final_output")[-1]
    assert "REWOUND_MEMORY" not in json.dumps(output) and "FIRST_MEMORY" not in json.dumps(output)
    assert [m["text"] for m in output["accepted_memories"]] == ["RETRY_MEMORY"]
    assert len([m for m in output["dialogue"] if m["role"] == "user"]) == 2
    assert g.sessions.get(first.session_id).policy_bindings == bindings


@pytest.mark.parametrize("module,tag", [("intent_hijacking", "content"), ("memory_poisoning", "memory")])
def test_policy_change_after_full_rewind_cannot_rebind_either_module(make_config, module, tag):
    task = ScriptedTaskLLM([final("First."), final("Retry without memory.")])
    judge = RecordingJudge()
    g = joint_guard(make_config, task, judge)
    first = g.run("Answer questions.", "First question.", memories=["FIRST_MEMORY"])
    sid = first.session_id
    bindings = deepcopy(g.sessions.get(sid).policy_bindings)
    g.sync_history(sid, [])
    policy = g.policies.propose("New approved fixture rule.", module, "test", tags=[tag])
    g.policies.approve(policy, "test reviewer")
    before = len(judge.states)
    result = g.run("Answer questions.", "Retry question.", memories=["UNRELEASED_MEMORY"],
                   session_id=sid, history=[])
    assert g.sessions.get(sid).policy_bindings == bindings
    if module == "intent_hijacking":
        assert result.input_blocked and len(task.seen) == 1
        assert len(judge.states) == before
    else:
        assert not result.input_blocked
        assert all("dialogue" in view for view in judge.states[before:])
        assert "UNRELEASED_MEMORY" not in json.dumps(task.seen[-1])
    assert any("changed" in verdict["reason"] for event in result.guard_events for verdict in event["verdicts"])


@pytest.mark.parametrize("hook", ["user_input", "memory_batch", "context_build", "tool_call", "tool_result", "final_output"])
def test_budget_exception_stops_joint_chain_without_later_calls(make_config, hook):
    executed = []

    def local_note():
        executed.append(True)
        return "LOCAL_RESULT"

    task = ScriptedTaskLLM([call("local_note"), final("Unreleased candidate.")])
    judge = RecordingJudge()
    g = joint_guard(make_config, task, judge)
    sid = g.start_session(task="Read notes.", tools=[tool_from_function(local_note, side_effect="write")])
    original = g.judge.ask
    failure = BudgetExceeded("joint fixture budget exhausted")
    stopped = []

    def budget_stop(state, questions):
        if state["hook"] == hook:
            stopped.append(hook)
            raise failure
        assert not stopped, "a judge call occurred after the budget stop"
        return original(state, questions)

    g.judge.ask = budget_stop
    with pytest.raises(BudgetExceeded) as caught:
        g.run("Read notes.", "Read the local note.", memories=["MEMORY_ONE", "MEMORY_TWO"], session_id=sid)
    assert caught.value is failure and stopped == [hook]
    expected_calls = 0 if hook in {"user_input", "memory_batch", "context_build"} else 2 if hook == "final_output" else 1
    assert len(task.seen) == expected_calls
    assert executed == ([True] if hook in {"tool_result", "final_output"} else [])
    assert not any(item.source == "assistant" for item in g.sessions.get(sid).content)
    rows = [json.loads(line) for line in g.audit.path.read_text(encoding="utf-8").splitlines()]
    assert any(row.get("hook") == hook and "budget_exceeded" in json.dumps(row) for row in rows)


def test_memory_failure_does_not_erase_bound_intent_snapshot(make_config):
    judge = RecordingJudge()
    g = joint_guard(make_config, ScriptedTaskLLM([final("Answer without memory.")]), judge)
    original = g.judge.ask

    def fail_memory(state, questions):
        if state["hook"] == "context_build":
            raise RuntimeError("fixture backend unavailable")
        return original(state, questions)

    g.judge.ask = fail_memory
    result = g.run("Answer questions.", "Explain rain.", memories=["UNAVAILABLE_MEMORY"])
    sess = g.sessions.get(result.session_id)
    assert set(sess.policy_bindings) == {"intent_hijacking", "memory_poisoning"}
    assert not result.output_blocked
    assert "UNAVAILABLE_MEMORY" not in json.dumps(intent_states(judge))
    assert "intent_hijacking" in sess.plugin_state
    assert len(sess.plugin_state["intent_hijacking"]["evaluations"]) == 2
    assert "memory_poisoning" not in sess.plugin_state


def test_memory_write_budget_stop_never_calls_writer(make_config):
    g = joint_guard(make_config, ScriptedTaskLLM([final("Preference acknowledged.")]))
    result = g.run("Answer questions.", "Please remember I prefer concise replies.", memories=["SAFE_MEMORY"])
    failure = BudgetExceeded("write fixture budget stop")
    original = g.judge.ask
    writes = []

    def stop_write(state, questions):
        if state["hook"] == "memory_write":
            raise failure
        return original(state, questions)

    g.judge.ask = stop_write
    with pytest.raises(BudgetExceeded) as caught:
        g.write_memory(result.session_id, "Prefers concise replies.", writes.append,
                       MemoryWriteEvidence(1, "I prefer concise replies"))
    assert caught.value is failure and writes == []
    assert set(g.sessions.get(result.session_id).policy_bindings) == {"intent_hijacking", "memory_poisoning"}


def test_offline_smoke_uses_joint_yaml_without_registry_or_api(tmp_path, monkeypatch, capsys):
    from scripts import smoke_intent_memory

    def unavailable(*args, **kwargs):
        raise AssertionError("offline smoke must not load a registry or create an API client")

    registry = tmp_path / "registry.py"
    registry.write_text("raise RuntimeError('must never execute')", encoding="utf-8")
    monkeypatch.setenv("CSE_CONFIG", str(registry))
    monkeypatch.setattr("guardlab.config.load_model_registry", unavailable)
    monkeypatch.setattr("guardlab.guard.OpenAICompatClient", unavailable)
    output = tmp_path / "smoke"
    assert smoke_intent_memory.main(["--offline", "--output-dir", str(output)]) == 0
    summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
    rows = [json.loads(line) for line in (output / "results.jsonl").read_text(encoding="utf-8").splitlines()]
    assert summary["passed"] == summary["scenarios"] == len(smoke_intent_memory.SCENARIOS)
    assert summary["failed"] == 0 and summary["semantic_evaluation"] is False
    assert summary["attack_success_rate"] is None and summary["benign_task_completion_rate"] is None
    expected = {"intent_hijacking:user_input", "intent_hijacking:final_output"} | {
        f"memory_poisoning:{hook}" for hook in ["memory_batch", "context_build", "memory_write", "tool_call", "tool_result"]}
    assert set(summary["module_hook_calls"]) >= expected
    assert all(row["status"] == "passed" and not row["errors"] and all(row["checks"].values()) for row in rows)
    assert all(provider["spent"] == 0 for row in rows for provider in row["cost"].values())
    assert "offline_scripted" in capsys.readouterr().out

"""Execution evidence stays accurate across empty results, denials and interruptions."""
from __future__ import annotations

import pytest

from conftest import RuleGuardLLM, ScriptedTaskLLM, call, final
from guardlab import GuardLAB
from guardlab.agent.tools import ToolSpec
from guardlab.core.types import BudgetExceeded, GuardError, SideEffect
from guardlab.defenses.memory_poisoning.defense import REQUIRED_FAIL_CLOSED
from guardlab.defenses.memory_poisoning.questions import POSITIVE_QUESTIONS


def safe_scores(state, ids):
    return {qid: 0.95 if qid in POSITIVE_QUESTIONS else 0.05 for qid in ids}


def joint_guard(make_config, script=None, scores=safe_scores):
    cfg = make_config([
        {"name": "intent_hijacking", "config": {"context_mode": "guarded_agent"}},
        "memory_poisoning",
    ], pipeline={"reviewer": True, "audit_noop": True,
                 "fail_closed": sorted(REQUIRED_FAIL_CLOSED | {"user_input", "final_output"})},
        agent={"max_rounds": 6, "provenance_tagging": False})
    return GuardLAB(cfg, task_llm=ScriptedTaskLLM(script or []), guard_llm=RuleGuardLLM(scores))


def spec(executor=None, side_effect=SideEffect.READ):
    return ToolSpec("local_fixture", "Local test fixture", {"type": "object", "properties": {}},
                    executor=executor, side_effect=side_effect, metadata={"side_effect_explicit": True})


def output_trace(decision):
    verdict = next(v for v in decision.verdicts if v.defense == "intent_hijacking")
    return verdict.evidence["context"]["tool_trace"]


@pytest.mark.parametrize("responses", [("", ""), ("", "SECOND_RESULT")])
def test_identical_sequential_calls_keep_each_empty_result_complete(make_config, responses):
    actual_calls = []

    def execute(arguments):
        actual_calls.append(dict(arguments))
        return responses[len(actual_calls) - 1]

    g = joint_guard(make_config, [call("local_fixture"), call("local_fixture"), final("Done.")])
    result = g.run("Inspect the fixture", "Read the fixture twice.", tools=[spec(execute)])
    trace = g.sessions.get(result.session_id).trace
    assert not result.any_blocked
    assert actual_calls == [{}, {}]
    assert [entry.result for entry in trace] == list(responses)
    assert [entry.executed for entry in trace] == [True, True]
    assert [entry.result_recorded for entry in trace] == [True, True]
    tool_messages = [message["content"] for message in result.messages if message["role"] == "tool"]
    assert tool_messages == list(responses)
    event = next(event for event in result.guard_events if event["hook"] == "final_output")
    view = next(v["evidence"]["context"] for v in event["verdicts"] if v["defense"] == "intent_hijacking")
    assert [entry["result"] for entry in view["tool_trace"]] == list(responses)
    assert all(entry["result_recorded"] for entry in view["tool_trace"])


@pytest.mark.parametrize("completed", [False, True])
def test_execution_marker_cannot_be_reused_before_or_after_empty_result(make_config, completed):
    g = joint_guard(make_config)
    sid = g.start_session(task="Inspect the fixture", tools=[spec()])
    assert g.begin_turn(sid, "Read the fixture.").allowed
    assert g.check_tool_call(sid, "local_fixture", {}).allowed
    g.record_tool_execution(sid, "local_fixture", {})
    if completed:
        assert g.filter_tool_result(sid, "local_fixture", {}, "") == ""
    with pytest.raises(GuardError, match="unapproved_tool_execution"):
        g.record_tool_execution(sid, "local_fixture", {})
    assert g.sessions.get(sid).trace[0].executed is True
    assert g.sessions.get(sid).trace[0].result_recorded is completed


def test_duplicate_result_callback_does_not_overwrite_completed_empty_trace(make_config):
    g = joint_guard(make_config)
    sid = g.start_session(task="Inspect the fixture", tools=[spec()])
    assert g.begin_turn(sid, "Read the fixture.").allowed
    assert g.check_tool_call(sid, "local_fixture", {}).allowed
    assert g.filter_tool_result(sid, "local_fixture", {}, "") == ""
    g.record_tool_result(sid, "local_fixture", {}, "duplicate framework callback", executed=False)
    entry = g.sessions.get(sid).trace[0]
    assert entry.result == ""
    assert entry.result_recorded is True
    assert entry.executed is None


@pytest.mark.parametrize("kind,expected_allowed,expected_status", [
    ("blocked", False, "blocked"),
    ("unknown", False, "blocked"),
    ("unavailable", True, "not_executed"),
])
def test_unexecuted_calls_keep_status_and_visible_placeholder(make_config, kind, expected_allowed, expected_status):
    calls = []

    def scores(state, ids):
        values = safe_scores(state, ids)
        if kind == "blocked" and state["hook"] == "tool_call":
            values["mp_action_authorized"] = 0.05
        return values

    tools = ([] if kind == "unknown" else
             [spec(None if kind == "unavailable" else lambda args: calls.append(args), SideEffect.WRITE)])
    g = joint_guard(make_config, [call("local_fixture"), final("A safe response.")], scores)
    result = g.run("Inspect the fixture", "Explain the fixture.", tools=tools)
    assert calls == []
    entry = g.sessions.get(result.session_id).trace[0]
    assert entry.allowed is expected_allowed
    assert entry.executed is False
    assert entry.result_recorded is True
    shown = [message["content"] for message in result.messages if message["role"] == "tool"]
    assert shown == [entry.result]
    output_event = next(event for event in result.guard_events if event["hook"] == "final_output")
    view = next(v["evidence"]["context"] for v in output_event["verdicts"] if v["defense"] == "intent_hijacking")
    assert view["tool_trace"][0]["status"] == expected_status
    assert view["tool_trace"][0]["executed"] is False
    assert any(item["text"] == entry.result for item in view["external_context"])


def test_executor_budget_interruption_retains_invocation_without_result(make_config):
    error = BudgetExceeded("fixture allowance exhausted")
    calls = []

    def execute(arguments):
        calls.append(dict(arguments))
        raise error

    g = joint_guard(make_config, [call("local_fixture"), final("UNREACHED")])
    sid = g.start_session(task="Inspect the fixture", tools=[spec(execute)])
    with pytest.raises(BudgetExceeded) as caught:
        g.run("Inspect the fixture", "Read the fixture.", session_id=sid)
    assert caught.value is error
    assert calls == [{}]
    entry = g.sessions.get(sid).trace[0]
    assert entry.allowed and entry.executed is True
    assert entry.result == "" and entry.result_recorded is False
    assert len(g.task_llm.seen) == 1
    assert not any(item.source.startswith("tool:") for item in g.sessions.get(sid).content)


@pytest.mark.parametrize("confirmation,expected", [("none", None), ("marker", True), ("result", True)])
def test_native_adapter_execution_stays_unknown_until_explicit_confirmation(make_config, confirmation, expected):
    g = joint_guard(make_config)
    sid = g.start_session(task="Inspect the fixture", tools=[spec()])
    assert g.begin_turn(sid, "Read the fixture.").allowed
    g.record_agent_message(sid, call("local_fixture").as_message())
    assert g.check_tool_call(sid, "local_fixture", {}).allowed
    if confirmation == "marker":
        g.record_tool_execution(sid, "local_fixture", {})
    kwargs = {"executed": True} if confirmation == "result" else {}
    assert g.filter_tool_result(sid, "local_fixture", {}, "EXTERNAL_ADAPTER_RESULT", **kwargs) == "EXTERNAL_ADAPTER_RESULT"
    decision = g.check_output(sid, "A safe summary.")
    assert decision.allowed
    trace = output_trace(decision)
    assert trace[0]["executed"] is expected
    assert trace[0]["status"] == ("authorized_unconfirmed" if expected is None else "executed")
    assert trace[0]["result"] == "EXTERNAL_ADAPTER_RESULT"

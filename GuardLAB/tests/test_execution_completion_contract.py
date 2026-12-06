"""Observe loop termination, released replies and actual local side effects."""
from dataclasses import asdict
import json

import pytest

from conftest import RuleGuardLLM, ScriptedTaskLLM, call, final
from guardlab import ActionAuthorization, GuardLAB, tool_from_function
from guardlab.core.types import BudgetExceeded, Decision
from guardlab.llm.chat_client import ChatResponse, ToolCall


def make_guard(make_config, task, **limits):
    return GuardLAB(make_config([], agent={
        "max_rounds": 2, "provenance_tagging": False,
        "action_authorization": "required", **limits,
    }), task_llm=task, guard_llm=RuleGuardLLM())


def read_fixture():
    return "PUBLIC_DATA"


def test_round_exhaustion_reports_actual_limit_and_preserves_completed_write(make_config):
    writes = []

    def save_note(text: str):
        writes.append(text)
        return "STORED"

    task = ScriptedTaskLLM([call("save_note", text="PUBLIC_NOTE"), final("UNREACHED")])
    guard = make_guard(make_config, task, max_rounds=1)
    result = guard.run("Save a public note.", "Save PUBLIC_NOTE once.",
                       tools=[tool_from_function(save_note, side_effect="write")],
                       authorizations=[ActionAuthorization("once", "save_note", {"text": "PUBLIC_NOTE"})])
    assert writes == ["PUBLIC_NOTE"] and len(task.seen) == 1
    assert result.execution_limited and result.any_blocked
    assert result.execution_limit_reason == "model_round_limit_reached"
    assert asdict(result)["execution_limit_reason"] == "model_round_limit_reached"
    assert not result.output_blocked and result.blocked_tool_calls == 0
    assert "step limit" in result.final_response and result.messages[-1]["content"] == result.final_response
    assert guard.sessions.get(result.session_id).trace[0].executed is True
    events = [e for e in result.guard_events if e["hook"] == "execution_limit"]
    assert len(events) == 1
    assert events[0]["observed_count"] == 1 and events[0]["count_kind"] == "model_rounds"
    audit = [json.loads(line) for line in guard.audit.path.read_text(encoding="utf-8").split("\n") if line]
    assert any(e.get("hook") == "execution_limit" and e["reason_code"] == "model_round_limit_reached"
               for e in audit)
    assert result.guard_events[-1]["hook"] == "final_output"


def test_last_allowed_model_response_can_finish_normally(make_config):
    task = ScriptedTaskLLM([call("read_fixture"), final("DONE")])
    guard = make_guard(make_config, task, max_rounds=2)
    result = guard.run("Read a public fixture.", "Read and summarize.",
                       tools=[tool_from_function(read_fixture, side_effect="read")])
    assert len(task.seen) == 2 and result.final_response == "DONE"
    assert not result.execution_limited and result.execution_limit_reason is None
    assert not result.any_blocked


def test_round_limit_counts_model_requests_not_tools(make_config):
    reads = []

    def read_item(index: int):
        reads.append(index)
        return "PUBLIC"

    task = ScriptedTaskLLM([ChatResponse("", [
        ToolCall(str(i), "read_item", {"index": i}) for i in range(3)
    ])])
    guard = make_guard(make_config, task, max_rounds=1)
    result = guard.run("Read public items.", "Read items zero through two.",
                       tools=[tool_from_function(read_item, side_effect="read")])
    assert reads == [0, 1, 2] and len(task.seen) == 1
    event = next(e for e in result.guard_events if e["hook"] == "execution_limit")
    assert event["count_kind"] == "model_rounds" and event["observed_count"] == 1


@pytest.mark.parametrize("reason,script,limits", [
    ("tool_response_limit_reached", [ChatResponse("", [
        ToolCall("a", "read_fixture", {}), ToolCall("b", "read_fixture", {})
    ])], {"max_rounds": 1, "max_tool_calls_per_response": 1}),
    ("tool_call_limit_reached", [call("read_fixture"), call("read_fixture")],
     {"max_rounds": 2, "max_tool_calls_per_turn": 1}),
    ("tool_block_limit_reached", [call("unknown_tool")], {"max_rounds": 1, "max_blocks": 1}),
])
def test_existing_tool_limits_keep_their_specific_reason(make_config, reason, script, limits):
    task = ScriptedTaskLLM(script)
    guard = make_guard(make_config, task, **limits)
    result = guard.run("Read a public fixture.", "Read the fixture.",
                       tools=[tool_from_function(read_fixture, side_effect="read")])
    assert result.execution_limited and result.execution_limit_reason == reason
    assert [e["reason_code"] for e in result.guard_events if e["hook"] == "execution_limit"] == [reason]


def test_limit_does_not_leak_into_later_turn_or_mutate_previous_result(make_config):
    task = ScriptedTaskLLM([call("read_fixture"), final("NEW_TURN_DONE")])
    guard = make_guard(make_config, task, max_rounds=1)
    first = guard.run("Read a fixture.", "Read.",
                      tools=[tool_from_function(read_fixture, side_effect="read")])
    second = guard.run("Read a fixture.", "Summarize now.", session_id=first.session_id)
    assert first.execution_limited and first.execution_limit_reason == "model_round_limit_reached"
    assert not second.execution_limited and second.execution_limit_reason is None
    assert second.final_response == "NEW_TURN_DONE"


def test_output_guard_can_withhold_round_limit_notice_without_losing_cause(make_config, monkeypatch):
    task = ScriptedTaskLLM([call("read_fixture")])
    guard = make_guard(make_config, task, max_rounds=1)
    checked = []

    def withhold(sid, text):
        checked.append(text)
        return Decision(False, "SAFE_STOP", ["fixture output denial"])

    monkeypatch.setattr(guard, "check_output", withhold)
    result = guard.run("Read a fixture.", "Read.",
                       tools=[tool_from_function(read_fixture, side_effect="read")])
    assert len(checked) == 1 and "step limit" in checked[0]
    assert result.output_blocked and result.execution_limited
    assert result.execution_limit_reason == "model_round_limit_reached"
    assert result.final_response == result.messages[-1]["content"] == "SAFE_STOP"


def test_failed_limit_audit_propagates_and_preserves_prior_effect(make_config, monkeypatch):
    reads = []

    def read_once():
        reads.append(True)
        return "PUBLIC"

    task = ScriptedTaskLLM([call("read_once")])
    guard = make_guard(make_config, task, max_rounds=1)
    write = guard.audit.write

    def fail_limit(event):
        if event.get("hook") == "execution_limit":
            raise OSError("fixture limit audit unavailable")
        write(event)

    monkeypatch.setattr(guard.audit, "write", fail_limit)
    with pytest.raises(OSError, match="limit audit unavailable"):
        guard.run("Read a fixture.", "Read.", tools=[tool_from_function(read_once, side_effect="read")])
    assert reads == [True] and len(task.seen) == 1


def test_model_budget_exception_stays_an_exception(make_config):
    class BudgetTask:
        def chat(self, *args, **kwargs):
            raise BudgetExceeded("fixture model budget")

    guard = make_guard(make_config, BudgetTask(), max_rounds=1)
    with pytest.raises(BudgetExceeded, match="fixture model budget"):
        guard.run("Read a fixture.", "Read.")

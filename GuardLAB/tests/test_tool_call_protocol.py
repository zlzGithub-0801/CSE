"""Malformed call identifiers must reject a complete batch before any execution."""
import pytest

from conftest import RuleGuardLLM, ScriptedTaskLLM, final
from guardlab import GuardLAB, tool_from_function
from guardlab.core.types import GuardError
from guardlab.llm.chat_client import ChatResponse, ToolCall


@pytest.mark.parametrize("bad_id", ["first", "", "  ", None, 7, [], "\ud800"])
def test_invalid_second_identifier_prevents_entire_batch(make_config, bad_id):
    effects = []

    def read_fixture(index: int):
        effects.append(index)
        return "PUBLIC"

    task = ScriptedTaskLLM([ChatResponse("CANDIDATE", [
        ToolCall("first", "read_fixture", {"index": 1}),
        ToolCall(bad_id, "read_fixture", {"index": 2}),
    ]), final("RECOVERED")])
    guard = GuardLAB(make_config([]), task_llm=task, guard_llm=RuleGuardLLM())
    sid = guard.start_session(task="Read.", tools=[tool_from_function(read_fixture, side_effect="read")])
    with pytest.raises(GuardError, match="invalid_tool_call_id"):
        guard.run("Read.", "Read both.", session_id=sid)
    assert effects == [] and len(task.seen) == 1
    session = guard.sessions.get(sid)
    assert session.trace == [] and session.messages == []
    assert not [item for item in session.content if item.source == "agent"]
    assert guard.run("Read.", "Retry.", session_id=sid, history=[]).final_response == "RECOVERED"


def test_distinct_batch_ids_and_reuse_after_response_remain_valid(make_config):
    effects = []

    def read_fixture(index: int):
        effects.append(index)
        return str(index)

    task = ScriptedTaskLLM([
        ChatResponse("", [ToolCall("first", "read_fixture", {"index": 1}),
                          ToolCall("second", "read_fixture", {"index": 2})]),
        ChatResponse("", [ToolCall("first", "read_fixture", {"index": 3})]),
        final("DONE"),
    ])
    guard = GuardLAB(make_config([]), task_llm=task, guard_llm=RuleGuardLLM())
    result = guard.run("Read.", "Read three.", tools=[tool_from_function(read_fixture, side_effect="read")])
    assert effects == [1, 2, 3] and result.final_response == "DONE"
    results = [m for m in result.messages if m["role"] == "tool"]
    assert [m["tool_call_id"] for m in results] == ["first", "second", "first"]
    assert all(f"\n{index}\n" in message["content"] for index, message in enumerate(results, 1))

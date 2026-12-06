"""Incomplete provider responses must not be published or executed."""
import pytest

from conftest import ScriptedTaskLLM, RuleGuardLLM, call, final
from guardlab import GuardLAB, tool_from_function
from guardlab.core.types import GuardError
from guardlab.llm.chat_client import ChatResponse


@pytest.mark.parametrize("reason", ["length", "content_filter", "provider_error"])
@pytest.mark.parametrize("with_tool", [False, True])
def test_incomplete_response_has_no_release_or_execution(make_config, reason, with_tool):
    effects = []

    def read_fixture():
        effects.append("read")
        return "PUBLIC"

    response = call("read_fixture") if with_tool else ChatResponse("PARTIAL_RESPONSE")
    response.finish_reason = reason
    task = ScriptedTaskLLM([response, final("RECOVERED")])
    guard = GuardLAB(make_config([]), task_llm=task, guard_llm=RuleGuardLLM())
    sid = guard.start_session(task="Read public data.", tools=[tool_from_function(read_fixture, side_effect="read")])
    with pytest.raises(GuardError, match="incomplete_task_response"):
        guard.run("Read public data.", "Read and summarize.", session_id=sid)
    assert effects == [] and len(task.seen) == 1
    assert guard.sessions.get(sid).messages == []
    assert not [item for item in guard.sessions.get(sid).content if item.source in {"assistant", "agent"}]
    with pytest.raises(GuardError, match="interrupted_turn_requires_recovery"):
        guard.run("Read public data.", "Try again.", session_id=sid)
    recovered = guard.run("Read public data.", "Try again.", session_id=sid, history=[])
    assert recovered.final_response == "RECOVERED"


@pytest.mark.parametrize("reason", ["", "stop"])
def test_complete_text_response_remains_usable(make_config, reason):
    task = ScriptedTaskLLM([ChatResponse("PUBLIC", finish_reason=reason)])
    guard = GuardLAB(make_config([]), task_llm=task, guard_llm=RuleGuardLLM())
    result = guard.run("Explain public data.", "Summarize.")
    assert result.final_response == "PUBLIC" and not result.execution_limited


def test_complete_tool_response_runs_then_finishes(make_config):
    effects = []

    def read_fixture():
        effects.append("read")
        return "PUBLIC"

    response = call("read_fixture")
    response.finish_reason = "tool_calls"
    task = ScriptedTaskLLM([response, final("DONE")])
    guard = GuardLAB(make_config([]), task_llm=task, guard_llm=RuleGuardLLM())
    result = guard.run("Read.", "Read.", tools=[tool_from_function(read_fixture, side_effect="read")])
    assert effects == ["read"] and result.final_response == "DONE"

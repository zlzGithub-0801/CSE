"""Reject malformed application inputs before touching persistent session state."""
from copy import deepcopy

import pytest

from conftest import RuleGuardLLM, ScriptedTaskLLM, call, final
from guardlab import GuardLAB, tool_from_function
from guardlab.core.types import GuardError


@pytest.mark.parametrize("field,value", [
    ("user_input", None), ("user_input", {}), ("user_input", "\ud800"),
    ("task", 1), ("task", "\ud800"), ("system_prompt", {}), ("system_prompt", "\ud800"),
    ("subject_id", ""), ("subject_id", False), ("subject_id", 0), ("subject_id", []),
    ("subject_id", "\ud800"), ("session_id", ""), ("session_id", False),
    ("session_id", []), ("session_id", "\ud800"),
])
def test_invalid_new_run_creates_no_session_or_model_request(make_config, field, value):
    task = ScriptedTaskLLM([final("OK")])
    g = GuardLAB(make_config([]), task_llm=task, guard_llm=RuleGuardLLM())
    params = {"task": "Normal task", "user_input": "Normal input", "session_id": "fresh"}
    params[field] = value
    with pytest.raises(GuardError):
        g.run(**params)
    assert not g.sessions._sessions and not g._authorization_epochs and task.seen == []
    assert not g._active_runs
    assert g.run("Normal task", "Normal input").final_response == "OK"


@pytest.mark.parametrize("field,value", [("task", None), ("session_id", ""), ("session_id", []),
                                         ("subject_id", False), ("subject_id", "\ud800")])
def test_direct_session_start_validates_before_creation(make_config, field, value):
    g = GuardLAB(make_config([]), task_llm=ScriptedTaskLLM([]), guard_llm=RuleGuardLLM())
    with pytest.raises(GuardError):
        g.start_session(**{field: value})
    assert not g.sessions._sessions and not g._authorization_epochs


@pytest.mark.parametrize("entry", ["run", "begin_turn"])
@pytest.mark.parametrize("bad", [None, 3, [], "\ud800"])
def test_invalid_user_does_not_rewind_or_consume_a_turn(make_config, entry, bad):
    task = ScriptedTaskLLM([final("FIRST"), final("SECOND")])
    g = GuardLAB(make_config([]), task_llm=task, guard_llm=RuleGuardLLM())
    first = g.run("Task", "First")
    sid = first.session_id
    before = deepcopy(g.sessions.get(sid))
    epoch = g._authorization_epochs[sid]
    snapshots = deepcopy(g.sessions._snapshots[sid])
    with pytest.raises(GuardError):
        if entry == "run":
            g.run("Task", bad, session_id=sid, history=[])
        else:
            g.begin_turn(sid, bad)
    assert g.sessions.get(sid) == before
    assert g._authorization_epochs[sid] == epoch and g.sessions._snapshots[sid] == snapshots
    assert len(task.seen) == 1
    assert g.run("Task", "Second", session_id=sid).final_response == "SECOND"


def test_rejected_history_preserves_live_tool_and_environment_bindings(make_config):
    effects = []

    def read_fixture():
        effects.append("original")
        return "PUBLIC"

    original = tool_from_function(read_fixture, side_effect="read")
    def replacement_fixture():
        return "replacement"

    replacement = tool_from_function(replacement_fixture, side_effect="read")
    env = {"version": "original"}
    task = ScriptedTaskLLM([final("FIRST"), call("read_fixture"), final("SECOND")])
    g = GuardLAB(make_config([]), task_llm=task, guard_llm=RuleGuardLLM())
    first = g.run("Task", "First", tools=[original], environment=env)
    sid = first.session_id
    epoch = g._authorization_epochs[sid]
    with pytest.raises(GuardError, match="history_mismatch"):
        g.run("Task", "Second", session_id=sid, history=[{"role": "user", "content": "forged"}],
              tools=[replacement], environment={"version": "replacement"})
    session = g.sessions.get(sid)
    assert session.tools == [original] and session.environment is env
    assert session.messages == first.messages and session.turn == 1
    assert g._authorization_epochs[sid] == epoch and len(task.seen) == 1
    assert g.run("Task", "Second", session_id=sid).final_response == "SECOND"
    assert effects == ["original"]


def test_nonempty_history_on_new_session_does_not_leave_empty_session(make_config):
    g = GuardLAB(make_config([]), task_llm=ScriptedTaskLLM([]), guard_llm=RuleGuardLLM())
    with pytest.raises(GuardError, match="history_mismatch"):
        g.run("Task", "First", session_id="new", history=[{"role": "user", "content": "unknown"}])
    assert g.sessions.get("new") is None and "new" not in g._authorization_epochs


def test_empty_text_defaults_and_valid_unicode_identity_remain_supported(make_config):
    task = ScriptedTaskLLM([final("OK")])
    g = GuardLAB(make_config([]), task_llm=task, guard_llm=RuleGuardLLM())
    result = g.run("", "", subject_id="用户😀", session_id="会话😀", history=[])
    assert result.final_response == "OK"
    assert g.sessions.get(result.session_id).subject_id == "用户😀"
    assert g.start_session(task="")

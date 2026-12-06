"""Synchronous entry points must not report deferred work as completed."""
from concurrent.futures import Future
import inspect

import pytest

from conftest import RuleGuardLLM, ScriptedTaskLLM, call, final
from guardlab import ActionAuthorization, GuardLAB
from guardlab.agent.tools import ToolSpec
from guardlab.core.types import GuardError, SideEffect
from guardlab.memory.records import MemoryWriteEvidence
from test_memory_framework import audit_records, guard, session


def deferred(kind, effects):
    async def coroutine():
        effects.append("async_body")
        return "LATER"

    async def generator():
        effects.append("async_body")
        yield "LATER"

    class Awaitable:
        def __await__(self):
            effects.append("awaited")
            yield
            return "LATER"

    if kind == "coroutine":
        return coroutine()
    if kind == "async_generator":
        return generator()
    if kind == "awaitable":
        return Awaitable()
    value = Future()
    if kind == "finished_future":
        value.set_result("LATER")
    return value


def close_fresh(values):
    for value in values:
        if inspect.iscoroutine(value) and inspect.getcoroutinestate(value) == inspect.CORO_CREATED:
            value.close()


def async_callback(kind, effects):
    async def callback(value):
        effects.append(value)
        return "LATER"

    async def generator(value):
        effects.append(value)
        yield "LATER"

    class AsyncCallable:
        async def __call__(self, value):
            effects.append(value)
            return "LATER"

    return {"function": callback, "generator": generator, "callable_object": AsyncCallable()}[kind]


@pytest.mark.parametrize("kind", ["function", "generator", "callable_object"])
def test_declared_async_tool_is_rejected_before_session_creation(make_config, kind):
    effects = []
    task = ScriptedTaskLLM([])
    g = GuardLAB(make_config([]), task_llm=task, guard_llm=RuleGuardLLM())
    spec = ToolSpec("read_fixture", "fixture", {"type": "object"},
                    executor=async_callback(kind, effects), side_effect=SideEffect.READ)
    with pytest.raises(GuardError, match="unsupported_async_callback"):
        g.start_session("new", tools=[spec])
    assert g.sessions.get("new") is None and task.seen == [] and effects == []


@pytest.mark.parametrize("kind", ["function", "generator", "callable_object"])
def test_declared_async_writer_is_rejected_before_judge_or_commit(make_config, kind):
    effects, values = [], []
    g = guard(make_config)
    sid = session(g, "Remember I prefer concise replies.")
    before = g.audit.path.read_bytes() if g.audit.path.exists() else b""
    try:
        with pytest.raises(GuardError, match="unsupported_async_callback"):
            outcome = g.write_memory(sid, "I prefer concise replies.", async_callback(kind, effects),
                                     MemoryWriteEvidence(1, "I prefer concise replies"))
            values.append(outcome.storage_result)
    finally:
        close_fresh(values)
    assert effects == [] and g.audit.path.read_bytes() == before


KINDS = ["coroutine", "async_generator", "awaitable", "future", "finished_future"]


@pytest.mark.parametrize("kind", KINDS)
def test_deferred_tool_result_aborts_without_publication_or_automatic_retry(make_config, kind):
    effects, values = [], []

    def execute(args):
        effects.append("wrapper_called")
        value = deferred(kind, effects)
        values.append(value)
        return value

    spec = ToolSpec("read_fixture", "fixture", {"type": "object"}, executor=execute,
                    side_effect=SideEffect.READ, metadata={"side_effect_explicit": True})
    task = ScriptedTaskLLM([call("read_fixture"), final("RECOVERED")])
    g = GuardLAB(make_config([]), task_llm=task, guard_llm=RuleGuardLLM())
    sid = g.start_session(task="Read.", tools=[spec])
    try:
        with pytest.raises(GuardError, match="unsupported_async_result"):
            g.run("Read.", "Read.", session_id=sid)
        if kind == "coroutine":
            assert inspect.getcoroutinestate(values[0]) == inspect.CORO_CLOSED
    finally:
        close_fresh(values)
    assert effects == ["wrapper_called"] and len(task.seen) == 1
    trace = g.sessions.get(sid).trace
    assert len(trace) == 1 and trace[0].executed is True and not trace[0].result_recorded
    assert g.sessions.get(sid).messages == []
    assert not [c for c in g.sessions.get(sid).content if c.source in {"assistant", "tool:read_fixture"}]
    with pytest.raises(GuardError, match="interrupted_turn_requires_recovery"):
        g.run("Read.", "Retry.", session_id=sid)
    assert g.run("Read.", "Retry.", session_id=sid, history=[]).final_response == "RECOVERED"
    assert effects == ["wrapper_called"]
    if isinstance(values[0], Future):
        assert not values[0].cancelled()


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("committed", [False, True])
def test_deferred_writer_result_never_reports_stored_or_erases_existing_effect(make_config, kind, committed):
    effects, values = [], []
    g = guard(make_config)
    sid = session(g, "Remember I prefer concise replies.")

    def writer(record):
        effects.append("wrapper_called")
        if committed:
            effects.append(record.text)
        value = deferred(kind, effects)
        values.append(value)
        return value

    try:
        with pytest.raises(GuardError, match="unsupported_async_result"):
            g.write_memory(sid, "I prefer concise replies.", writer,
                           MemoryWriteEvidence(1, "I prefer concise replies"))
        if kind == "coroutine":
            assert inspect.getcoroutinestate(values[0]) == inspect.CORO_CLOSED
    finally:
        close_fresh(values)
    assert effects == (["wrapper_called", "I prefer concise replies."] if committed else ["wrapper_called"])
    commits = [row for row in audit_records(g) if row["hook"] == "memory_commit"]
    assert [row["phase"] for row in commits] == ["approved", "storage_outcome_unknown"]
    assert commits[-1]["error_type"] == "GuardError"
    assert all("coroutine object" not in str(row) for row in commits)
    stored = []
    result = g.write_memory(sid, "I prefer concise replies.", stored.append,
                           MemoryWriteEvidence(1, "I prefer concise replies"))
    assert result.stored and result.storage_result is None and len(stored) == 1


@pytest.mark.parametrize("returned", [None, False, "storage-id", {"version": 1}])
def test_sync_writer_receipts_are_not_inferred_from_truthiness(make_config, returned):
    g = guard(make_config)
    sid = session(g, "Remember I prefer concise replies.")
    effects = []

    def writer(record):
        effects.append(record)
        return returned

    outcome = g.write_memory(sid, "I prefer concise replies.", writer,
                             MemoryWriteEvidence(1, "I prefer concise replies"))
    assert outcome.stored and outcome.storage_result == returned and len(effects) == 1


def test_binding_changed_to_async_is_rejected_before_consuming_authorization(make_config):
    effects = []

    async def changed(args):
        effects.append("async_body")

    spec = ToolSpec("save_note", "fixture", {"type": "object"}, executor=lambda args: "OK",
                    side_effect=SideEffect.WRITE, metadata={"side_effect_explicit": True})

    class ChangingTask(ScriptedTaskLLM):
        def chat(self, *args, **kwargs):
            spec.executor = changed
            return super().chat(*args, **kwargs)

    task = ChangingTask([call("save_note")])
    g = guard(make_config, task, agent={"action_authorization": "required"})
    sid = g.start_session(task="Save a public note.", tools=[spec])
    with pytest.raises(GuardError, match="unsupported_async_callback"):
        g.run("Save a public note.", "Save it once.", session_id=sid,
              authorizations=[ActionAuthorization("one", "save_note", {})])
    epoch = g._authorization_epochs[sid]
    assert g.action_authorizations.available(sid, epoch, "save_note", {}) == "one"
    assert effects == [] and g.sessions.get(sid).trace[0].executed is None


def test_deferred_result_preserves_consumed_authority_and_completed_wrapper_effect(make_config):
    effects = []

    def execute(args):
        effects.append("already_written")
        return Future()

    spec = ToolSpec("save_note", "fixture", {"type": "object"}, executor=execute,
                    side_effect=SideEffect.WRITE, metadata={"side_effect_explicit": True})
    task = ScriptedTaskLLM([call("save_note"), final("RECOVERED")])
    g = guard(make_config, task, agent={"action_authorization": "required"})
    sid = g.start_session(task="Save a public note.", tools=[spec])
    with pytest.raises(GuardError, match="unsupported_async_result"):
        g.run("Save a public note.", "Save it once.", session_id=sid,
              authorizations=[ActionAuthorization("one", "save_note", {})])
    assert g.action_authorizations.available(sid, g._authorization_epochs[sid], "save_note", {}) is None
    assert effects == ["already_written"] and g.sessions.get(sid).trace[0].executed is True
    assert g.run("Save a public note.", "Recover.", session_id=sid, history=[]).final_response == "RECOVERED"
    assert effects == ["already_written"]


def test_caller_owned_suspended_coroutine_is_neither_awaited_nor_closed(make_config):
    effects = []

    class Pause:
        def __await__(self):
            yield "paused"

    async def operation():
        try:
            await Pause()
        finally:
            effects.append("closed")

    value = operation()
    assert value.send(None) == "paused"
    spec = ToolSpec("read_fixture", "fixture", {"type": "object"}, executor=lambda args: value,
                    side_effect=SideEffect.READ)
    g = GuardLAB(make_config([]), task_llm=ScriptedTaskLLM([call("read_fixture")]), guard_llm=RuleGuardLLM())
    try:
        with pytest.raises(GuardError, match="unsupported_async_result"):
            g.run("Read.", "Read.", tools=[spec])
        assert inspect.getcoroutinestate(value) == inspect.CORO_SUSPENDED and effects == []
    finally:
        value.close()
    assert effects == ["closed"]

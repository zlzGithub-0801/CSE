"""Generator functions defer their bodies just like coroutine callbacks."""
import inspect

import pytest

from conftest import RuleGuardLLM, ScriptedTaskLLM, call
from guardlab import GuardLAB
from guardlab.agent.tools import ToolSpec, tool_from_function, tools_from_openai
from guardlab.core.types import GuardError, SideEffect
from guardlab.memory.records import MemoryWriteEvidence
from test_memory_framework import audit_records, guard, session


@pytest.mark.parametrize("entry", ["function_factory", "dispatcher_factory", "registry", "writer"])
def test_generator_declaration_is_rejected_before_calling_it(make_config, entry):
    effects = []

    def deferred(value=None, other=None):
        effects.append("body_executed")
        yield "LATER"

    g = guard(make_config)
    sid = session(g, "Remember I prefer concise replies.")
    with pytest.raises(GuardError, match="unsupported_generator_callback"):
        if entry == "function_factory":
            tool_from_function(deferred)
        elif entry == "dispatcher_factory":
            tools_from_openai([{"name": "read_fixture"}], deferred)
        elif entry == "registry":
            g.start_session("new", tools=[ToolSpec("read_fixture", "fixture", {}, executor=deferred)])
        else:
            g.write_memory(sid, "I prefer concise replies.", deferred,
                           MemoryWriteEvidence(1, "I prefer concise replies"))
    assert effects == [] and g.sessions.get("new") is None
    assert not [r for r in audit_records(g) if r["hook"] == "memory_commit"]


@pytest.mark.parametrize("entry", ["tool", "writer"])
@pytest.mark.parametrize("started", [False, True])
def test_generator_return_never_becomes_completed_result(make_config, entry, started):
    effects = []

    def generate():
        try:
            effects.append("body_entered")
            yield "LATER"
        finally:
            effects.append("body_closed")

    value = generate()
    if started:
        assert next(value) == "LATER"
    before = list(effects)

    def wrapper(data):
        effects.append("wrapper_called")
        return value

    try:
        if entry == "tool":
            task = ScriptedTaskLLM([call("read_fixture")])
            g = GuardLAB(make_config([]), task_llm=task, guard_llm=RuleGuardLLM())
            spec = ToolSpec("read_fixture", "fixture", {}, executor=wrapper, side_effect=SideEffect.READ)
            with pytest.raises(GuardError, match="unsupported_generator_result"):
                g.run("Read.", "Read.", tools=[spec])
            assert len(task.seen) == 1
        else:
            g = guard(make_config)
            sid = session(g, "Remember I prefer concise replies.")
            with pytest.raises(GuardError, match="unsupported_generator_result"):
                g.write_memory(sid, "I prefer concise replies.", wrapper,
                               MemoryWriteEvidence(1, "I prefer concise replies"))
            assert [r["phase"] for r in audit_records(g) if r["hook"] == "memory_commit"] == [
                "approved", "storage_outcome_unknown"]
        assert effects == before + ["wrapper_called"]
        assert inspect.getgeneratorstate(value) == (inspect.GEN_SUSPENDED if started else inspect.GEN_CLOSED)
    finally:
        value.close()


def test_materialized_data_and_plain_iterator_receipts_remain_usable(make_config):
    g = guard(make_config)
    sid = session(g, "Remember I prefer concise replies.")
    effects = []
    receipt = iter(["stored-id"])

    def writer(record):
        effects.append(record)
        return receipt

    result = g.write_memory(sid, "I prefer concise replies.", writer,
                            MemoryWriteEvidence(1, "I prefer concise replies"))
    assert result.stored and result.storage_result is receipt and len(effects) == 1

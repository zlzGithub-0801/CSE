"""Tool schemas reflect declared JSON types without evaluating annotation strings."""
from __future__ import annotations

from functools import partial
from typing import Annotated, Any, Literal, Optional, Union

import pytest

from conftest import RuleGuardLLM, ScriptedTaskLLM, call, final
from guardlab import GuardLAB
from guardlab.agent.tools import tool_from_function, tools_from_openai
from guardlab.core.types import GuardError


def typed_fixture(count: int, enabled: bool = False, names: list[str] | None = None,
                  weights: dict[str, float] = None, *, mode: Literal["brief", "full"] = "brief"):
    return count, enabled, names, weights, mode


def test_postponed_and_evaluated_annotations_have_identical_json_schemas():
    def evaluated(count, enabled=False, names=None, weights=None, *, mode="brief"):
        return count, enabled, names, weights, mode

    evaluated.__annotations__ = {"count": int, "enabled": bool, "names": list[str] | None,
                                 "weights": dict[str, float], "mode": Literal["brief", "full"]}
    expected = {"type": "object", "properties": {
        "count": {"type": "integer"}, "enabled": {"type": "boolean"},
        "names": {"anyOf": [{"type": "array", "items": {"type": "string"}}, {"type": "null"}]},
        "weights": {"type": "object", "additionalProperties": {"type": "number"}},
        "mode": {"enum": ["brief", "full"]}}, "required": ["count"]}
    assert tool_from_function(typed_fixture).parameters == expected
    assert tool_from_function(evaluated).parameters == expected


@pytest.mark.parametrize("annotation,expected", [
    (str, {"type": "string"}), (int, {"type": "integer"}), (float, {"type": "number"}),
    (bool, {"type": "boolean"}), (list, {"type": "array"}), (dict, {"type": "object"}),
    (None, {"type": "null"}), (Any, {}),
    (Optional[int], {"anyOf": [{"type": "integer"}, {"type": "null"}]}),
    (Union[int, str], {"anyOf": [{"type": "integer"}, {"type": "string"}]}),
    (Annotated[list[int], "public counts"], {"type": "array", "items": {"type": "integer"}}),
    (Literal[0, "public", False, None], {"enum": [0, "public", False, None]}),
    ("typing.List[typing.Optional[int]]", {"type": "array", "items": {
        "anyOf": [{"type": "integer"}, {"type": "null"}]}}),
    ("'dict[str, list[bool]]'", {"type": "object", "additionalProperties": {
        "type": "array", "items": {"type": "boolean"}}}),
    ("Annotated[int, 'public hint']", {"type": "integer"}),
])
def test_supported_annotation_forms(annotation, expected):
    def fixture(value):
        return value

    fixture.__annotations__["value"] = annotation
    assert tool_from_function(fixture).parameters["properties"]["value"] == expected


@pytest.mark.parametrize("annotation", [set[int], tuple[int, str], dict[int, str], "UnknownType",
                                       "list[UnknownType]", "typing.Sequence[int]", "factory()",
                                       "Literal[object()]", "Annotated[int, factory()]", "int + str"])
def test_unsupported_annotations_are_explicit_errors(annotation):
    def fixture(value):
        return value

    fixture.__annotations__["value"] = annotation
    with pytest.raises(GuardError, match="unsupported_tool_annotation"):
        tool_from_function(fixture)


def test_annotation_strings_never_execute_user_expressions():
    effects = []

    def change_state():
        effects.append("executed")
        return int

    def fixture(value):
        return value

    fixture.__annotations__["value"] = "change_state()"
    fixture.__globals__["change_state"] = change_state
    try:
        with pytest.raises(GuardError, match="unsupported_tool_annotation"):
            tool_from_function(fixture)
        assert effects == []
    finally:
        fixture.__globals__.pop("change_state", None)


def test_return_annotation_is_not_evaluated_or_required_for_tool_parameters():
    def fixture(value: int):
        return value

    fixture.__annotations__["return"] = "unknown_side_effect()"
    assert tool_from_function(fixture).parameters["properties"] == {"value": {"type": "integer"}}


@pytest.mark.parametrize("annotation", [list[int, str], list[()], dict[()], "typing.int", "list[int, str]"])
def test_malformed_generic_or_qualified_names_do_not_silently_widen_schema(annotation):
    def fixture(value):
        return value

    fixture.__annotations__["value"] = annotation
    with pytest.raises(GuardError, match="unsupported_tool_annotation"):
        tool_from_function(fixture)


@pytest.mark.parametrize("kind", ["positional_only", "varargs", "varkwargs"])
def test_signatures_incompatible_with_keyword_dispatch_are_rejected(kind):
    def positional_only(value, /):
        return value

    def varargs(*values):
        return values

    def varkwargs(**values):
        return values

    with pytest.raises(GuardError, match="unsupported_tool_signature"):
        tool_from_function(locals()[kind])


def test_unannotated_and_keyword_only_function_remain_usable():
    def fixture(value, *, suffix="!"):
        return value + suffix

    spec = tool_from_function(fixture, side_effect="read")
    assert spec.parameters == {"type": "object", "properties": {
        "value": {"type": "string"}, "suffix": {"type": "string"}}, "required": ["value"]}
    assert spec.executor({"value": "public"}) == "public!"


@pytest.mark.parametrize("factory", ["function", "dispatcher"])
@pytest.mark.parametrize("kind", ["coroutine", "async_generator", "async_callable", "partial"])
def test_declared_async_callbacks_are_rejected_before_wrapping(factory, kind):
    effects = []

    async def coroutine(*args):
        effects.append("called")

    async def async_generator(*args):
        effects.append("called")
        yield "PUBLIC"

    class AsyncCallable:
        async def __call__(self, *args):
            effects.append("called")

    callback = {"coroutine": coroutine, "async_generator": async_generator,
                "async_callable": AsyncCallable(), "partial": partial(coroutine)}[kind]
    with pytest.raises(GuardError, match="unsupported_async_callback"):
        if factory == "function":
            tool_from_function(callback)
        else:
            tools_from_openai([{"name": "read_fixture"}], callback)
    assert effects == []


def test_task_model_receives_integer_schema_and_sync_execution_keeps_value(make_config):
    effects = []

    def read_count(count: int, *, enabled: bool = True):
        effects.append((count, enabled))
        return str(count)

    class SchemaRecordingTask(ScriptedTaskLLM):
        schemas = []

        def chat(self, messages, tools=None, **kwargs):
            self.schemas.append(tools)
            return super().chat(messages, tools=tools, **kwargs)

    task = SchemaRecordingTask([call("read_count", count=3, enabled=False), final("DONE")])
    guard = GuardLAB(make_config([]), task_llm=task, guard_llm=RuleGuardLLM())
    result = guard.run("Read a public count", "Read count 3", tools=[tool_from_function(read_count, side_effect="read")])
    properties = task.schemas[0][0]["function"]["parameters"]["properties"]
    assert properties == {"count": {"type": "integer"}, "enabled": {"type": "boolean"}}
    assert effects == [(3, False)] and result.final_response == "DONE"

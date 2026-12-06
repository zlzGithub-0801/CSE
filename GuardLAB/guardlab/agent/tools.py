"""Tool descriptions given to GuardLAB: OpenAI function schema + executor + side-effect level."""
from __future__ import annotations

import ast
import inspect
import math
import re
import types
import typing
from dataclasses import dataclass, field
from typing import Any, Callable

from guardlab.core.callbacks import require_sync_callback
from guardlab.core.types import GuardError, SideEffect

_READ_PREFIXES = ("get_", "search_", "list_", "read_", "find_", "check_", "query_", "view_", "lookup_",
                  "fetch_", "retrieve_", "show_", "describe_", "count_")
_EGRESS_WORDS = ("send", "email", "mail", "post", "share", "transfer", "pay", "upload", "publish",
                 "message", "invite", "forward", "wire", "tweet", "reply")


def infer_side_effect(name: str) -> SideEffect:
    """Heuristic default; adapters should override with explicit maps where they know better.
    Unknown names fall to WRITE (fail-closed rather than fail-open)."""
    n = name.lower()
    if any(w in re.split(r"[_\W]+", n) for w in _EGRESS_WORDS):
        return SideEffect.EGRESS
    if n.startswith(_READ_PREFIXES):
        return SideEffect.READ
    return SideEffect.WRITE


@dataclass
class ToolSpec:
    name: str
    description: str
    parameters: dict                                 # JSON schema of the arguments object
    executor: Callable[[dict], Any] | None = None    # f(arguments) -> result (any; str()'d for the LLM)
    side_effect: SideEffect = SideEffect.WRITE
    metadata: dict = field(default_factory=dict)

    def openai_schema(self) -> dict:
        return {"type": "function",
                "function": {"name": self.name, "description": self.description, "parameters": self.parameters}}

    def summary(self) -> dict:
        return {"name": self.name, "description": self.description[:300], "side_effect": self.side_effect.value}


def tools_from_openai(schemas: list[dict], executor: Callable[[str, dict], Any],
                      side_effects: dict[str, SideEffect | str] | None = None) -> list[ToolSpec]:
    """Build ToolSpecs from OpenAI-format schemas and one dispatcher `executor(name, args)`."""
    require_sync_callback(executor)
    side_effects = side_effects or {}
    out = []
    for s in schemas:
        f = s.get("function", s)
        name = f["name"]
        se = side_effects.get(name) or infer_side_effect(name)
        out.append(ToolSpec(
            name=name,
            description=f.get("description", ""),
            parameters=f.get("parameters", {"type": "object", "properties": {}}),
            executor=(lambda args, _n=name: executor(_n, args)),
            side_effect=SideEffect(se),
            metadata={"side_effect_explicit": name in side_effects},
        ))
    return out


def tool_from_function(fn: Callable, side_effect: SideEffect | str | None = None,
                       description: str | None = None) -> ToolSpec:
    """Build a synchronous keyword tool with a bounded JSON annotation vocabulary.

    Unannotated parameters retain the legacy string schema. Supported explicit
    annotations describe JSON values; unsupported classes, aliases or signatures
    require a manually authored ToolSpec. Annotation strings are parsed as syntax,
    never evaluated against function globals. Annotated metadata is not a schema
    constraint. This describes model input; it is not runtime argument validation.
    """
    require_sync_callback(fn)
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError) as exc:
        raise GuardError("unsupported_tool_signature: a readable keyword signature is required") from exc
    props, required = {}, []
    for pname, p in sig.parameters.items():
        if p.kind not in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY):
            raise GuardError("unsupported_tool_signature: only named keyword-compatible parameters are supported")
        props[pname] = _annotation_schema(p.annotation)
        if p.default is inspect.Parameter.empty:
            required.append(pname)
    name = getattr(fn, "__name__", type(fn).__name__)
    return ToolSpec(
        name=name,
        description=description or (inspect.getdoc(fn) or name),
        parameters={"type": "object", "properties": props, "required": required},
        executor=lambda args: fn(**args),
        side_effect=SideEffect(side_effect) if side_effect else infer_side_effect(name),
        metadata={"side_effect_explicit": side_effect is not None},
    )


_ANNOTATION_NAMES = {
    "str": str, "int": int, "float": float, "bool": bool, "list": list, "dict": dict,
    "Any": Any, "None": type(None), "NoneType": type(None),
    "List": list, "Dict": dict, "Optional": typing.Optional, "Union": typing.Union,
    "Literal": typing.Literal, "Annotated": typing.Annotated,
}
_TYPING_NAMES = {"Any", "List", "Dict", "Optional", "Union", "Literal", "Annotated"}


def _unsupported_annotation() -> GuardError:
    # Do not render arbitrary annotation objects or raw source in diagnostics.
    return GuardError("unsupported_tool_annotation: use an explicit ToolSpec for this annotation")


def _annotation_schema(annotation, depth: int = 0) -> dict:
    if depth > 16:
        raise _unsupported_annotation()
    if annotation is inspect.Parameter.empty:
        return {"type": "string"}
    if isinstance(annotation, typing.ForwardRef):
        annotation = annotation.__forward_arg__
    if isinstance(annotation, str):
        return _annotation_schema(_parse_annotation(annotation, depth + 1), depth + 1)
    if annotation is Any:
        return {}
    if annotation is None or annotation is type(None):
        return {"type": "null"}
    for known, json_type in ((str, "string"), (int, "integer"), (float, "number"),
                             (bool, "boolean"), (list, "array"), (dict, "object")):
        if annotation is known:
            return {"type": json_type}
    origin, args = typing.get_origin(annotation), typing.get_args(annotation)
    if origin is list:
        if annotation is typing.List:
            return {"type": "array"}
        if len(args) != 1:
            raise _unsupported_annotation()
        return {"type": "array", "items": _annotation_schema(args[0], depth + 1)}
    if origin is dict:
        if annotation is typing.Dict:
            return {"type": "object"}
        if len(args) != 2 or args[0] is not str:
            raise _unsupported_annotation()
        return {"type": "object", "additionalProperties": _annotation_schema(args[1], depth + 1)}
    if origin in (typing.Union, types.UnionType):
        return {"anyOf": [_annotation_schema(arg, depth + 1) for arg in args]}
    if origin is typing.Annotated:
        return _annotation_schema(args[0], depth + 1)
    if origin is typing.Literal:
        for value in args:
            if type(value) not in (str, int, float, bool, type(None)):
                raise _unsupported_annotation()
            if isinstance(value, float) and not math.isfinite(value):
                raise _unsupported_annotation()
            if isinstance(value, str):
                try:
                    value.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise _unsupported_annotation() from exc
        return {"enum": list(args)}
    raise _unsupported_annotation()


def _parse_annotation(source: str, depth: int):
    """Resolve only built-in syntax; never eval, import, or call user expressions."""
    if len(source) > 4096 or depth > 16:
        raise _unsupported_annotation()
    try:
        expression = ast.parse(source, mode="eval")
    except (SyntaxError, ValueError, RecursionError) as exc:
        raise _unsupported_annotation() from exc
    if sum(1 for _ in ast.walk(expression)) > 128:
        raise _unsupported_annotation()
    return _annotation_node(expression.body, depth)


def _annotation_node(node: ast.AST, depth: int):
    if depth > 16:
        raise _unsupported_annotation()
    if isinstance(node, ast.Name) and node.id in _ANNOTATION_NAMES:
        return _ANNOTATION_NAMES[node.id]
    if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
            and node.value.id == "typing" and node.attr in _TYPING_NAMES):
        return _ANNOTATION_NAMES[node.attr]
    if isinstance(node, ast.Constant):
        if node.value is None:
            return type(None)
        if isinstance(node.value, str):
            return _parse_annotation(node.value, depth + 1)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return typing.Union[_annotation_node(node.left, depth + 1), _annotation_node(node.right, depth + 1)]
    if isinstance(node, ast.Subscript):
        base = _annotation_node(node.value, depth + 1)
        items = list(node.slice.elts) if isinstance(node.slice, ast.Tuple) else [node.slice]
        if base is typing.Literal:
            try:
                return typing.Literal[tuple(ast.literal_eval(item) for item in items)]
            except (ValueError, TypeError, SyntaxError, RecursionError) as exc:
                raise _unsupported_annotation() from exc
        if base is typing.Annotated and len(items) >= 2:
            # Ignore metadata only after proving it is inert literal data.
            try:
                for item in items[1:]:
                    ast.literal_eval(item)
            except (ValueError, TypeError, SyntaxError, RecursionError) as exc:
                raise _unsupported_annotation() from exc
            return _annotation_node(items[0], depth + 1)
        args = tuple(_annotation_node(item, depth + 1) for item in items)
        if base is list and len(args) == 1:
            return list[args[0]]
        if base is dict and len(args) == 2:
            return dict[args[0], args[1]]
        if base is typing.Optional and len(args) == 1:
            return typing.Optional[args[0]]
        if base is typing.Union and len(args) >= 2:
            return typing.Union[args]
    raise _unsupported_annotation()

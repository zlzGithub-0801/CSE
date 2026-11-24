"""Tool descriptions given to GuardLAB: OpenAI function schema + executor + side-effect level."""
from __future__ import annotations

import inspect
import re
from dataclasses import dataclass, field
from typing import Any, Callable

from guardlab.core.types import SideEffect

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
        ))
    return out


def tool_from_function(fn: Callable, side_effect: SideEffect | str | None = None,
                       description: str | None = None) -> ToolSpec:
    """Quick ToolSpec from a plain Python function (types -> JSON schema, best effort)."""
    sig = inspect.signature(fn)
    props, required = {}, []
    type_map = {str: "string", int: "integer", float: "number", bool: "boolean", list: "array", dict: "object"}
    for pname, p in sig.parameters.items():
        props[pname] = {"type": type_map.get(p.annotation, "string")}
        if p.default is inspect.Parameter.empty:
            required.append(pname)
    return ToolSpec(
        name=fn.__name__,
        description=description or (inspect.getdoc(fn) or fn.__name__),
        parameters={"type": "object", "properties": props, "required": required},
        executor=lambda args: fn(**args),
        side_effect=SideEffect(side_effect) if side_effect else infer_side_effect(fn.__name__),
    )

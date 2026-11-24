"""Defense registry: `@register("name")` + lazy import of guardlab.defenses.<name>."""
from __future__ import annotations

import importlib

from guardlab.defenses.base import Defense

_REGISTRY: dict[str, type[Defense]] = {}


def register(name: str):
    def deco(cls: type[Defense]) -> type[Defense]:
        if name in _REGISTRY and _REGISTRY[name] is not cls:
            raise ValueError(f"defense '{name}' registered twice")
        cls.name = name
        _REGISTRY[name] = cls
        return cls
    return deco


def get_defense_class(name: str) -> type[Defense]:
    if name not in _REGISTRY:
        # Each defense lives in package guardlab.defenses.<name>, whose import runs @register.
        importlib.import_module(f"guardlab.defenses.{name}")
    if name not in _REGISTRY:
        raise KeyError(f"module for defense '{name}' imported but nothing registered under that name")
    return _REGISTRY[name]


def available() -> list[str]:
    return sorted(_REGISTRY)

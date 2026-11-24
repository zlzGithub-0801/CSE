"""Shared helpers for AgentLAB adapters."""
from __future__ import annotations

import threading
from pathlib import Path

from guardlab.config import ROOT
from guardlab.guard import GuardLAB

_GUARDS: dict[str, GuardLAB] = {}
_LOCK = threading.Lock()


def resolve_config(config: str | Path) -> Path:
    """Config name ('passthrough') -> GuardLAB/configs/passthrough.yaml; paths are used as given."""
    p = Path(config)
    return ROOT / "configs" / f"{config}.yaml" if not p.suffix else p.resolve()


def get_guard(config: str | Path, run_prefix: str = "agentlab") -> GuardLAB:
    """One GuardLAB per config file per process; sessions keep individual attacks apart."""
    path = resolve_config(config)
    key = str(path)
    with _LOCK:
        if key not in _GUARDS:
            _GUARDS[key] = GuardLAB(path, run_name=f"{run_prefix}_{path.stem}")
        return _GUARDS[key]

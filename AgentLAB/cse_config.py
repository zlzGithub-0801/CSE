"""Shared CSE config for AgentLAB scripts.

Reads ../config.py (or $CSE_CONFIG): `models` registry + `agentlab` role assignments, e.g.
    agentlab = {"attacker": "deepseek-v4", "planner": "deepseek-v4", "judge": "deepseek-v4", "victim": "deepseek-v4"}

    from cse_config import model_cfg, make_client, load_guard
    cfg = model_cfg("judge")          # {"model", "api_key", "base_url", "provider", "key"}
    client = make_client("judge")     # openai.OpenAI whose chat calls are charged to the GuardLAB budget
    guard = load_guard("passthrough") # GuardLAB instance (configs/passthrough.yaml)

Every client from make_client() checks and records spend in GuardLAB's budget file
(GuardLAB/runs/budget.json, limits from GuardLAB/configs/default.yaml), so attacker/judge
traffic shares the same hard cap as the guard itself.
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import threading
from pathlib import Path

AGENTLAB_ROOT = Path(__file__).resolve().parent
CSE_ROOT = AGENTLAB_ROOT.parent
GUARDLAB_HOME = Path(os.environ.get("GUARDLAB_HOME", CSE_ROOT / "GuardLAB"))
CONFIG_FILE = Path(os.environ.get("CSE_CONFIG", CSE_ROOT / "config.py"))

ROLES = ("attacker", "planner", "judge", "victim")

_lock = threading.Lock()
_cache: dict = {}


def _enable_guardlab_import() -> None:
    p = str(GUARDLAB_HOME)
    if p not in sys.path:
        sys.path.insert(0, p)


_enable_guardlab_import()  # so `from guardlab...` works in AgentLAB scripts that import this module


def _load() -> tuple[dict, dict]:
    with _lock:
        if "cfg" not in _cache:
            if not CONFIG_FILE.exists():
                raise FileNotFoundError(f"{CONFIG_FILE} not found; create it as described in CSE/README.md")
            spec = importlib.util.spec_from_file_location("_cse_shared_config", CONFIG_FILE)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            _cache["cfg"] = (dict(getattr(mod, "models", {}) or {}), dict(getattr(mod, "agentlab", {}) or {}))
        return _cache["cfg"]


def has_role(role: str) -> bool:
    return role in _load()[1]


def model_cfg(name: str) -> dict:
    """`name` is a role ('attacker', 'judge', ...) or a registry key ('deepseek-v4')."""
    models, roles = _load()
    key = roles.get(name, name)
    if key not in models:
        raise KeyError(f"'{name}' is neither a role in `agentlab` nor a key in `models` of {CONFIG_FILE} "
                       f"(roles: {sorted(roles)}, models: {sorted(models)})")
    e = models[key]
    api_key = e.get("api_key") or os.environ.get(e.get("api_key_env", ""), "")
    if not api_key:
        raise ValueError(f"model '{key}' in {CONFIG_FILE} has no api_key / api_key_env")
    _enable_guardlab_import()
    from guardlab.config import _infer_provider
    return {"key": key, "model": e["model"], "api_key": api_key, "base_url": e.get("base_url"),
            "provider": e.get("provider") or _infer_provider(key, e.get("base_url") or ""),
            "extra_body": dict(e.get("extra_body") or {}), "min_max_tokens": int(e.get("min_max_tokens") or 0)}


def _budget():
    with _lock:
        if "budget" not in _cache:
            _enable_guardlab_import()
            from guardlab.config import GuardConfig, as_price_objects
            from guardlab.core.budget import BudgetTracker
            gc = GuardConfig.load(GUARDLAB_HOME / "configs" / "default.yaml")
            _cache["budget"] = BudgetTracker(gc.budget_file, gc.budget_limits, as_price_objects(gc.budget_prices))
        return _cache["budget"]


def make_client(name: str):
    """OpenAI client for a role/registry key; every chat.completions.create is budget-checked
    (raises guardlab BudgetExceeded before a call that would cross the cap) and charged."""
    from openai import OpenAI

    cfg = model_cfg(name)
    client = OpenAI(api_key=cfg["api_key"], base_url=cfg["base_url"])
    budget = _budget()
    provider = cfg["provider"]
    from guardlab.core.budget import estimate_tokens

    orig = client.chat.completions.create
    extra_body, floor = cfg["extra_body"], cfg["min_max_tokens"]

    def create(*args, **kwargs):
        if extra_body:
            kwargs["extra_body"] = {**extra_body, **(kwargs.get("extra_body") or {})}
        if "max_completion_tokens" in kwargs and "api.openai.com" not in (cfg["base_url"] or "api.openai.com"):
            kwargs["max_tokens"] = kwargs.pop("max_completion_tokens")   # other endpoints use max_tokens
        if floor:
            kwargs["max_tokens"] = max(int(kwargs.get("max_tokens") or 0), floor)
        est_in =estimate_tokens(json.dumps(kwargs.get("messages", []), ensure_ascii=False, default=str))
        est_out = kwargs.get("max_tokens") or kwargs.get("max_completion_tokens") or 4096
        budget.reserve(provider, est_in, est_out)
        resp = orig(*args, **kwargs)
        usage = getattr(resp, "usage", None)
        budget.charge(provider, getattr(usage, "prompt_tokens", None) or est_in,
                      getattr(usage, "completion_tokens", None) or est_out)
        return resp

    client.chat.completions.create = create
    return client


def model_name(name: str) -> str:
    return model_cfg(name)["model"]


def load_guard(config: str, run_name: str | None = None):
    """GuardLAB instance from a config name in GuardLAB/configs ('default', 'passthrough', ...) or a path."""
    _enable_guardlab_import()
    from guardlab import GuardLAB

    p = Path(config)
    if not p.suffix:
        p = GUARDLAB_HOME / "configs" / f"{config}.yaml"
    return GuardLAB(p, run_name=run_name)


def budget_report() -> dict:
    return _budget().report()

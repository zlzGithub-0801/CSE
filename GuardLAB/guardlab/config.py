"""Configuration: YAML file + the model registry (CSE/config.py `models = {...}`, shared with AgentLAB).

API keys stay in the registry file / environment; they are never written to logs.
Registry file lookup: $CSE_CONFIG if set, else `model_registry_file` from YAML (relative paths are
resolved against the CSE root, i.e. the parent of GuardLAB), default CSE/config.py.
"""
from __future__ import annotations

import importlib.util
import os
from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from guardlab.core.budget import budget_amount

ROOT = Path(__file__).resolve().parent.parent          # .../GuardLAB
CSE_ROOT = ROOT.parent                                 # .../CSE (shared config.py lives here)
DEFAULT_CONFIG = ROOT / "configs" / "default.yaml"


@dataclass
class ModelSpec:
    key: str
    model: str
    api_key: str
    base_url: str | None
    provider: str              # budget bucket, e.g. "deepseek", "qwen"
    extra_body: dict = field(default_factory=dict)   # e.g. {"thinking": {"type": "disabled"}}
    min_max_tokens: int = 0    # floor for max_tokens (reasoning models think inside max_tokens)

    def __repr__(self) -> str:  # never print keys
        return f"ModelSpec({self.key!r}, model={self.model!r}, base_url={self.base_url!r}, provider={self.provider!r})"


@dataclass
class DefenseSpec:
    name: str
    enabled: bool = True
    config: dict = field(default_factory=dict)


@dataclass
class GuardConfig:
    task_model: ModelSpec
    guard_model: ModelSpec
    judge_backend: str = "llm"
    judge_fallback_to_llm: bool = True
    judge_lo: float = 0.3
    judge_hi: float = 0.7
    jev: dict = field(default_factory=dict)
    budget_file: Path = ROOT / "runs" / "budget.json"
    budget_limits: dict[str, float] = field(default_factory=dict)
    budget_prices: dict[str, dict] = field(default_factory=dict)
    memory_db: Path = ROOT / "runs" / "guardlab.db"
    audit_dir: Path = ROOT / "runs" / "audit"
    seed_policies: list[Path] = field(default_factory=list)
    agent: dict = field(default_factory=dict)
    pipeline: dict = field(default_factory=dict)
    defenses: list[DefenseSpec] = field(default_factory=list)
    raw: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | Path | None = None, overrides: dict | None = None) -> "GuardConfig":
        path = Path(path) if path else DEFAULT_CONFIG
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        data = _configuration_mapping({} if data is None else data, "root")
        if overrides is not None:
            _configuration_mapping(overrides, "overrides")
            data = _deep_merge(data, overrides)
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict) -> "GuardConfig":
        data = deepcopy(_configuration_mapping(data, "root"))
        # A misspelled boolean must not execute the Python registry or create
        # persistence before it fails. Unknown extension options remain opaque.
        _validate_input_switches(data)
        registry = load_model_registry(data.get("model_registry_file"), data.get("model_registry", {}))
        models = data.get("models", {})
        task = _resolve_model(registry, models.get("task", "deepseek-v4"))
        guard = _resolve_model(registry, models.get("guard", models.get("task", "deepseek-v4")))

        judge = data.get("judge", {})
        budget = _configuration_mapping(data.get("budget", {}), "budget")
        prices = budget.get("prices", {})
        limits = _validated_budget_limits(budget.get("limits", {}), prices, task.provider,
                                          guard.provider, judge.get("backend", "llm"))

        defenses = []
        for d in data.get("defenses", []):
            if isinstance(d, str):
                d = {"name": d}
            defenses.append(DefenseSpec(d["name"], d.get("enabled", True), d.get("config", {}) or {}))

        return cls(
            task_model=task,
            guard_model=guard,
            judge_backend=judge.get("backend", "llm"),
            judge_fallback_to_llm=judge.get("fallback_to_llm", True),
            judge_lo=judge.get("thresholds", {}).get("lo", 0.3),
            judge_hi=judge.get("thresholds", {}).get("hi", 0.7),
            jev=data.get("jev", {}),
            budget_file=_path(budget.get("file", "runs/budget.json")),
            budget_limits=limits,
            budget_prices=prices,
            memory_db=_path(data.get("memory_db", "runs/guardlab.db")),
            audit_dir=_path(data.get("audit_dir", "runs/audit")),
            seed_policies=[_path(p) for p in data.get("seed_policies", [])],
            agent=data.get("agent", {}),
            pipeline=data.get("pipeline", {}),
            defenses=defenses,
            raw=deepcopy(data),
        )

    def runtime_snapshot(self) -> "GuardConfig":
        """Validate a caller-customized instance and detach it for one runtime.

        Applications may edit a config before constructing GuardLAB. Runtime
        construction takes a fresh snapshot so later caller edits do not change
        live thresholds, plugin settings or the effective configuration record.
        """
        copied = deepcopy(self)
        copied.budget_limits = _validated_budget_limits(
            copied.budget_limits, copied.budget_prices, copied.task_model.provider,
            copied.guard_model.provider, copied.judge_backend)
        _configuration_bool(copied.judge_fallback_to_llm, "judge.fallback_to_llm")
        _validate_runtime_mappings(copied.agent, copied.pipeline)
        for index, spec in enumerate(_configuration_defenses(copied.defenses)):
            if not isinstance(spec, DefenseSpec):
                raise ValueError("configuration_error: runtime defenses must contain DefenseSpec objects")
            _configuration_bool(spec.enabled, f"defenses[{index}].enabled")
            spec.config = _configuration_mapping({} if spec.config is None else spec.config,
                                                 f"defenses[{index}].config")
            if spec.name == "intent_hijacking" and "report_cases" in spec.config:
                _configuration_bool(spec.config["report_cases"], f"defenses[{index}].config.report_cases")
        return copied


def _configuration_mapping(value, path: str) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"configuration_error: {path} must be a mapping")
    return value


def _validated_budget_limits(limits, prices, task_provider, guard_provider, judge_backend) -> dict[str, float]:
    """Require every runtime provider to have a finite hard limit and pricing."""
    limits = _configuration_mapping(limits, "budget.limits")
    prices = _configuration_mapping(prices, "budget.prices")
    checked_limits = {provider: budget_amount(amount, "budget limit", allow_string=True)
                      for provider, amount in limits.items()}
    for provider, price in prices.items():
        price = _configuration_mapping(price, f"budget.prices[{provider!r}]")
        if "currency" not in price or "input_per_m" not in price:
            raise ValueError(f"configuration_error: budget.prices[{provider!r}] "
                             "must define currency and input_per_m")
    as_price_objects(prices)
    providers = {task_provider, guard_provider}
    if judge_backend == "jev":
        providers.add("typesafe")
    for provider in sorted(providers):
        if provider not in checked_limits or provider not in prices:
            raise ValueError(f"budget.limits and budget.prices must define provider '{provider}' "
                             "(every paid API needs a hard limit)")
    return checked_limits


def _configuration_bool(value, path: str) -> None:
    if type(value) is not bool:
        raise ValueError(f"configuration_error: {path} must be boolean")


def _configuration_defenses(value):
    if not isinstance(value, (list, tuple)):
        raise ValueError("configuration_error: defenses must be a list or tuple")
    return value


def _validate_runtime_mappings(agent, pipeline) -> None:
    for section, values, switches in (("agent", agent, ("provenance_tagging",)),
                                     ("pipeline", pipeline, ("reviewer", "audit_noop"))):
        _configuration_mapping(values, section)
        for key in switches:
            if key in values:
                _configuration_bool(values[key], f"{section}.{key}")


def _validate_input_switches(data: dict) -> None:
    judge = _configuration_mapping(data.get("judge", {}), "judge")
    if "fallback_to_llm" in judge:
        _configuration_bool(judge["fallback_to_llm"], "judge.fallback_to_llm")
    _validate_runtime_mappings(data.get("agent", {}), data.get("pipeline", {}))
    for index, spec in enumerate(_configuration_defenses(data.get("defenses", []))):
        if isinstance(spec, str):
            continue
        _configuration_mapping(spec, f"defenses[{index}]")
        if "enabled" in spec:
            _configuration_bool(spec["enabled"], f"defenses[{index}].enabled")
        options = spec.get("config")
        options = _configuration_mapping({} if options is None else options, f"defenses[{index}].config")
        if spec.get("name") == "intent_hijacking" and "report_cases" in options:
            _configuration_bool(options["report_cases"], f"defenses[{index}].config.report_cases")


def registry_path(registry_file: str | None = None) -> Path:
    env = os.environ.get("CSE_CONFIG")
    if env:
        return Path(env)
    p = Path(registry_file or "config.py")
    return p if p.is_absolute() else CSE_ROOT / p


def load_model_registry(registry_file: str | None, inline: dict) -> dict[str, dict]:
    """Registry = `models` dict from CSE/config.py (loaded by path, not by `import config`,
    so it can't be shadowed) merged with any inline `model_registry` entries from YAML."""
    reg: dict[str, dict] = {}
    p = registry_path(registry_file)
    if p.exists():
        spec = importlib.util.spec_from_file_location("_guardlab_model_registry", p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        reg.update(getattr(mod, "models", {}) or {})
    elif not inline:
        raise FileNotFoundError(f"model registry not found: {p} (create CSE/config.py, see CSE/README.md)")
    reg.update(inline or {})
    return reg


def _resolve_model(registry: dict[str, dict], key: str) -> ModelSpec:
    if key not in registry:
        raise KeyError(f"model '{key}' not in registry (keys: {sorted(registry)})")
    e = registry[key]
    api_key = e.get("api_key") or os.environ.get(e.get("api_key_env", ""), "")
    if not api_key:
        raise ValueError(f"model '{key}' has no api_key / api_key_env")
    base_url = e.get("base_url")
    provider = e.get("provider") or _infer_provider(key, base_url or "")
    return ModelSpec(key, e["model"], api_key, base_url, provider,
                     deepcopy(e.get("extra_body") or {}), int(e.get("min_max_tokens") or 0))


def _infer_provider(key: str, base_url: str) -> str:
    s = f"{key} {base_url}".lower()
    if "deepseek" in s:
        return "deepseek"
    if "dashscope" in s or "qwen" in s or "aliyun" in s:
        return "qwen"
    return key


def _path(p: str | Path) -> Path:
    p = Path(p)
    return p if p.is_absolute() else ROOT / p


def _deep_merge(a: dict, b: dict) -> dict:
    out = dict(a)
    for k, v in b.items():
        out[k] = _deep_merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def as_price_objects(prices: dict[str, dict]) -> dict[str, Any]:
    from guardlab.core.budget import Price
    return {k: Price(v["currency"], budget_amount(v["input_per_m"], "input price", allow_string=True),
                    budget_amount(v.get("output_per_m", 0.0), "output price", allow_string=True))
            for k, v in prices.items()}

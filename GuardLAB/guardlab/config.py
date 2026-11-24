"""Configuration: YAML file + the model registry (CSE/config.py `models = {...}`, shared with AgentLAB).

API keys stay in the registry file / environment; they are never written to logs.
Registry file lookup: $CSE_CONFIG if set, else `model_registry_file` from YAML (relative paths are
resolved against the CSE root, i.e. the parent of GuardLAB), default CSE/config.py.
"""
from __future__ import annotations

import importlib.util
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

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
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if overrides:
            data = _deep_merge(data, overrides)
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict) -> "GuardConfig":
        registry = load_model_registry(data.get("model_registry_file"), data.get("model_registry", {}))
        models = data.get("models", {})
        task = _resolve_model(registry, models.get("task", "deepseek-v4"))
        guard = _resolve_model(registry, models.get("guard", models.get("task", "deepseek-v4")))

        judge = data.get("judge", {})
        budget = data.get("budget", {})
        limits = {k: float(v) for k, v in budget.get("limits", {}).items()}
        prices = budget.get("prices", {})
        providers = {task.provider, guard.provider}
        if judge.get("backend", "llm") == "jev":
            providers.add("typesafe")
        for prov in providers:
            if prov not in limits or prov not in prices:
                raise ValueError(f"budget.limits and budget.prices must define provider '{prov}' "
                                 "(every paid API needs a hard limit)")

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
            raw=data,
        )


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
                     dict(e.get("extra_body") or {}), int(e.get("min_max_tokens") or 0))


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
    return {k: Price(v["currency"], float(v["input_per_m"]), float(v.get("output_per_m", 0.0)))
            for k, v in prices.items()}

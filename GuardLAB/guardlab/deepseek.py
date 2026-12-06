"""Create a guarded agent using the installed DeepSeek Harness account service.

Construction does not invoke a model or read application credentials. Runtime
calls use Harness's headless JSON bridge and a shared sequential call/token
allowance; the internal zero-price budget is not a claim of free usage.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import math
import os
from pathlib import Path

import yaml

from guardlab.config import DefenseSpec, GuardConfig, ModelSpec, ROOT
from guardlab.defenses.memory_poisoning.defense import REQUIRED_FAIL_CLOSED
from guardlab.defenses.registry import get_defense_class
from guardlab.guard import GuardLAB
from guardlab.llm.harness_client import HarnessAllowance, HarnessChatClient
from guardlab.llm.judge import validate_thresholds


HARDENED_PROFILE = ROOT / "configs" / "intent_memory_hardened.yaml"
HARNESS_MODEL = "deepseek-flash"
HARNESS_PROVIDER = "harness_account"


def configure_harness_config(config: GuardConfig, *, budget_file: Path) -> GuardConfig:
    """Copy a profile onto the Harness transport without loading a registry.

    Defense, agent, threshold and storage settings are retained. The caller must
    inject HarnessChatClient instances sharing one HarnessAllowance into GuardLAB;
    this configuration's 0/UNKNOWN budget only satisfies internal ledger wiring.
    """
    if not isinstance(config, GuardConfig):
        raise TypeError("config must be a GuardConfig")
    copied = deepcopy(config)
    for field in ("task_model", "guard_model"):
        setattr(copied, field, ModelSpec(
            HARNESS_MODEL, HARNESS_MODEL, "managed-by-application", None, HARNESS_PROVIDER))
    copied.judge_backend = "llm"
    copied.judge_fallback_to_llm = False
    copied.jev = {}
    copied.budget_file = Path(budget_file)
    copied.budget_limits = {HARNESS_PROVIDER: 0.0}
    copied.budget_prices = {
        HARNESS_PROVIDER: {"currency": "UNKNOWN", "input_per_m": 0.0, "output_per_m": 0.0}}
    # raw may describe an earlier paid-provider profile; record only this transport's
    # effective model/judge/budget fields instead of exporting stale provider data.
    copied.raw = {key: deepcopy(value) for key, value in copied.raw.items()
                  if key not in {"model_registry", "model_registry_file", "models", "judge", "jev", "budget"}}
    copied.raw.update({
        "models": {"task": HARNESS_MODEL, "guard": HARNESS_MODEL},
        "judge": {"backend": "llm", "fallback_to_llm": False,
                  "thresholds": {"lo": copied.judge_lo, "hi": copied.judge_hi}},
        "budget": {"file": str(copied.budget_file), "limits": deepcopy(copied.budget_limits),
                   "prices": deepcopy(copied.budget_prices), "accounting_placeholder": True},
        "backend": "harness_headless", "monetary_cost_known": False})
    return copied.runtime_snapshot()


@dataclass
class DeepSeekRuntime:
    guard: GuardLAB
    allowance: HarnessAllowance
    output_dir: Path
    harness_executable: Path

    def metadata(self) -> dict:
        return {
            "backend": "harness_headless", "model": HARNESS_MODEL,
            "task_model": HARNESS_MODEL, "guard_model": HARNESS_MODEL,
            "provider": HARNESS_PROVIDER, "profile": HARDENED_PROFILE.name,
            "judge_backend": "llm", "jev_enabled": False,
            "native_function_calling": False, "tool_transport": "simulated_json_bridge",
            "native_harness_tools_enabled": False, "provider_model_revision": None,
            "monetary_cost_known": False, "monetary_cost": None,
            "monetary_limit_enforced": False,
            "accounting_note": "0/UNKNOWN internal ledger is a placeholder; account cost is unknown",
            "allowance_scope": "shared task and guard calls; sequential use",
            "max_calls": self.allowance.max_calls,
            "max_total_tokens": self.allowance.max_total_tokens,
            "timeout_seconds": self.allowance.timeout_seconds,
            "generation_settings_note": "max_tokens applied; reasoning off; Harness default temperature",
        }

    def usage_report(self) -> dict:
        return {**self.metadata(), **self.allowance.report()}


def create_deepseek_agent(output_dir: str | Path, *, harness_executable: str | Path | None = None,
                          max_calls: int = 80, max_total_tokens: int = 200000,
                          timeout_seconds: float = 90.0) -> DeepSeekRuntime:
    """Wire the hardened profile to Harness without making any model request.

    Use runtime.guard.run and runtime.guard.write_memory for normal guarded
    execution. Each invocation owns a new output directory. The shared token
    threshold stops the next call; one response may exceed the remaining tokens.
    """
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
        raise ValueError("Harness timeout must be a finite number between 0 and 300 seconds")
    if not math.isfinite(timeout_seconds):
        raise ValueError("Harness timeout must be a finite number between 0 and 300 seconds")
    if not isinstance(output_dir, (str, Path)) or not str(output_dir).strip():
        raise ValueError("output_dir must be a nonempty path")
    output = Path(output_dir).resolve()
    allowance = HarnessAllowance(output / "harness_calls", max_calls=max_calls,
                                 max_total_tokens=max_total_tokens, timeout_seconds=timeout_seconds)
    if harness_executable is None:
        local_app_data = os.environ.get("LOCALAPPDATA")
        if not local_app_data:
            raise FileNotFoundError("LOCALAPPDATA is unavailable; specify harness_executable")
        harness_executable = Path(local_app_data) / "Programs" / "DeepSeek Harness" / "DeepSeek Harness.exe"
    if not isinstance(harness_executable, (str, Path)) or not str(harness_executable).strip():
        raise ValueError("harness_executable must be a nonempty path")
    executable = Path(harness_executable).resolve()
    if not executable.is_file():
        raise FileNotFoundError("DeepSeek Harness executable is unavailable")
    if output.exists():
        raise FileExistsError("output_dir must not already exist")
    config = _hardened_config(output)
    task = HarnessChatClient(executable, allowance, role="task")
    guard = HarnessChatClient(executable, allowance, role="guard")
    output.mkdir(parents=True, exist_ok=False)
    instance = GuardLAB(config, task_llm=task, guard_llm=guard)
    return DeepSeekRuntime(instance, allowance, output, executable)


def _hardened_config(output: Path) -> GuardConfig:
    data = yaml.safe_load(HARDENED_PROFILE.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("hardened profile must be a mapping")
    model = ModelSpec(HARNESS_MODEL, HARNESS_MODEL, "managed-by-application", None, HARNESS_PROVIDER)
    thresholds = data.get("judge", {}).get("thresholds", {})
    config = GuardConfig(
        task_model=model, guard_model=deepcopy(model),
        judge_lo=thresholds.get("lo", 0.3), judge_hi=thresholds.get("hi", 0.7),
        memory_db=output / "guardlab.db", audit_dir=output / "audit",
        seed_policies=[Path(p) if Path(p).is_absolute() else ROOT / p for p in data.get("seed_policies", [])],
        agent=deepcopy(data.get("agent", {})), pipeline=deepcopy(data.get("pipeline", {})),
        defenses=[DefenseSpec(spec) if isinstance(spec, str) else DefenseSpec(
            spec["name"], spec.get("enabled", True), deepcopy(spec.get("config", {})))
            for spec in data.get("defenses", [])])
    config = configure_harness_config(config, budget_file=output / "accounting_placeholder.json")
    validate_thresholds(config.judge_lo, config.judge_hi)
    required = REQUIRED_FAIL_CLOSED | {"user_input", "final_output"}
    active = {spec.name: spec for spec in config.defenses if spec.enabled}
    if (len(config.defenses) != 2 or set(active) != {"intent_hijacking", "memory_poisoning"}
            or active["intent_hijacking"].config.get("context_mode") != "guarded_agent"
            or config.agent.get("action_authorization") != "required"
            or config.agent.get("memory_context_mode") != "data_message"
            or config.pipeline.get("reviewer") is not True
            or not required <= set(config.pipeline.get("fail_closed", []))):
        raise ValueError("hardened profile must retain intent, memory and action authorization defenses")
    for spec in config.defenses:
        get_defense_class(spec.name)(spec.config)  # Validate plugin options before creating output.
    for name, default in (("max_rounds", 10), ("max_blocks", 3), ("tool_result_chars", 6000),
                          ("max_tool_calls_per_response", 10), ("max_tool_calls_per_turn", 30)):
        value = config.agent.get(name, default)
        if type(value) is not int or value <= 0:
            raise ValueError(f"{name} must be a positive integer")
    for policy in config.seed_policies:
        if not policy.is_file():
            raise FileNotFoundError("hardened seed policy is unavailable")
    return config

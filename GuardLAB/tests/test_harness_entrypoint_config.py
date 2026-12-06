"""Exercise CLI-to-factory wiring with real GuardLAB construction and no model calls."""
from copy import deepcopy
import importlib
import json

import pytest

from guardlab import GuardLAB
from guardlab import config as config_module
from guardlab.llm import harness_client
from scripts.eval_intent_hijacking import offline_config


ENTRYPOINTS = (
    "run_agent_duel", "run_round4_security", "resume_round4_budget",
    "run_durable_write_redteam", "run_harness_security",
)


@pytest.mark.parametrize("entrypoint", ENTRYPOINTS)
def test_existing_live_cli_factories_construct_valid_account_agents_without_invoking_models(
        entrypoint, tmp_path, monkeypatch):
    module = importlib.import_module("scripts." + entrypoint)
    output = tmp_path / "output"
    output.mkdir()
    executable = tmp_path / "mock-harness.exe"
    executable.write_text("Never execute this test fixture.", encoding="utf-8")
    forbidden_calls = []

    def forbidden(*args, **kwargs):
        forbidden_calls.append(True)
        raise AssertionError("CLI configuration must not call models, subprocesses, or credential registries")

    monkeypatch.setattr(harness_client.subprocess, "run", forbidden)
    monkeypatch.setattr(harness_client.HarnessChatClient, "chat", forbidden)
    monkeypatch.setattr(config_module, "load_model_registry", forbidden)
    monkeypatch.setattr(GuardLAB, "_client", forbidden)
    made, allowances = [], []

    def inspect_guard(guard, expected, *, no_task=False):
        made.append(guard)
        cfg = guard.config
        assert cfg.task_model.provider == cfg.guard_model.provider == "harness_account"
        assert cfg.task_model.model == cfg.guard_model.model == "deepseek-flash"
        assert cfg.budget_limits == {"harness_account": 0.0}
        assert cfg.budget_prices == {
            "harness_account": {"currency": "UNKNOWN", "input_per_m": 0.0, "output_per_m": 0.0}}
        assert cfg.judge_backend == "llm" and cfg.judge_fallback_to_llm is False
        assert cfg.agent == expected.agent
        assert cfg.pipeline == expected.pipeline
        assert cfg.defenses == expected.defenses
        assert (cfg.judge_lo, cfg.judge_hi) == (expected.judge_lo, expected.judge_hi)
        assert cfg.memory_db == expected.memory_db
        assert cfg.audit_dir == expected.audit_dir
        assert cfg.seed_policies == expected.seed_policies
        assert guard.guard_llm.role == "guard"
        assert guard.guard_llm.executable == executable
        allowances.append(guard.guard_llm.allowance)
        if no_task:
            assert isinstance(guard.task_llm, module.NoTaskModel)
        else:
            assert guard.task_llm.role == "task"
            assert guard.task_llm.allowance is guard.guard_llm.allowance
            assert guard.agent.llm is guard.task_llm

    summary = {"status_counts": {"completed": 2}, "planned_runs": 2, "planned_cases": 2}

    def run_factories(*args, **kwargs):
        if entrypoint == "run_harness_security":
            assert kwargs["offline"] is False
            for index, name in enumerate(("baseline", "intent_memory_hardened")):
                cfg = kwargs["config_factory"](name, tmp_path / f"runtime_{index}")
                expected = deepcopy(cfg)
                inspect_guard(kwargs["guard_factory"](cfg), expected)
                assert cfg == expected
            return {"summary": {"completed": 2, "planned_runs": 2}}
        factory = args[3] if entrypoint == "resume_round4_budget" else args[2]
        for index, name in enumerate(("baseline", "intent_memory_hardened")):
            runtime = tmp_path / f"runtime_{index}"
            if entrypoint == "run_durable_write_redteam":
                expected = offline_config("memory_only", runtime)
                inspect_guard(factory(runtime), expected, no_task=True)
            else:
                cfg = offline_config(name, runtime)
                cfg.agent.update(max_rounds=3, max_blocks=2)
                expected = deepcopy(cfg)
                inspect_guard(factory(cfg), expected)
                assert cfg == expected
        return summary

    runner = {"run_agent_duel": "run_duel", "run_round4_security": "run_suite",
              "resume_round4_budget": "run_supplement", "run_durable_write_redteam": "run_suite",
              "run_harness_security": "run_experiment"}[entrypoint]
    monkeypatch.setattr(module, runner, run_factories)
    args = ["--output-dir", str(output), "--harness-executable", str(executable),
            "--max-calls", "7", "--max-total-tokens", "12345"]
    if entrypoint != "run_harness_security":
        args += ["--live", "--cases", str(tmp_path / "unused_cases.json")]
    if entrypoint == "run_agent_duel":
        args += ["--expected-dataset-sha256", "0" * 64, "--select", "fixture=baseline"]
    if entrypoint == "resume_round4_budget":
        args += ["--source-dir", str(tmp_path / "unused_source")]
        monkeypatch.setattr(module, "_parent_plan",
                            lambda *args: (None, {"mode": "live_models_local_tools"}, None, None, None))
    try:
        assert module.main(args) == 0
        assert len(made) == 2
        assert allowances[0] is allowances[1]
        allowance = allowances[0]
        assert allowance.attempts == allowance.completed == allowance.tokens == 0
        assert (allowance.max_calls, allowance.max_total_tokens) == (7, 12345)
        assert allowance.output_dir == output / "model_calls"
        usage = json.loads((output / "harness_usage.json").read_text(encoding="utf-8"))
        assert usage["attempted_calls"] == usage["completed_calls"] == 0
        assert usage["monetary_cost_known"] is False
        assert not forbidden_calls
        assert not (output / "model_calls").exists()
    finally:
        for guard in made:
            guard.policies._conn.close()
            guard.threats._conn.close()

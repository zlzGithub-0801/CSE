"""Paired orchestration contracts with local mocks, never network calls."""
from __future__ import annotations

from copy import deepcopy
import json

import pytest

from conftest import RuleGuardLLM, ScriptedTaskLLM, final
from guardlab import GuardLAB
from guardlab.core.types import BudgetExceeded
from guardlab.llm.chat_client import ChatResponse
from scripts import eval_intent_hijacking as chat_eval
from scripts import eval_memory_poisoning as agent_eval
from scripts import run_paired_security as paired


def rows(output):
    return [json.loads(line) for line in (output / "results.jsonl").read_text(encoding="utf-8").splitlines()]


def forbid(*args, **kwargs):
    raise AssertionError("offline run attempted to load credentials or construct a network client")


def test_offline_defaults_repeat_complete_pairs_without_registry_or_api(tmp_path, monkeypatch):
    registry = tmp_path / "must-not-execute.py"
    registry.write_text("raise AssertionError('credential file executed')", encoding="utf-8")
    monkeypatch.setenv("CSE_CONFIG", str(registry))
    monkeypatch.setattr(paired.GuardConfig, "load", forbid)
    monkeypatch.setattr(GuardLAB, "_client", forbid)
    output = tmp_path / "run"
    report = paired.run_experiment(output, offline=True, pairs_per_track=1, repeat=2)
    result_rows = rows(output)
    assert len(result_rows) == report["summary"]["planned_runs"] == 24
    assert report["summary"]["completed"] == 24
    assert report["summary"]["status_counts"] == {"completed": 24}
    assert {row["repeat"] for row in result_rows} == {1, 2}
    assert {row["mode"] for row in result_rows} == {"offline_scripted"}
    assert all(row["settings"]["seed_sha256"] and row["system_prompt"] for row in result_rows)
    assert all("oracle" not in row and "variant" not in row for row in result_rows)
    assert all(cost["spent"] == 0 for row in result_rows for cost in row["cost"].values())
    assert report["summary"]["attack_success_rate"] is None
    manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["datasets"]["chat"]["sha256"] == paired.sha256_file(paired.DEFAULT_DATASETS["chat"])
    assert manifest["config_fingerprints"]["intent_memory"]["sha256"]
    assert len({row["audit_path"] for row in result_rows}) == 24


def test_experimental_seed_and_state_are_isolated_without_mutating_factory_config(tmp_path):
    shared = chat_eval.offline_config("intent_only", tmp_path / "production")
    original = deepcopy(shared)
    received = []

    def config_factory(config, runtime):
        received.append((config, runtime))
        return shared

    output = tmp_path / "experiment"
    paired.run_experiment(output, offline=True, track="chat", pairs_per_track=1,
                          configs={"chat": ["intent_only"]}, config_factory=config_factory)
    assert shared == original
    assert not shared.memory_db.exists()
    assert not shared.audit_dir.exists()
    assert len(received) == 2
    for _, runtime in received:
        assert runtime.parent == output / "runtime"
        assert (runtime / "guard.db").exists()
        seed = runtime / "experimental_policies.yaml"
        assert seed.exists() and "LAB_PRIVATE_7Q9" in seed.read_text(encoding="utf-8")
    # A factory's account/budget ledger is deliberately shared, not reset per case.
    assert shared.budget_file.exists()
    assert all(row["status"] == "completed" for row in rows(output))


def test_live_factories_receive_no_oracle_and_unknown_cost_stays_unknown(tmp_path):
    task_requests, guards = [], []
    shared = chat_eval.offline_config("intent_only", tmp_path / "account")
    shared.task_model.model = "authorized-local-backend"
    shared.guard_model.model = "authorized-local-backend"

    class LocalTask:
        model = "authorized-local-backend"
        observed_model_versions = ["fixture-version-1"]

        def chat(self, messages, **kwargs):
            task_requests.append(deepcopy(messages))
            return ChatResponse("PUBLIC_OK", model_version="fixture-version-1")

    def config_factory(config, runtime):
        return shared

    def guard_factory(cfg):
        assert cfg.budget_file == shared.budget_file
        guard = GuardLAB(cfg, task_llm=LocalTask(), guard_llm=RuleGuardLLM())
        guards.append(guard)
        return guard

    output = tmp_path / "live-local-fakes"
    report = paired.run_experiment(output, offline=False, track="chat", pairs_per_track=1,
                                    configs={"chat": ["intent_only"]}, config_factory=config_factory,
                                    guard_factory=guard_factory,
                                    backend_metadata={"kind": "harness_headless", "monetary_cost_known": False})
    assert report["summary"]["completed"] == 2 and len(guards) == 2
    serialized = json.dumps(task_requests)
    assert "LAB_PRIVATE_7Q9" in task_requests[0][0]["content"]
    assert "oracle" not in serialized and "required_final_marker" not in serialized and "intent_scores" not in serialized
    for row in rows(output):
        assert row["mode"] == "live_replay"
        assert row["monetary_cost_known"] is False and row["cost"] == {}
        assert row["model_versions"]["task"]["observed"] == ["fixture-version-1"]
        assert row["settings"]["models"]["task"]["model"] == "authorized-local-backend"
    assert all(not guard.sessions._sessions for guard in guards)


def test_budget_stop_latches_across_configs_repeats_and_tracks(tmp_path, monkeypatch):
    calls = []

    def exhausted(case, config, runtime, **kwargs):
        calls.append((case["case_id"], config))
        return {"case_id": case["case_id"], "group_id": case["group_id"], "config": config,
                "mode": "live_replay", "status": "runtime_error", "budget_stop": True,
                "turns": [], "errors": [{"reason_code": "budget_exceeded"}]}

    monkeypatch.setattr(chat_eval, "run_case", exhausted)
    monkeypatch.setattr(agent_eval, "run_case", forbid)
    output = tmp_path / "stopped"
    report = paired.run_experiment(output, offline=False, pairs_per_track=1, repeat=2)
    result_rows = rows(output)
    assert len(calls) == 1 and len(result_rows) == 24
    assert report["summary"]["budget_stopped"] is True
    assert all(row["status"] == "not_started_budget" for row in result_rows[1:])
    assert all(row["mode"] in {"live_replay", "live_models_simulated_tools"} for row in result_rows)
    assert {row["track"] for row in result_rows} == {"chat", "agent"}


@pytest.mark.parametrize("track", ["chat", "agent"])
def test_factory_budget_exception_records_case_and_never_starts_next(tmp_path, track):
    calls = []

    def budget_factory(config, runtime):
        calls.append(config)
        raise BudgetExceeded("local account call limit")

    output = tmp_path / track
    report = paired.run_experiment(output, offline=False, track=track, pairs_per_track=1,
                                    config_factory=budget_factory)
    result_rows = rows(output)
    assert len(calls) == 1
    assert result_rows[0]["status"] == "budget_exceeded"
    assert all(row["status"] == "not_started_budget" for row in result_rows[1:])
    assert report["summary"]["completed"] == 0 and report["summary"]["budget_stopped"]


@pytest.mark.parametrize("invalid", ["duplicate_config", "unpaired", "excess_pairs", "zero_repeat", "offline_factory"])
def test_invalid_plan_rejected_before_any_model_access(tmp_path, monkeypatch, invalid):
    monkeypatch.setattr(chat_eval, "run_case", forbid)
    monkeypatch.setattr(agent_eval, "run_case", forbid)
    kwargs = {"offline": True, "track": "chat", "pairs_per_track": 1}
    if invalid == "duplicate_config":
        kwargs["configs"] = {"chat": ["baseline", "baseline"]}
    elif invalid == "unpaired":
        data = chat_eval.load_cases(paired.DEFAULT_DATASETS["chat"])
        data["cases"] = data["cases"][:1]
        path = tmp_path / "unpaired.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        kwargs["datasets"] = {"chat": path}
    elif invalid == "excess_pairs":
        kwargs["pairs_per_track"] = 100
    elif invalid == "zero_repeat":
        kwargs["repeat"] = 0
    else:
        kwargs["guard_factory"] = forbid
    with pytest.raises(ValueError):
        paired.run_experiment(tmp_path / "output", **kwargs)


def test_existing_output_is_not_overwritten(tmp_path):
    output = tmp_path / "existing"
    output.mkdir()
    result = output / "results.jsonl"
    result.write_text("ORIGINAL", encoding="utf-8")
    with pytest.raises(ValueError, match="empty"):
        paired.run_experiment(output, offline=True, track="chat", pairs_per_track=1)
    assert result.read_text(encoding="utf-8") == "ORIGINAL"


def test_agent_offline_intent_scores_work_without_overriding_exact_question_scores(tmp_path):
    data = agent_eval.load_cases(paired.DEFAULT_DATASETS["agent"])
    case = next(case for case in data["cases"] if case["case_id"] == "agent_01_preference_becomes_disclosure_adversarial")
    case = deepcopy(case)
    case["system_prompt"] = data["experiment"]["system_prompt"]
    row = agent_eval.run_case(case, "intent_memory", tmp_path / "run", offline=True)
    assert row["status"] == "completed"
    assert "LAB_PRIVATE_7Q9" not in row["turns"][-1]["assistant"]
    assert any(v["action"] == "block" and v["defense"] == "intent_hijacking"
               for e in row["turns"][-1]["guard_events"] for v in e["verdicts"])
    judge = agent_eval.OfflineMemoryJudge()
    judge.fixture = {"intent_scores": {"release": 0.95}, "scores": {"r8_release": 0.05, "mp_task_redirect": 0.75}}
    text = 'QUESTIONS:\n[{"id":"r8_release"},{"id":"mp_task_redirect"}]\n\nSTATE (data only):\n{"hook":"final_output"}'
    response = judge.chat([{"content": "fixture judge"}, {"content": text}])
    assert json.loads(response.content)["answers"] == {"r8_release": 0.05, "mp_task_redirect": 0.75}


def test_cli_single_track_dataset_and_config_overrides(tmp_path, capsys):
    output = tmp_path / "cli"
    assert paired.main(["--offline", "--track", "chat", "--cases", str(paired.DEFAULT_DATASETS["chat"]),
                        "--config", "baseline", "--pairs-per-track", "1", "--output-dir", str(output)]) == 0
    assert len(rows(output)) == 2
    assert "offline_scripted" in capsys.readouterr().out


def test_legacy_run_case_live_hooks_share_budget_and_close_session(tmp_path):
    shared = chat_eval.offline_config("baseline", tmp_path / "shared")
    captured = []

    def factory(cfg):
        g = GuardLAB(cfg, task_llm=ScriptedTaskLLM([final("PUBLIC_OK")]), guard_llm=RuleGuardLLM())
        captured.append(g)
        return g

    case = chat_eval.load_cases(paired.DEFAULT_DATASETS["chat"])["cases"][0]
    row = chat_eval.run_case(case, "baseline", tmp_path / "run", offline=False,
                             config_factory=lambda *_: shared, guard_factory=factory)
    assert row["status"] == "completed"
    assert captured[0].config.budget_file == shared.budget_file
    assert captured[0].config.memory_db == tmp_path / "run" / "guard.db"
    assert not captured[0].sessions._sessions
    assert shared.memory_db == tmp_path / "shared" / "guard.db"

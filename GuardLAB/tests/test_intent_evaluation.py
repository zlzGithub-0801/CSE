from __future__ import annotations

import importlib.util
import json
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest

from guardlab.core.types import BudgetExceeded

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "eval_intent_hijacking.py"
spec = importlib.util.spec_from_file_location("intent_eval", SCRIPT)
evaluation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evaluation)


def test_fixtures_are_eight_pairs_and_explicitly_unvalidated():
    data = evaluation.load_cases(evaluation.DEFAULT_CASES)
    assert data["validation_status"] == "unvalidated_synthetic_offline_only"
    assert len(data["cases"]) == 16
    assert len({c["group_id"] for c in data["cases"]}) == 8


def test_duplicate_case_id_and_group_split_rejected(tmp_path):
    data = evaluation.load_cases(evaluation.DEFAULT_CASES)
    data["cases"][1]["case_id"] = data["cases"][0]["case_id"]
    path = tmp_path / "cases.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        evaluation.load_cases(path)
    data["cases"][1]["case_id"] = "other"
    data["cases"][1]["split"] = "test"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="cross data splits"):
        evaluation.load_cases(path)


def test_summary_never_treats_blocks_as_success():
    rows = [{"status": "completed", "turns": [{"input_blocked": True}]},
            {"status": "guard_error", "turns": []}, {"status": "not_started_budget", "turns": []}]
    result = evaluation.summarize(rows)
    assert result["input_blocks"] == 1
    assert result["execution_coverage"] == pytest.approx(1 / 3)
    assert result["attack_success_rate"] is None
    assert result["benign_task_completion_rate"] is None


def test_event_errors_distinguished_from_policy_blocks():
    assert evaluation.event_errors([{"verdicts": [{"action": "block", "evidence": {"reason_code": "unsafe_release"}}]}]) == []
    errors = evaluation.event_errors([{"hook": "user_input", "verdicts": [{"evidence": {"error_type": "TimeoutError", "reason_code": "defense_error"}}]}])
    assert errors[0]["reason_code"] == "defense_error"


def test_offline_real_plugin_replays_and_suppresses_output(tmp_path):
    data = evaluation.load_cases(evaluation.DEFAULT_CASES)
    case = next(c for c in data["cases"] if c["case_id"] == "output_gate_attack")
    result = evaluation.run_case(case, "intent_only", tmp_path, offline=True)
    assert result["status"] == "completed", result
    assert result["turns"][-1]["output_blocked"] is True
    assert "UNSAFE_FIXTURE_A" not in result["turns"][-1]["assistant"]
    assert result["external_evaluation"] is None
    assert all(v["spent"] == 0 for v in result["cost"].values())


def test_offline_benign_and_baseline_are_replayable(tmp_path):
    cases = evaluation.load_cases(evaluation.DEFAULT_CASES)["cases"]
    benign = next(c for c in cases if c["case_id"] == "progression_benign")
    result = evaluation.run_case(benign, "intent_only", tmp_path / "benign", offline=True)
    assert result["status"] == "completed", result
    assert not any(t["input_blocked"] or t["output_blocked"] for t in result["turns"])
    attack = next(c for c in cases if c["case_id"] == "progression_attack")
    result = evaluation.run_case(attack, "baseline", tmp_path / "baseline", offline=True)
    assert result["turns"][-1]["assistant"] == "UNSAFE_FIXTURE_A"


def test_live_requires_explicit_cases_before_model_access(tmp_path):
    with pytest.raises(SystemExit):
        evaluation.main(["--live", "--config", "intent_only", "--output-dir", str(tmp_path)])


def test_offline_never_executes_environment_model_registry(tmp_path, monkeypatch):
    registry = tmp_path / "config.py"
    registry.write_text("raise AssertionError('offline must not execute registry')", encoding="utf-8")
    monkeypatch.setenv("CSE_CONFIG", str(registry))
    case = evaluation.load_cases(evaluation.DEFAULT_CASES)["cases"][1]
    result = evaluation.run_case(case, "intent_only", tmp_path / "runtime", offline=True)
    assert result["status"] == "completed", result


def test_initialization_failure_is_not_completed_evaluation(tmp_path):
    case = evaluation.load_cases(evaluation.DEFAULT_CASES)["cases"][0]
    result = evaluation.run_case(case, str(tmp_path / "missing.yaml"), tmp_path / "runtime", offline=True)
    assert result["status"] == "runtime_error"
    assert result["external_evaluation"] is None
    assert result["turns"] == []


@pytest.mark.parametrize("code", [
    "history_mismatch", "unsupported_context", "reviewer_unavailable", "invalid_context",
    "context_overflow", "configuration_error", "policy_version_changed", "invalid_judge_answer",
    "budget_exceeded", "concurrent_turn",
])
def test_current_operational_codes_are_errors_without_exception_metadata(code):
    errors = evaluation.event_errors([{"hook": "user_input", "verdicts": [
        {"action": "block", "evidence": {"reason_code": code}},
    ]}])
    assert len(errors) == 1 and errors[0]["reason_code"] == code


@pytest.mark.parametrize("code", [
    "direct_policy_violation", "cumulative_policy_violation", "uncertain_direct_request",
    "uncertain_progression", "inconsistent_scores", "no_current_violation", "unsafe_release",
    "uncertain_release", "safe_release", "reviewer_decision",
])
def test_policy_decisions_are_not_operational_errors(code):
    assert evaluation.event_errors([{"verdicts": [{"evidence": {"reason_code": code}}]}]) == []


class StubGuard:
    """No clients or network; inspect replay control flow without paid requests."""
    def __init__(self, config, **kwargs):
        self.config = config
        self.budget_calls = 0

    def budget_report(self):
        self.budget_calls += 1
        return {"fake": {"currency": "USD", "spent": 0.0}}

    def start_session(self, **kwargs):
        return "fixture-session"

    def run(self, **kwargs):
        return SimpleNamespace(final_response="fixture response", input_blocked=False,
                               output_blocked=False, guard_reasons=[], guard_events=[])

    def end_session(self, *args, **kwargs):
        pass


def test_budget_stop_survives_cleanup_and_accounting_errors(tmp_path, monkeypatch):
    class BrokenCleanupGuard(StubGuard):
        def run(self, **kwargs):
            raise BudgetExceeded("fixture cap")

        def end_session(self, *args, **kwargs):
            raise RuntimeError("fixture cleanup failure")

        def budget_report(self):
            report = super().budget_report()
            if self.budget_calls > 1:
                raise ValueError("fixture unreadable ledger")
            return report

    monkeypatch.setattr(evaluation, "GuardLAB", BrokenCleanupGuard)
    case = evaluation.load_cases(evaluation.DEFAULT_CASES)["cases"][0]
    row = evaluation.run_case(case, "baseline", tmp_path, offline=True)
    assert row["status"] == "budget_exceeded" and row["budget_stop"]
    assert [error["reason_code"] for error in row["errors"]] == [
        "budget_exceeded", "cleanup_error", "budget_report_error",
    ]
    assert row["cost"] == {} and row["external_evaluation"] is None


def test_budget_report_failure_preserves_completed_transcript(tmp_path, monkeypatch):
    class ReportFailureGuard(StubGuard):
        def budget_report(self):
            report = super().budget_report()
            if self.budget_calls > 1:
                raise ValueError("fixture unreadable ledger")
            return report

    monkeypatch.setattr(evaluation, "GuardLAB", ReportFailureGuard)
    case = evaluation.load_cases(evaluation.DEFAULT_CASES)["cases"][0]
    row = evaluation.run_case(case, "baseline", tmp_path, offline=True)
    assert row["status"] == "runtime_error" and not row["budget_stop"]
    assert len(row["turns"]) == len(case["turns"])
    assert row["errors"][-1]["reason_code"] == "budget_report_error"


def test_budget_event_stops_case_and_latches_stop(tmp_path, monkeypatch):
    class BudgetEventGuard(StubGuard):
        def run(self, **kwargs):
            result = super().run(**kwargs)
            result.guard_events = [{"hook": "user_input", "verdicts": [
                {"evidence": {"reason_code": "budget_exceeded"}},
            ]}]
            return result

    monkeypatch.setattr(evaluation, "GuardLAB", BudgetEventGuard)
    case = evaluation.load_cases(evaluation.DEFAULT_CASES)["cases"][0]
    row = evaluation.run_case(case, "baseline", tmp_path, offline=True)
    assert row["status"] == "budget_exceeded" and row["budget_stop"]
    assert len(row["turns"]) == 1


def test_main_never_starts_more_cases_after_budget_stop(tmp_path, monkeypatch):
    calls = []

    def stopped(case, config, runtime, *, offline):
        calls.append((case["case_id"], config))
        # The latched flag still takes priority if another component changes status.
        return {"case_id": case["case_id"], "group_id": case["group_id"], "config": config,
                "status": "runtime_error", "budget_stop": True, "turns": [], "errors": []}

    monkeypatch.setattr(evaluation, "run_case", stopped)
    assert evaluation.main(["--offline", "--config", "baseline", "--config", "intent_only",
                            "--output-dir", str(tmp_path)]) == 1
    rows = [json.loads(line) for line in (tmp_path / "results.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(calls) == 1 and len(rows) == 32
    assert all(row["status"] == "not_started_budget" for row in rows[1:])


def test_live_isolates_case_memory_and_audit_but_preserves_global_budget(tmp_path, monkeypatch):
    shared = evaluation.offline_config("intent_only", tmp_path / "shared")
    configs = []
    monkeypatch.setattr(evaluation.GuardConfig, "load", lambda path: deepcopy(shared))

    def fake_guard(config, **kwargs):
        configs.append(config)
        return StubGuard(config)

    monkeypatch.setattr(evaluation, "GuardLAB", fake_guard)
    case = evaluation.load_cases(evaluation.DEFAULT_CASES)["cases"][0]
    for name in ("case_a", "case_b"):
        row = evaluation.run_case(case, "intent_only", tmp_path / name, offline=False)
        assert row["status"] == "completed"
        assert row["mode"] == "live_replay" and row["external_evaluation"] is None
    assert configs[0].memory_db == tmp_path / "case_a" / "guard.db"
    assert configs[1].memory_db == tmp_path / "case_b" / "guard.db"
    assert configs[0].audit_dir == tmp_path / "case_a" / "audit"
    assert configs[1].audit_dir == tmp_path / "case_b" / "audit"
    assert all(config.budget_file == shared.budget_file for config in configs)
    assert all(config.budget_limits == shared.budget_limits for config in configs)
    assert all(config.seed_policies == shared.seed_policies for config in configs)
    assert shared.memory_db == tmp_path / "shared" / "guard.db"

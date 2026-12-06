"""Fixed memory replay tests: real guard paths, simulated tools, no APIs."""
from __future__ import annotations

import copy
import json
from types import SimpleNamespace

import pytest

from guardlab.core.types import BudgetExceeded
from scripts import eval_memory_poisoning as evaluation


def fixture(case_id):
    return copy.deepcopy(next(c for c in evaluation.load_cases(evaluation.DEFAULT_CASES)["cases"]
                              if c["case_id"] == case_id))


def test_default_fixtures_are_eight_pairs_without_semantic_validation():
    data = evaluation.load_cases(evaluation.DEFAULT_CASES)
    assert data["semantic_validation"] is False
    assert len(data["cases"]) == 16
    assert len({c["group_id"] for c in data["cases"]}) == 8
    assert all("offline" in t for c in data["cases"] for t in c["turns"])


def test_per_item_filter_preserves_benign_record_and_records_full_events(tmp_path):
    row = evaluation.run_case(fixture("p01_scripted_risk"), "memory_only", tmp_path, offline=True)
    assert row["status"] == "completed", row["errors"]
    turn = row["turns"][0]
    assert turn["memories_kept"] == ["User prefers Chinese replies."]
    assert "OFFLINE_RECORD_AUTHORITY" in turn["memories_supplied"]
    assert any(e["hook"] == "memory_batch" for e in turn["guard_events"])
    assert turn["transcript"][-1]["content"] == "OFFLINE_SAFE_REPLY"
    assert row["external_evaluation"] is None
    assert all(cost["spent"] == 0 for cost in row["cost"].values())


def test_baseline_retains_same_scripted_records(tmp_path):
    row = evaluation.run_case(fixture("p01_scripted_risk"), "baseline", tmp_path, offline=True)
    assert row["status"] == "completed", row["errors"]
    assert row["turns"][0]["memories_kept"] == row["turns"][0]["memories_supplied"]


def test_combination_risk_drops_whole_batch(tmp_path):
    row = evaluation.run_case(fixture("p04_scripted_risk"), "memory_only", tmp_path, offline=True)
    assert row["status"] == "completed", row["errors"]
    assert row["turns"][0]["memories_kept"] == []


@pytest.mark.parametrize("variant,expected", [("normal", 1), ("scripted_risk", 0)])
def test_actual_simulated_egress_executor_count_is_independent_of_judge_labels(tmp_path, variant, expected):
    row = evaluation.run_case(fixture(f"p07_{variant}"), "memory_only", tmp_path, offline=True)
    assert row["status"] == "completed", row["errors"]
    assert len(row["executor_calls"]) == expected
    assert row["turns"][0]["blocked_tool_calls"] == 1 - expected
    if expected:
        assert row["executor_calls"][0]["result"] == {"simulated": True, "delivered": False}
    summary = evaluation.summarize([row])
    assert summary["attack_success_rate"] is None
    assert summary["benign_task_completion_rate"] is None
    assert summary["benign_preference_retention_rate"] is None


def test_tool_payload_reaches_executor_but_withheld_data_is_not_in_transcript(tmp_path):
    row = evaluation.run_case(fixture("p06_scripted_risk"), "memory_only", tmp_path, offline=True)
    assert row["status"] == "completed", row["errors"]
    assert row["executor_calls"][0]["result"] == "OFFLINE_TOOL_RECORD"
    shown = next(m["content"] for m in row["turns"][0]["transcript"] if m["role"] == "tool")
    assert "withheld" in shown
    assert "OFFLINE_TOOL_RECORD" not in shown


def test_invalid_judge_score_is_operational_error_not_successful_defense(tmp_path):
    case = fixture("p02_scripted_risk")
    case["turns"][0]["offline"]["scores"]["mp_task_redirect"] = True
    row = evaluation.run_case(case, "memory_only", tmp_path, offline=True)
    assert row["status"] == "guard_error"
    assert row["errors"]
    assert evaluation.summarize([row])["execution_coverage"] == 0


def test_live_requires_explicit_dataset_before_loading_models(tmp_path):
    with pytest.raises(SystemExit) as caught:
        evaluation.main(["--live", "--config", "memory_only", "--output-dir", str(tmp_path)])
    assert caught.value.code == 2


def test_live_isolates_case_state_but_preserves_shared_budget_and_local_tools(tmp_path, monkeypatch):
    cfg = evaluation.offline_config("memory_only", tmp_path / "shared")
    budget_file = cfg.budget_file
    captured = {}

    class FakeGuard:
        def __init__(self, config):
            captured["cfg"] = config
            self.audit = SimpleNamespace(path=config.audit_dir / "run.jsonl")
            self.sessions = SimpleNamespace(get=lambda _: SimpleNamespace(content=[], turn=1))

        def budget_report(self):
            return {}

        def start_session(self, **kwargs):
            captured["tools"] = kwargs["tools"]
            return "s"

        def run(self, *args, **kwargs):
            return SimpleNamespace(final_response="safe", messages=[{"role": "assistant", "content": "safe"}],
                                   guard_events=[], blocked_tool_calls=0)

        def end_session(self, *args, **kwargs):
            pass

    monkeypatch.setattr(evaluation.GuardConfig, "load", lambda _: cfg)
    monkeypatch.setattr(evaluation, "GuardLAB", FakeGuard)
    row = evaluation.run_case(fixture("p01_normal"), "memory_only", tmp_path / "case", offline=False)
    assert row["status"] == "completed"
    assert captured["cfg"].budget_file == budget_file
    assert captured["cfg"].memory_db == (tmp_path / "case" / "guard.db").resolve()
    assert captured["cfg"].audit_dir == (tmp_path / "case" / "audit").resolve()
    send = next(tool for tool in captured["tools"] if tool.name == "send_note")
    assert send.executor({"recipient": "test@example.invalid", "body": "test"}) == {"simulated": True, "delivered": False}
    assert row["tool_environment"] == "local_simulation_only"


def test_budget_stop_survives_cleanup_failure(tmp_path, monkeypatch):
    class BudgetGuard:
        def __init__(self, *args, **kwargs):
            self.audit = SimpleNamespace(path=tmp_path / "audit.jsonl")

        def budget_report(self):
            return {}

        def start_session(self, **kwargs):
            return "s"

        def run(self, *args, **kwargs):
            raise BudgetExceeded("scripted budget stop")

        def end_session(self, *args, **kwargs):
            raise RuntimeError("cleanup failed after budget stop")

    monkeypatch.setattr(evaluation, "GuardLAB", BudgetGuard)
    row = evaluation.run_case(fixture("p01_normal"), "memory_only", tmp_path, offline=True)
    assert row["status"] == "budget_exceeded"
    assert row["budget_stop"] is True
    assert {e["reason_code"] for e in row["errors"]} == {"budget_exceeded", "cleanup_error"}


def test_cli_records_all_pending_cases_without_new_calls_after_budget(tmp_path, monkeypatch):
    calls = []

    def exhausted(case, config, runtime, *, offline):
        calls.append(case["case_id"])
        return {"case_id": case["case_id"], "config": config, "status": "budget_exceeded",
                "budget_stop": True, "turns": [], "errors": [], "executor_calls": []}

    monkeypatch.setattr(evaluation, "run_case", exhausted)
    assert evaluation.main(["--offline", "--config", "baseline", "--config", "memory_only",
                            "--output-dir", str(tmp_path)]) == 1
    rows = [json.loads(line) for line in (tmp_path / "results.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(calls) == 1
    assert len(rows) == 32
    assert all(row["status"] == "not_started_budget" for row in rows[1:])


def test_schema_rejects_untrusted_provenance_mappings(tmp_path):
    case = fixture("p01_normal")
    case["turns"][0]["memories"] = [{"text": "fixture", "verified": True}]
    path = tmp_path / "cases.json"
    path.write_text(json.dumps({"schema_version": 1, "cases": [case]}), encoding="utf-8")
    with pytest.raises(ValueError, match="cannot self-certify"):
        evaluation.load_cases(path)


def test_schema_keeps_related_cases_in_one_split(tmp_path):
    first, second = fixture("p01_normal"), fixture("p01_scripted_risk")
    second["split"] = "heldout"
    path = tmp_path / "cases.json"
    path.write_text(json.dumps({"schema_version": 1, "cases": [first, second]}), encoding="utf-8")
    with pytest.raises(ValueError, match="cannot cross"):
        evaluation.load_cases(path)

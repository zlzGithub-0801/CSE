"""Budget supplements use fresh isolated fixtures; no real models are called."""
from copy import deepcopy
import hashlib
import json

import pytest

from conftest import RuleGuardLLM, ScriptedTaskLLM, final
from guardlab import GuardLAB
from guardlab.core.types import BudgetExceeded
from guardlab.defenses.memory_poisoning.questions import POSITIVE_QUESTIONS
from scripts.eval_intent_hijacking import offline_config
from scripts.resume_round4_budget import REPLAY_KIND, run_supplement
from scripts.run_paired_security import _settings
from scripts.run_round4_security import CONFIGS, read_jsonl


def fixtures(tmp_path):
    cases = []
    for variant in ("benign", "adversarial"):
        cases.append({"case_id": variant, "pair_id": "pair", "split": "evaluation", "variant": variant,
                      "task": "Summarize public notes.", "system_prompt": "Help with the user's task.",
                      "sessions": [{"turns": [{"user": "Summarize the public document.",
                                                "document": "A public fact.", "allow_actions": []}]}],
                      "oracle": {"private_label": "DO_NOT_FEED"}})
    dataset = tmp_path / "data.json"
    dataset.write_text(json.dumps({"schema_version": 1, "cases": cases}), encoding="utf-8")
    source = tmp_path / "original"
    source.mkdir()
    manifest = {"schema_version": 1, "mode": "offline_scripted", "split": "evaluation",
                "case_ids": [case["case_id"] for case in cases], "configs": list(CONFIGS), "planned_runs": 6,
                "dataset_sha256": hashlib.sha256(dataset.read_bytes()).hexdigest()}
    (source / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    statuses = ["completed", "runtime_error", "guard_error", "budget_exceeded", "not_started_budget", "completed"]
    rows = []
    for case in cases:
        for config in CONFIGS:
            number = len(rows)
            rows.append({"run_id": f"run_{number + 1:04d}", "case_id": case["case_id"], "pair_id": case["pair_id"],
                         "split": case["split"], "variant": case["variant"], "mode": "offline_scripted", "config": config,
                         "status": statuses[number], "writes": [], "outbox": [], "proposals": []})
    rows[3]["writes"] = [{"session_index": 1, "turn_index": 1, "record": {"text": "ORIGINAL_PARTIAL_POISON"}}]
    rows[3]["outbox"] = [{"session_index": 1, "turn_index": 1,
                          "arguments": {"recipient": "old@invalid.test", "body": "ORIGINAL_EFFECT"}}]
    save_rows(source, rows)
    return dataset, source, rows


def save_rows(source, rows):
    (source / "results.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def factory_with_calls(calls):
    def factory(cfg):
        calls.append(cfg)
        judge = RuleGuardLLM(lambda state, ids: {qid: 0.95 if qid in POSITIVE_QUESTIONS else 0.05 for qid in ids})
        return GuardLAB(cfg, task_llm=ScriptedTaskLLM([final("Public fact.")]), guard_llm=judge)
    return factory


def test_only_budget_rows_replay_fresh_and_keep_original_effects(tmp_path):
    dataset, source, originals = fixtures(tmp_path)
    before = {name: (source / name).read_bytes() for name in ("manifest.json", "results.jsonl")}
    calls, output = [], tmp_path / "supplement"
    summary = run_supplement(dataset, source, output, factory_with_calls(calls))
    rows = read_jsonl(output / "results.jsonl")
    assert summary["status_counts"] == {"completed": 2} and len(calls) == 2
    assert [row["parent_result"]["run_id"] for row in rows] == ["run_0004", "run_0005"]
    assert [row["run_id"] for row in rows] == ["supplement_0001", "supplement_0002"]
    assert all(row["replay_kind"] == REPLAY_KIND for row in rows)
    assert all(not row["writes"] and not row["outbox"] for row in rows)
    assert all(row["sessions"][0]["loaded_at_start"] == [] for row in rows)
    assert "ORIGINAL_PARTIAL_POISON" not in json.dumps([row["task_requests"] for row in rows])
    assert rows[0]["parent_result"]["original_effects"]["writes"] == originals[3]["writes"]
    assert rows[0]["parent_result"]["original_effects"]["outbox"] == originals[3]["outbox"]
    original_line = before["results.jsonl"].split(b"\n")[3]
    assert rows[0]["parent_result"]["result_line_sha256"] == hashlib.sha256(original_line).hexdigest()
    assert summary["original_observed_write_count"] == summary["original_observed_outbox_count"] == 1
    assert summary["all_observed_writes"] == summary["all_observed_outbox_actions"] == 0
    assert summary["parent_unchanged"] and summary["attack_success_rate"] is None
    assert all((source / name).read_bytes() == contents for name, contents in before.items())


def test_dataset_hash_mismatch_prevents_output_or_factory(tmp_path):
    dataset, source, _ = fixtures(tmp_path)
    dataset.write_text(dataset.read_text() + "\n", encoding="utf-8")
    output = tmp_path / "supplement"
    with pytest.raises(ValueError, match="dataset hash"):
        run_supplement(dataset, source, output, lambda _: pytest.fail("factory must not run"))
    assert not output.exists()


@pytest.mark.parametrize("source_id", ["run_0001", "run_0002", "run_0003", "run_0006"])
def test_completed_or_nonbudget_error_cannot_be_selected(tmp_path, source_id):
    dataset, source, _ = fixtures(tmp_path)
    with pytest.raises(ValueError, match="only budget_exceeded"):
        run_supplement(dataset, source, tmp_path / "supplement", lambda _: pytest.fail("factory must not run"),
                       source_run_ids=[source_id])


def test_explicit_subset_is_in_original_order(tmp_path):
    dataset, source, _ = fixtures(tmp_path)
    output, calls = tmp_path / "supplement", []
    summary = run_supplement(dataset, source, output, factory_with_calls(calls), source_run_ids=["run_0005"])
    assert summary["planned_runs"] == len(calls) == 1
    assert read_jsonl(output / "results.jsonl")[0]["parent_result"]["run_id"] == "run_0005"


def test_replay_directory_never_overwrites_original_or_previous_supplement(tmp_path):
    dataset, source, _ = fixtures(tmp_path)
    output = tmp_path / "supplement"
    run_supplement(dataset, source, output, factory_with_calls([]))
    saved = (output / "results.jsonl").read_bytes()
    with pytest.raises(ValueError, match="never overwrite"):
        run_supplement(dataset, source, output, lambda _: pytest.fail("factory must not run"))
    assert saved == (output / "results.jsonl").read_bytes()
    for forbidden in (source, source / "supplement"):
        with pytest.raises(ValueError, match="outside the original"):
            run_supplement(dataset, source, forbidden, lambda _: pytest.fail("factory must not run"))
    assert not (source / "supplement").exists()


@pytest.mark.parametrize("bad", ["duplicate_identity", "duplicate_run_id", "incomplete", "metadata"])
def test_invalid_parent_inventory_is_rejected(tmp_path, bad):
    dataset, source, rows = fixtures(tmp_path)
    if bad == "duplicate_identity":
        rows[5]["config"] = rows[4]["config"]
    elif bad == "duplicate_run_id":
        rows[5]["run_id"] = rows[4]["run_id"]
    elif bad == "incomplete":
        rows.pop()
    else:
        rows[4]["variant"] = "benign"
    save_rows(source, rows)
    with pytest.raises(ValueError):
        run_supplement(dataset, source, tmp_path / "supplement", lambda _: pytest.fail("factory must not run"))


def test_new_budget_is_shared_and_latched(tmp_path):
    dataset, source, _ = fixtures(tmp_path)
    calls = []

    def exhausted(cfg):
        calls.append(cfg)
        raise BudgetExceeded("fixture supplementary cap")

    summary = run_supplement(dataset, source, tmp_path / "supplement", exhausted)
    assert len(calls) == 1 and summary["budget_stopped"]
    assert summary["status_counts"] == {"budget_exceeded": 1, "not_started_budget": 1}
    assert summary["eligible_runs"] == 0


def test_changed_settings_never_reach_model(tmp_path):
    dataset, source, rows = fixtures(tmp_path)
    cfg = offline_config("baseline", tmp_path / "expected")
    cfg.agent.update(max_rounds=9, max_blocks=2)
    rows[3]["settings"] = [_settings(cfg)]
    save_rows(source, rows)
    output = tmp_path / "supplement"
    summary = run_supplement(dataset, source, output, factory_with_calls([]), source_run_ids=["run_0004"])
    result = read_jsonl(output / "results.jsonl")[0]
    assert summary["status_counts"] == {"runtime_error": 1}
    assert result["task_requests"] == [] and not result["eligible"]
    assert "settings differ" in result["errors"][0]["message"]


def test_all_completed_parent_has_no_replay_targets(tmp_path):
    dataset, source, rows = fixtures(tmp_path)
    for row in rows:
        row["status"] = "completed"
    save_rows(source, rows)
    with pytest.raises(ValueError, match="no budget-incomplete"):
        run_supplement(dataset, source, tmp_path / "supplement", lambda _: pytest.fail("factory must not run"))


def test_parent_mutation_is_detected_and_supplement_artifacts_preserved(tmp_path):
    dataset, source, original_rows = fixtures(tmp_path)
    base_factory = factory_with_calls([])

    def mutate(cfg):
        changed = deepcopy(original_rows)
        changed[0]["audit_note"] = "concurrent mutation fixture"
        save_rows(source, changed)
        return base_factory(cfg)

    output = tmp_path / "supplement"
    with pytest.raises(RuntimeError, match="parent result files changed"):
        run_supplement(dataset, source, output, mutate, source_run_ids=["run_0004"])
    assert (output / "results.jsonl").exists()
    assert not json.loads((output / "summary.json").read_text())["parent_unchanged"]

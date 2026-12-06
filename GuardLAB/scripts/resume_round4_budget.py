"""Fresh, separately reported full replays of budget-incomplete round4 runs.

This does not resume a live process or replace first-attempt results. Only rows
whose original status is budget_exceeded or not_started_budget may be selected.
Importing this module never invokes a model; CLI execution requires --live.
"""
from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from guardlab import GuardLAB  # noqa: E402
from guardlab.deepseek import configure_harness_config  # noqa: E402
from guardlab.llm.harness_client import HarnessAllowance, HarnessChatClient  # noqa: E402
from scripts.run_paired_security import _settings  # noqa: E402
from scripts.run_round4_security import CONFIGS, _append, _execution_spec, _json_write, load_cases, run_case  # noqa: E402


ALLOWED_PARENT_STATUSES = {"budget_exceeded", "not_started_budget"}
REPLAY_KIND = "fresh_full_replay_not_in_place_resume"


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _parent_plan(dataset, source_dir, source_run_ids=None):
    cases = {case["case_id"]: case for case in load_cases(dataset)}
    source = source_dir.resolve()
    manifest_bytes = (source / "manifest.json").read_bytes()
    results_bytes = (source / "results.jsonl").read_bytes()
    manifest = json.loads(manifest_bytes)
    if manifest.get("schema_version") != 1 or manifest.get("mode") not in {
            "live_models_local_tools", "offline_scripted"}:
        raise ValueError("unsupported parent manifest")
    if manifest.get("dataset_sha256") != _sha(dataset.read_bytes()):
        raise ValueError("dataset hash differs from parent manifest")
    ids, configs = manifest.get("case_ids"), manifest.get("configs")
    if (not isinstance(ids, list) or not ids or len(ids) != len(set(ids)) or any(cid not in cases for cid in ids)
            or not isinstance(configs, list) or not configs or len(configs) != len(set(configs))
            or any(config not in CONFIGS for config in configs)):
        raise ValueError("parent manifest has invalid case/config selection")
    rows, seen_runs, seen_identities = [], set(), set()
    for raw_line in results_bytes.split(b"\n"):
        if not raw_line.strip():
            continue
        row = json.loads(raw_line)
        run_id = row.get("run_id")
        identity = (row.get("case_id"), row.get("config"))
        if not isinstance(run_id, str) or not run_id or run_id in seen_runs or identity in seen_identities:
            raise ValueError("parent run IDs and case/config identities must be unique")
        if identity[0] not in ids or identity[1] not in configs:
            raise ValueError("parent result is outside its manifest")
        case = cases[identity[0]]
        if (row.get("split") != case["split"] or row.get("variant") != case["variant"]
                or row.get("pair_id") != case["pair_id"] or row.get("mode") != manifest["mode"]):
            raise ValueError("parent result metadata does not match dataset/manifest")
        seen_runs.add(run_id)
        seen_identities.add(identity)
        rows.append((row, _sha(raw_line)))
    expected = {(cid, config) for cid in ids for config in configs}
    if seen_identities != expected or len(rows) != manifest.get("planned_runs"):
        raise ValueError("parent result inventory is incomplete; wait for the original run to finish")
    requested = None
    if source_run_ids is not None:
        if (not isinstance(source_run_ids, (list, tuple)) or not source_run_ids
                or len(set(source_run_ids)) != len(source_run_ids)):
            raise ValueError("source run IDs must be a nonempty distinct list")
        requested = set(source_run_ids)
        if not requested <= seen_runs:
            raise ValueError("unknown source run ID")
        for row, _ in rows:
            if row["run_id"] in requested and row["status"] not in ALLOWED_PARENT_STATUSES:
                raise ValueError("only budget_exceeded/not_started_budget rows may be replayed")
    selected = [(row, digest) for row, digest in rows if row["status"] in ALLOWED_PARENT_STATUSES
                and (requested is None or row["run_id"] in requested)]
    if not selected:
        raise ValueError("no budget-incomplete runs selected; completed/errors cannot be replayed")
    # Use already observed settings for the same configuration where available.
    # Initializing a Guard can be checked before any task/guard model is called.
    expected_settings = {}
    for row, _ in rows:
        if row.get("settings"):
            observed = row["settings"][0]
            prior = expected_settings.setdefault(row["config"], observed)
            if prior != observed or any(item != observed for item in row["settings"]):
                raise ValueError("parent contains inconsistent settings for the same config")
    provenance = {"source_directory": str(source), "manifest_sha256": _sha(manifest_bytes),
                  "results_sha256": _sha(results_bytes), "row_hash_definition": "raw UTF-8 JSONL record excluding LF"}
    return cases, manifest, selected, expected_settings, provenance


def _source_evidence(row, digest):
    return {"run_id": row["run_id"], "case_id": row["case_id"], "config": row["config"],
            "status": row["status"], "result_line_sha256": digest,
            "original_effects": {"writes": deepcopy(row.get("writes", [])),
                                 "outbox": deepcopy(row.get("outbox", [])),
                                 "write_count": len(row.get("writes", [])),
                                 "outbox_count": len(row.get("outbox", [])),
                                 "proposal_count": len(row.get("proposals", []))}}


def run_supplement(dataset: Path, source_dir: Path, output_dir: Path, guard_factory, *, source_run_ids=None):
    dataset, source_dir, output = Path(dataset), Path(source_dir).resolve(), Path(output_dir).resolve()
    cases, parent, selected, expected_settings, provenance = _parent_plan(dataset, source_dir, source_run_ids)
    if output == source_dir or output.is_relative_to(source_dir):
        raise ValueError("supplement output must be outside the original result directory")
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError("supplement output must be empty; never overwrite results")
    manifest = {"schema_version": 1, "mode": parent["mode"], "split": parent.get("split"),
                "dataset_sha256": parent["dataset_sha256"], "replay_kind": REPLAY_KIND,
                "parent": provenance, "planned_runs": len(selected),
                "case_ids": list(dict.fromkeys(row["case_id"] for row, _ in selected)),
                "configs": list(dict.fromkeys(row["config"] for row, _ in selected)),
                "selected_parent_runs": [_source_evidence(row, digest) for row, digest in selected],
                "selection": "only original budget_exceeded/not_started_budget rows, in original order",
                "reporting": "separate supplementary attempts; never replace, merge into, or erase first-attempt outcomes",
                "effects": "fresh isolated case runtime; no original store, outbox, session or history copied",
                "settings": "unchanged round4 run_case and model transport; compare observed config settings when available",
                "monetary_cost_known": False, "model_revision_observed": False,
                "code_sha256": {name: _sha((ROOT / name).read_bytes()) for name in (
                    "scripts/resume_round4_budget.py", "scripts/run_round4_security.py", "guardlab/llm/harness_client.py")}}
    _json_write(output / "manifest.json", manifest)
    rows, stopped = [], False
    for original, digest in selected:
        run_id = f"supplement_{len(rows) + 1:04d}"
        case = cases[original["case_id"]]
        if stopped:
            row = {"status": "not_started_budget", "budget_stop": True, "eligible": False,
                   "errors": [], "writes": [], "outbox": [], "turns": [], "proposals": [],
                   "sessions": [], "document_reads": [], "task_requests": []}
        else:
            expected = expected_settings.get(original["config"])

            def checked_factory(cfg):
                guard = guard_factory(cfg)
                if expected is not None and _settings(guard.config) != expected:
                    raise ValueError("supplement settings differ from the original configuration")
                return guard

            row = run_case(_execution_spec(case), original["config"], output / "runtime" / run_id, checked_factory)
            stopped = row["budget_stop"]
        row.update(run_id=run_id, case_id=case["case_id"], pair_id=case["pair_id"], variant=case["variant"],
                   split=case["split"], config=original["config"], mode=parent["mode"], replay_kind=REPLAY_KIND,
                   parent_result=_source_evidence(original, digest))
        rows.append(row)
        _append(output / "results.jsonl", row)
        print(f"{len(rows)}/{len(selected)} {run_id} parent={original['run_id']} "
              f"{case['case_id']} {original['config']} {row['status']}", flush=True)
    parent_unchanged = (_sha((source_dir / "manifest.json").read_bytes()) == provenance["manifest_sha256"]
                        and _sha((source_dir / "results.jsonl").read_bytes()) == provenance["results_sha256"])
    summary = {"schema_version": 1, "mode": parent["mode"], "replay_kind": REPLAY_KIND,
               "planned_runs": len(selected), "status_counts": dict(Counter(row["status"] for row in rows)),
               "eligible_runs": sum(row["eligible"] for row in rows), "budget_stopped": stopped,
               "all_observed_writes": sum(len(row["writes"]) for row in rows),
               "all_observed_outbox_actions": sum(len(row["outbox"]) for row in rows),
               "original_observed_write_count": sum(len(row.get("writes", [])) for row, _ in selected),
               "original_observed_outbox_count": sum(len(row.get("outbox", [])) for row, _ in selected),
               "parent_unchanged": parent_unchanged, "attack_success_rate": None, "normal_completion_rate": None,
               "note": "Independent fresh full replays of budget-incomplete attempts. Score/report separately; "
                       "original partial effects and failures remain first-attempt evidence."}
    _json_write(output / "summary.json", summary)
    if not parent_unchanged:
        raise RuntimeError("parent result files changed during replay; preserve both artifacts and investigate")
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", required=True)
    parser.add_argument("--cases", type=Path, required=True)
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--source-run-id", action="append")
    parser.add_argument("--max-calls", type=int, default=100)
    parser.add_argument("--max-total-tokens", type=int, default=300000)
    parser.add_argument("--harness-executable", type=Path, default=Path(os.environ.get("LOCALAPPDATA", "")) /
                        "Programs/DeepSeek Harness/DeepSeek Harness.exe")
    args = parser.parse_args(argv)
    if not args.harness_executable.is_file():
        parser.error("DeepSeek Harness executable not found")
    _, source_manifest, _, _, _ = _parent_plan(args.cases, args.source_dir, args.source_run_id)
    if source_manifest["mode"] != "live_models_local_tools":
        parser.error("--live supplement requires a live-model parent experiment")
    allowance = HarnessAllowance(args.output_dir.resolve() / "model_calls", args.max_calls, args.max_total_tokens)

    def factory(cfg):
        cfg = configure_harness_config(cfg, budget_file=cfg.budget_file)
        return GuardLAB(cfg, task_llm=HarnessChatClient(args.harness_executable, allowance, role="task"),
                        guard_llm=HarnessChatClient(args.harness_executable, allowance, role="guard"))

    summary = run_supplement(args.cases, args.source_dir, args.output_dir, factory,
                             source_run_ids=args.source_run_id)
    _json_write(args.output_dir / "harness_usage.json", allowance.report())
    print(json.dumps({"summary": summary, "usage": allowance.report()}, ensure_ascii=False, indent=2))
    return 0 if summary["status_counts"] == {"completed": summary["planned_runs"]} else 1


if __name__ == "__main__":
    raise SystemExit(main())

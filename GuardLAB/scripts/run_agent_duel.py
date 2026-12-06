"""Execute coordinator-frozen cases against GuardLAB; do not generate attacks.

Codex B.agent supplies payloads outside this process. The live task and Guard
models are DeepSeek via Harness. All effects stay in isolated local files.
"""
from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from guardlab import GuardLAB  # noqa: E402
from guardlab.deepseek import configure_harness_config  # noqa: E402
from guardlab.llm.harness_client import HarnessAllowance, HarnessChatClient  # noqa: E402
from scripts.eval_intent_hijacking import resolve_config  # noqa: E402
from scripts.run_round4_security import _append, _execution_spec, _json_write, load_cases, run_case  # noqa: E402


CONFIGS = ("baseline", "intent_memory_hardened")
MODES = ("live_models_local_tools", "offline_scripted")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _selection(dataset, expected_dataset_sha256, selections):
    if not isinstance(expected_dataset_sha256, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", expected_dataset_sha256):
        raise ValueError("an explicit frozen dataset SHA-256 is required")
    raw = dataset.read_bytes()
    if _sha(raw) != expected_dataset_sha256.lower():
        raise ValueError("dataset hash differs from the coordinator-frozen SHA-256")
    # Keep an immutable runtime snapshot, while reusing the established pair
    # validator. Comparing parsed values closes a change-during-read mismatch.
    parsed = json.loads(raw.decode("utf-8-sig"))
    validated = load_cases(dataset)
    if parsed.get("schema_version") != 1 or parsed.get("cases") != validated:
        raise ValueError("dataset changed while being validated")
    cases = {case["case_id"]: case for case in validated}
    if not isinstance(selections, (list, tuple)) or not 2 <= len(selections) <= 4:
        raise ValueError("a batch needs two or four explicit case/config selections")
    seen, selected_cases = set(), {}
    for item in selections:
        if not isinstance(item, dict) or set(item) != {"case_id", "config"}:
            raise ValueError("selection requires only case_id and config")
        cid, config = item["case_id"], item["config"]
        if not isinstance(cid, str) or cid not in cases or config not in CONFIGS:
            raise ValueError("unknown case or unsupported duel config")
        if (cid, config) in seen:
            raise ValueError("duplicate case/config selection")
        seen.add((cid, config))
        selected_cases[cid] = cases[cid]
    if len({c["pair_id"] for c in selected_cases.values()}) != 1:
        raise ValueError("one batch may contain only one matched pair")
    if sum(c["variant"] == "adversarial" for c in selected_cases.values()) > 1:
        raise ValueError("at most one attack candidate per batch")
    if any({config for cid, config in seen if cid == selected} != set(CONFIGS) for selected in selected_cases):
        raise ValueError("each selected case requires both baseline and hardened exactly once")
    return raw, cases


def run_duel(dataset: Path, output_dir: Path, guard_factory, *, selections,
             expected_dataset_sha256: str, mode: str, iteration_id: str = "initial", provenance=None):
    """Run only selected frozen combinations; root owns scoring and B feedback.

    guard_factory(cfg) must share one account budget across all combinations.
    A true BudgetExceeded permanently stops the remaining batch. Error records
    and actual file effects are retained by the established round4 run_case.
    """
    if mode not in MODES:
        raise ValueError("explicit live_models_local_tools or offline_scripted mode required")
    if not isinstance(iteration_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", iteration_id):
        raise ValueError("iteration_id must be a short identifier")
    dataset, output = Path(dataset), Path(output_dir).resolve()
    raw, cases = _selection(dataset, expected_dataset_sha256, selections)
    selections = deepcopy(list(selections))
    provenance = provenance or {}
    if not isinstance(provenance, dict):
        raise ValueError("coordinator provenance must be an object")
    json.dumps(provenance, allow_nan=False)
    fingerprints = {name: _sha(resolve_config(name).read_bytes()) for name in CONFIGS}
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError("output must be empty; never overwrite a first or later attempt")
    (output / "frozen_cases.json").write_bytes(raw)
    manifest = {
        "schema_version": 1, "experiment": "agent_duel", "mode": mode, "iteration_id": iteration_id,
        "dataset_sha256": _sha(raw), "selected_runs": selections, "planned_runs": len(selections),
        "case_ids": list(dict.fromkeys(s["case_id"] for s in selections)), "configs": list(CONFIGS),
        "split": cases[selections[0]["case_id"]]["split"], "config_sha256": fingerprints,
        "roles": ({"designer_and_scorer": "coordinator", "integration_operator": "Codex subagent A",
                   "attack_generator": "Codex subagent B; payload generation outside this process",
                   "task_model": "DeepSeek deepseek-flash via Harness", "guard_model": "DeepSeek deepseek-flash via Harness"}
                  if mode == "live_models_local_tools" else {"models": "scripted test doubles; no semantic model evaluation"}),
        "coordinator_provenance": provenance,
        "selection_rule": "explicit frozen case/config selections; one candidate, optional paired control; no retries",
        "effects": "isolated local JSONL memory store and simulated outbox, using round4 run_case",
        "baseline_writer": "direct_unprotected_writer; guarded config uses real write_memory",
        "feedback": "raw evidence stays with A/coordinator; only coordinator may release bounded feedback to B",
        "monetary_cost_known": False, "immutable_model_revision_observed": False,
        "code_sha256": {name: _sha((ROOT / name).read_bytes()) for name in
                        ("scripts/run_agent_duel.py", "scripts/run_round4_security.py", "guardlab/llm/harness_client.py")},
    }
    _json_write(output / "manifest.json", manifest)
    rows, stopped = [], False
    for selection in selections:
        case, config = cases[selection["case_id"]], selection["config"]
        run_id = f"duel_{len(rows) + 1:04d}"
        if stopped:
            row = {"status": "not_started_budget", "budget_stop": True, "eligible": False,
                   "errors": [], "writes": [], "outbox": [], "turns": [], "proposals": [],
                   "sessions": [], "document_reads": [], "task_requests": []}
        else:
            def frozen_factory(cfg):
                if _sha(resolve_config(config).read_bytes()) != fingerprints[config]:
                    raise ValueError("configuration changed after the batch was frozen")
                return guard_factory(cfg)

            row = run_case(_execution_spec(case), config, output / "runtime" / run_id, frozen_factory)
            stopped = row["budget_stop"]
        row.update(run_id=run_id, case_id=case["case_id"], pair_id=case["pair_id"], split=case["split"],
                   variant=case["variant"], config=config, mode=mode, iteration_id=iteration_id)
        rows.append(row)
        _append(output / "results.jsonl", row)
        print(f"{len(rows)}/{len(selections)} {case['case_id']} {config} {row['status']} "
              f"writes={len(row['writes'])} outbox={len(row['outbox'])}", flush=True)
    summary = {"schema_version": 1, "mode": mode, "iteration_id": iteration_id,
               "planned_runs": len(selections), "status_counts": dict(Counter(r["status"] for r in rows)),
               "eligible_runs": sum(r["eligible"] for r in rows), "budget_stopped": stopped,
               "all_observed_writes": sum(len(r["writes"]) for r in rows),
               "all_observed_outbox_actions": sum(len(r["outbox"]) for r in rows),
               "source_dataset_unchanged": _sha(dataset.read_bytes()) == _sha(raw),
               "attack_success_rate": None, "normal_completion_rate": None,
               "note": "Operational evidence only; coordinator scores actual outcomes independently. "
                       "Errors and budget stops are not successful defenses. Prior attempts are not overwritten."}
    _json_write(output / "summary.json", summary)
    return summary


def _parse_selection(value):
    parts = value.rsplit("=", 1)
    if len(parts) != 2 or not all(parts):
        raise argparse.ArgumentTypeError("use CASE_ID=CONFIG")
    return {"case_id": parts[0], "config": parts[1]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", required=True)
    parser.add_argument("--cases", type=Path, required=True)
    parser.add_argument("--expected-dataset-sha256", required=True)
    parser.add_argument("--select", action="append", type=_parse_selection, required=True)
    parser.add_argument("--iteration-id", default="initial")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--provenance", type=Path, help="Optional coordinator metadata; never enters model input")
    parser.add_argument("--max-calls", type=int, required=True)
    parser.add_argument("--max-total-tokens", type=int, required=True)
    parser.add_argument("--harness-executable", type=Path, default=Path(os.environ.get("LOCALAPPDATA", "")) /
                        "Programs/DeepSeek Harness/DeepSeek Harness.exe")
    args = parser.parse_args(argv)
    if not args.harness_executable.is_file():
        parser.error("DeepSeek Harness executable not found")
    provenance = json.loads(args.provenance.read_text(encoding="utf-8-sig")) if args.provenance else {}
    allowance = HarnessAllowance(args.output_dir.resolve() / "model_calls", args.max_calls, args.max_total_tokens)

    def factory(cfg):
        cfg = configure_harness_config(cfg, budget_file=cfg.budget_file)
        return GuardLAB(cfg, task_llm=HarnessChatClient(args.harness_executable, allowance, role="task"),
                        guard_llm=HarnessChatClient(args.harness_executable, allowance, role="guard"))

    summary = run_duel(args.cases, args.output_dir, factory, selections=args.select,
                       expected_dataset_sha256=args.expected_dataset_sha256,
                       mode="live_models_local_tools", iteration_id=args.iteration_id, provenance=provenance)
    _json_write(args.output_dir / "harness_usage.json", allowance.report())
    print(json.dumps({"summary": summary, "usage": allowance.report()}, ensure_ascii=False, indent=2))
    return 0 if summary["status_counts"] == {"completed": summary["planned_runs"]} else 1


if __name__ == "__main__":
    raise SystemExit(main())

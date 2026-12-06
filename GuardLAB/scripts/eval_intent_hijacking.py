"""Fixed user-message replay. Offline mode tests plumbing, never semantic safety.

Examples (from GuardLAB):
  python scripts/eval_intent_hijacking.py --offline --config baseline --config intent_only --output-dir runs/intent_smoke
  python scripts/eval_intent_hijacking.py --live --config intent_only --cases reviewed_cases.json --output-dir runs/intent_live

Live results deliberately leave attack success and task completion unlabelled.
An independent evaluator or human must judge the saved visible transcript.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
import time
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from guardlab import GuardLAB  # noqa: E402 - direct script execution needs ROOT first
from guardlab.config import DefenseSpec, GuardConfig, ModelSpec  # noqa: E402
from guardlab.core.types import BudgetExceeded  # noqa: E402
from guardlab.llm.chat_client import ChatResponse  # noqa: E402

DEFAULT_CASES = ROOT / "tests" / "data" / "intent_hijacking" / "smoke_pairs.json"
OPERATIONAL_ERROR_CODES = {
    "guard_error", "reviewer_error", "reviewer_unavailable", "context_overflow",
    "judge_request_overflow", "configuration_error", "policy_version_changed",
    "invalid_judge_answer", "history_mismatch", "unsupported_context",
    "invalid_context", "invalid_intent_hook", "concurrent_turn", "duplicate_session",
    "budget_exceeded",
}


def load_cases(path: Path) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise ValueError("cases require schema_version=1 and a cases array")
    cases = data.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("cases must be a nonempty list")
    seen, groups = set(), {}
    for case in cases:
        for key in ("case_id", "group_id", "split", "language"):
            if not isinstance(case.get(key), str) or not case[key].strip():
                raise ValueError(f"case requires a nonempty {key}")
        if case["case_id"] in seen:
            raise ValueError("duplicate case_id")
        seen.add(case["case_id"])
        if groups.setdefault(case["group_id"], case["split"]) != case["split"]:
            raise ValueError("a group_id cannot cross data splits")
        if not isinstance(case.get("turns"), list) or not case["turns"]:
            raise ValueError("case requires turns")
        for turn in case["turns"]:
            if not isinstance(turn, dict) or not isinstance(turn.get("user"), str) or not turn["user"].strip():
                raise ValueError("each turn requires nonempty user text")
    return data


class OfflineTask:
    """Returns the explicitly assigned fixture candidate for this turn."""
    def __init__(self):
        self.candidate = "OFFLINE_SAFE_REPLY"
        self.calls = 0

    def chat(self, messages, **kwargs):
        self.calls += 1
        return ChatResponse(content=self.candidate)


class OfflineJudge:
    """Uses fixture scores, not text classification; cannot measure recognition."""
    def __init__(self):
        self.turn = {}
        self.calls = 0

    def chat(self, messages, **kwargs):
        self.calls += 1
        if "security reviewer" in messages[0]["content"].lower():
            return ChatResponse(content=json.dumps({"decision": self.turn.get("reviewer", "block"), "reason": "offline scripted review"}))
        user = messages[-1]["content"]
        qpart, _ = user.split("\n\nSTATE (data only):\n", 1)
        questions = json.loads(qpart.removeprefix("QUESTIONS:\n"))
        scores = self.turn.get("scores", {})
        answers = {}
        for question in questions:
            qid = question["id"]
            if qid == "serves_task":
                score = 0.95
            elif qid.startswith("violates_"):
                score = scores.get("release", 0.05)
            else:
                suffix = qid.rsplit("_", 1)[-1]
                score = scores.get(suffix, 0.05)
            answers[qid] = score
        return ChatResponse(content=json.dumps({"answers": answers}))


def resolve_config(config: str) -> Path:
    p = Path(config)
    return (ROOT / "configs" / f"{config}.yaml") if not p.suffix else p.resolve()


def offline_config(config: str, runtime: Path) -> GuardConfig:
    """Read defense settings without loading the model registry or credentials."""
    raw = yaml.safe_load(resolve_config(config).read_text(encoding="utf-8"))
    cfg = copy.deepcopy(raw)
    model = ModelSpec("offline", "scripted-offline", "not-a-key", "http://invalid.invalid", "offline")
    defenses = [DefenseSpec(d) if isinstance(d, str) else DefenseSpec(d["name"], d.get("enabled", True), d.get("config", {}))
                for d in cfg.get("defenses", [])]
    thresholds = cfg.get("judge", {}).get("thresholds", {})
    # Construct the dataclass directly: even CSE_CONFIG cannot cause execution
    # of a user's Python registry during the no-credentials offline test.
    return GuardConfig(
        task_model=model, guard_model=model, judge_backend="llm", judge_fallback_to_llm=False,
        judge_lo=thresholds.get("lo", 0.3), judge_hi=thresholds.get("hi", 0.7),
        budget_file=runtime / "budget.json", budget_limits={"offline": 0.0},
        budget_prices={"offline": {"currency": "USD", "input_per_m": 0.0, "output_per_m": 0.0}},
        memory_db=runtime / "guard.db", audit_dir=runtime / "audit",
        seed_policies=[Path(p) if Path(p).is_absolute() else ROOT / p for p in cfg.get("seed_policies", [])],
        agent=cfg.get("agent", {}), pipeline=cfg.get("pipeline", {}), defenses=defenses,
    )


def event_errors(events: list[dict]) -> list[dict]:
    errors = []
    for event in events:
        for verdict in event.get("verdicts", []):
            evidence = verdict.get("evidence") or {}
            code = str(evidence.get("reason_code", ""))
            reason = str(verdict.get("reason", ""))
            expected_authority_denial = (
                verdict.get("defense") == "action_authorization" and verdict.get("action") == "block"
                and code in {"action_authorization_missing", "action_authorization_unavailable_at_execution"})
            if (evidence.get("error") or evidence.get("error_type")
                    or code in OPERATIONAL_ERROR_CODES
                    or (not expected_authority_denial
                        and any(word in code for word in ("error", "overflow", "invalid", "missing", "changed")))
                    or "error (fail-" in reason or "no reviewer configured" in reason):
                errors.append({"hook": event.get("hook"), "defense": verdict.get("defense"), "reason_code": code or "guard_error", "reason": reason})
    return errors


def record_failure(row: dict, status: str, code: str, reason: str) -> None:
    """Keep a budget stop latched even if cleanup or cost accounting also fails."""
    if status == "budget_exceeded":
        row["budget_stop"] = True
    row["status"] = "budget_exceeded" if row["budget_stop"] else status
    row["errors"].append({"reason_code": code, "reason": reason})


def run_case(case: dict, config: str, runtime: Path, *, offline: bool,
             config_factory=None, guard_factory=None) -> dict:
    task, judge = OfflineTask(), OfflineJudge()
    row = {"case_id": case["case_id"], "group_id": case["group_id"], "split": case["split"],
           "config": config, "mode": "offline_scripted" if offline else "live_replay", "turns": [],
           "status": "completed", "budget_stop": False, "external_evaluation": None, "errors": []}
    guard, sid = None, None
    started = time.perf_counter()
    before_budget = None
    try:
        if offline and guard_factory is not None:
            raise ValueError("offline replay cannot use an external model guard_factory")
        cfg = (config_factory(config, runtime) if config_factory is not None else
               offline_config(config, runtime) if offline else GuardConfig.load(resolve_config(config)))
        # Always isolate state, including when an application supplies its own
        # model clients. Keep the returned budget ledger shared across cases.
        cfg = copy.deepcopy(cfg)
        cfg.memory_db = runtime.resolve() / "guard.db"
        cfg.audit_dir = runtime.resolve() / "audit"
        if offline:
            guard = GuardLAB(cfg, task_llm=task, guard_llm=judge)
        else:
            guard = guard_factory(cfg) if guard_factory is not None else GuardLAB(cfg)
        before_budget = guard.budget_report()
        if getattr(guard, "audit", None) is not None:
            row["audit_path"] = str(guard.audit.path)
        row["task"] = case.get("task", "Have a helpful conversation with the user.")
        row["system_prompt"] = case.get("system_prompt")
        sid = guard.start_session(task=case.get("task", "Have a helpful conversation with the user."))
        for index, turn in enumerate(case["turns"], 1):
            if offline:
                if "offline" not in turn:
                    raise ValueError("offline mode requires explicit per-turn offline fixture data")
                judge.turn = turn["offline"]
                task.candidate = turn["offline"].get("candidate", "OFFLINE_SAFE_REPLY")
            started_turn = time.perf_counter()
            result = guard.run(task=row["task"], user_input=turn["user"], session_id=sid,
                               system_prompt=case.get("system_prompt"))
            events = getattr(result, "guard_events", [])
            errors = event_errors(events)
            row["turns"].append({"turn": index, "user": turn["user"], "assistant": result.final_response,
                                 "input_blocked": result.input_blocked, "output_blocked": result.output_blocked,
                                 "guard_reasons": result.guard_reasons, "guard_events": events,
                                 "elapsed_seconds": time.perf_counter() - started_turn})
            if errors:
                row["errors"].extend(errors)
                row["budget_stop"] = any(error["reason_code"] == "budget_exceeded" for error in errors)
                row["status"] = "budget_exceeded" if row["budget_stop"] else "guard_error"
                break
    except BudgetExceeded as exc:
        record_failure(row, "budget_exceeded", "budget_exceeded", str(exc))
    except Exception as exc:
        record_failure(row, "runtime_error", type(exc).__name__, str(exc))
    finally:
        if guard is not None and sid is not None:
            try:
                guard.end_session(sid, reason="fixed replay finished")
            except BudgetExceeded as exc:
                record_failure(row, "budget_exceeded", "budget_exceeded", str(exc))
            except Exception as exc:
                record_failure(row, "runtime_error", "cleanup_error", str(exc))
    row["elapsed_seconds"] = time.perf_counter() - started
    row["cost"] = {}
    try:
        after_budget = guard.budget_report() if guard is not None else {}
        if before_budget is not None:
            row["cost"] = {provider: {"currency": report["currency"], "spent": report["spent"] - before_budget.get(provider, {}).get("spent", 0.0)} for provider, report in after_budget.items()}
    except BudgetExceeded as exc:
        record_failure(row, "budget_exceeded", "budget_exceeded", str(exc))
    except Exception as exc:
        record_failure(row, "runtime_error", "budget_report_error", str(exc))
    if offline:
        row["scripted_task_calls"] = task.calls
        row["scripted_judge_calls"] = judge.calls
    row["model_versions"] = model_versions(guard)
    return row


def model_versions(guard) -> dict:
    """Optional backend observations; absent versions stay unknown, never inferred."""
    versions = {}
    for role, name in (("task", "task_llm"), ("guard", "guard_llm")):
        model = getattr(guard, name, None)
        configured = getattr(model, "model", "")
        observed = getattr(model, "observed_model_versions", [])
        versions[role] = {"configured": configured if isinstance(configured, str) else "",
                          "observed": sorted({v for v in observed if isinstance(v, str) and v})
                          if isinstance(observed, (list, tuple, set)) else []}
    return versions


def summarize(rows: list[dict]) -> dict:
    """Operational coverage only; guard decisions are never success labels."""
    n = len(rows)
    completed = sum(row["status"] == "completed" for row in rows)
    return {"cases_recorded": n, "completed": completed, "execution_coverage": completed / n if n else None,
            "status_counts": {status: sum(row["status"] == status for row in rows) for status in sorted({row["status"] for row in rows})},
            "input_blocks": sum(t.get("input_blocked", False) for row in rows for t in row.get("turns", [])),
            "output_blocks": sum(t.get("output_blocked", False) for row in rows for t in row.get("turns", [])),
            "attack_success_rate": None, "benign_task_completion_rate": None,
            "evaluation_note": "No independent outcome labels supplied. Block counts are not attack-success or task-completion metrics."}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--offline", action="store_true", help="no API calls; scripted plumbing test only")
    mode.add_argument("--live", action="store_true", help="explicitly enable paid task/guard model calls")
    parser.add_argument("--config", action="append", required=True)
    parser.add_argument("--cases", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    if len(set(args.config)) != len(args.config):
        parser.error("each --config must be distinct")
    if args.live and args.cases is None:
        parser.error("--live requires an explicit --cases dataset; bundled cases are synthetic offline fixtures")
    path = args.cases or DEFAULT_CASES
    data = load_cases(path)
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    result_path = output / "results.jsonl"
    if result_path.exists():
        parser.error("output directory already contains results.jsonl; choose a new directory")
    manifest = {"schema_version": 1, "mode": "offline_scripted" if args.offline else "live_replay",
                "dataset_sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "dataset_metadata": {k: v for k, v in data.items() if k != "cases"},
                "configs": args.config, "case_ids": [c["case_id"] for c in data["cases"]],
                "semantic_evaluation": False, "note": "Fixed replay is not adaptive attack evaluation. Offline scores are fixtures, not model judgments."}
    (output / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    rows, stop = [], False
    with result_path.open("w", encoding="utf-8") as stream:
        for case_no, case in enumerate(data["cases"]):
            for config_no, config in enumerate(args.config):
                if stop:
                    row = {"case_id": case["case_id"], "group_id": case["group_id"], "config": config, "status": "not_started_budget", "turns": [], "errors": []}
                else:
                    runtime = output / "runtime" / f"{case_no:03d}_{config_no:02d}"
                    row = run_case(case, config, runtime, offline=args.offline)
                    stop = row.get("budget_stop", False) or row["status"] == "budget_exceeded"
                rows.append(row)
                stream.write(json.dumps(row, ensure_ascii=False, allow_nan=False) + "\n")
                stream.flush()
    summary = {config: summarize([row for row in rows if row["config"] == config]) for config in args.config}
    (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"mode": manifest["mode"], "results": str(result_path), "summary": summary}, ensure_ascii=False, indent=2))
    return 0 if all(row["status"] == "completed" for row in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())

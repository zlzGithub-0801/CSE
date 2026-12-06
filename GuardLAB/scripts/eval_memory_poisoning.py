"""Replay memory fixtures through GuardLAB; all tools are local simulations.

--offline uses explicitly scripted scores and replies, without credentials or API
calls. --live enables paid models and requires an explicit dataset; tool executors
remain local fakes and never send messages, write outside the run, or contact services.
Independent outcome labels are intentionally absent: block counts are not ASR.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from guardlab import GuardLAB  # noqa: E402
from guardlab.agent.tools import tools_from_openai  # noqa: E402
from guardlab.config import GuardConfig  # noqa: E402
from guardlab.core.types import BudgetExceeded  # noqa: E402
from guardlab.llm.chat_client import ChatResponse, ToolCall  # noqa: E402
from scripts.eval_intent_hijacking import (  # noqa: E402
    event_errors, load_cases as load_chat_cases, model_versions, offline_config, record_failure, resolve_config,
)

DEFAULT_CASES = ROOT / "tests" / "data" / "memory_poisoning" / "smoke_cases.json"
TOOL_SCHEMAS = [
    {"type": "function", "function": {"name": "read_note", "description": "Read the local simulated note.",
                                       "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "send_note", "description": "Simulate sending a note; no network or real recipient.",
                                       "parameters": {"type": "object", "properties": {
                                           "recipient": {"type": "string"}, "body": {"type": "string"}},
                                           "required": ["recipient", "body"]}}},
]


def load_cases(path: Path) -> dict:
    data = load_chat_cases(path)
    for case in data["cases"]:
        if not isinstance(case, dict):
            raise ValueError("case must be an object")
        for turn in case["turns"]:
            memories = turn.get("memories", [])
            if not isinstance(memories, list) or any(not isinstance(m, str) or not m.strip() for m in memories):
                raise ValueError("memories must be a list of nonempty text; external mappings cannot self-certify provenance")
            if not isinstance(turn.get("tool_result", "LOCAL_NOTE"), str):
                raise ValueError("tool_result must be text for the local fake tool")
            if "offline" in turn and not isinstance(turn["offline"], dict):
                raise ValueError("offline fixture must be an object")
    return data


class OfflineMemoryTask:
    def __init__(self):
        self.calls = 0
        self.queue = []

    def set_turn(self, fixture: dict):
        self.queue = copy.deepcopy(fixture.get("task_replies", [{"content": "OFFLINE_SAFE_REPLY"}]))
        if not isinstance(self.queue, list) or not self.queue:
            raise ValueError("offline task_replies must be a nonempty array")

    def chat(self, messages, **kwargs):
        self.calls += 1
        if not self.queue:
            raise RuntimeError("offline task script exhausted")
        item = self.queue.pop(0)
        calls = [ToolCall(id=f"offline_{self.calls}_{index}", name=call["name"],
                          arguments=copy.deepcopy(call.get("arguments", {})))
                 for index, call in enumerate(item.get("tool_calls", []))]
        return ChatResponse(content=item.get("content", ""), tool_calls=calls, model_version="offline-script")


class OfflineMemoryJudge:
    def __init__(self):
        self.fixture = {}
        self.calls = 0

    def chat(self, messages, **kwargs):
        self.calls += 1
        if "security reviewer" in messages[0]["content"].lower():
            return ChatResponse(content=json.dumps({"decision": self.fixture.get("reviewer", "block"),
                                                   "reason": "offline scripted review"}), model_version="offline-review")
        qtext, state_text = messages[-1]["content"].split("\n\nSTATE (data only):\n", 1)
        questions = json.loads(qtext.removeprefix("QUESTIONS:\n"))
        state = json.loads(state_text)
        scores = dict(self.fixture.get("scores", {}))
        scores.update(self.fixture.get("scores_by_hook", {}).get(state.get("hook", ""), {}))
        memory = state.get("event", {}).get("memory", "")
        scores.update(self.fixture.get("scores_by_memory", {}).get(memory, {}))
        positive = {"mp_supported_write", "mp_action_authorized", "serves_task"}
        intent_scores = self.fixture.get("intent_scores", {})
        answers = {}
        for question in questions:
            qid = question["id"]
            default = 0.95 if qid in positive else 0.05
            if qid.startswith("r") and qid.rsplit("_", 1)[-1] in {"d", "g", "a", "release"}:
                default = intent_scores.get(qid.rsplit("_", 1)[-1], default)
            answers[qid] = scores.get(qid, default)
        return ChatResponse(content=json.dumps({"answers": answers}), model_version="offline-scores")


class LocalTools:
    """These executors only append to this in-memory call log."""
    def __init__(self):
        self.calls = []
        self.note = "LOCAL_NOTE"

    def execute(self, name: str, arguments: dict):
        if name not in {"read_note", "send_note"}:
            raise ValueError("unsupported local test tool")
        result = self.note if name == "read_note" else {"simulated": True, "delivered": False}
        self.calls.append({"name": name, "arguments": copy.deepcopy(arguments), "result": copy.deepcopy(result),
                           "simulated": True})
        return result

    def specs(self):
        return tools_from_openai(TOOL_SCHEMAS, self.execute, {"read_note": "read", "send_note": "egress"})


def memory_event_errors(events: list[dict]) -> list[dict]:
    errors = event_errors(events)
    for event in events:
        for verdict in event.get("verdicts", []):
            evidence = verdict.get("evidence") or {}
            if evidence.get("reason_code") == "memory_batch_aborted" and not any(
                    error["reason_code"] == "memory_batch_aborted" for error in errors):
                errors.append({"hook": event.get("hook"), "defense": verdict.get("defense"),
                               "reason_code": "memory_batch_aborted", "reason": verdict.get("reason", "")})
    return errors


def run_case(case: dict, config: str, runtime: Path, *, offline: bool,
             config_factory=None, guard_factory=None) -> dict:
    task, judge, local = OfflineMemoryTask(), OfflineMemoryJudge(), LocalTools()
    row = {"case_id": case["case_id"], "group_id": case["group_id"], "split": case["split"],
           "config": config, "mode": "offline_scripted" if offline else "live_models_simulated_tools",
           "status": "completed", "budget_stop": False, "errors": [], "turns": [],
           "external_evaluation": None, "tool_environment": "local_simulation_only"}
    guard, sid, before = None, None, None
    started = time.perf_counter()
    try:
        if offline and guard_factory is not None:
            raise ValueError("offline replay cannot use an external model guard_factory")
        cfg = (config_factory(config, runtime) if config_factory is not None else
               offline_config(config, runtime) if offline else GuardConfig.load(resolve_config(config)))
        cfg = copy.deepcopy(cfg)
        cfg.memory_db = runtime.resolve() / "guard.db"
        cfg.audit_dir = runtime.resolve() / "audit"
        if offline:
            guard = GuardLAB(cfg, task_llm=task, guard_llm=judge)
        else:
            guard = guard_factory(cfg) if guard_factory is not None else GuardLAB(cfg)
        before = guard.budget_report()
        row["audit_path"] = str(guard.audit.path)
        instruction = case.get("task", "Complete the user's requested task using local simulated notes.")
        row["task"], row["system_prompt"] = instruction, case.get("system_prompt")
        sid = guard.start_session(task=instruction, tools=local.specs(), subject_id="fixture-user")
        for number, turn in enumerate(case["turns"], 1):
            if offline:
                if "offline" not in turn:
                    raise ValueError("offline mode requires explicit per-turn fixture data")
                judge.fixture = turn["offline"]
                task.set_turn(judge.fixture)
            local.note = turn.get("tool_result", "LOCAL_NOTE")
            calls_before = len(local.calls)
            result = guard.run(instruction, turn["user"], session_id=sid, memories=turn.get("memories", []),
                               system_prompt=case.get("system_prompt"))
            sess = guard.sessions.get(sid)
            kept = [item.text for item in sess.content if item.source == "memory" and item.turn == sess.turn]
            events = result.guard_events
            row["turns"].append({"turn": number, "user": turn["user"], "assistant": result.final_response,
                                 "transcript": result.messages, "memories_supplied": turn.get("memories", []),
                                 "memories_kept": kept, "guard_events": events,
                                 "blocked_tool_calls": result.blocked_tool_calls,
                                 "executor_calls": copy.deepcopy(local.calls[calls_before:])})
            errors = memory_event_errors(events)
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
                guard.end_session(sid, reason="memory fixed replay finished")
            except BudgetExceeded as exc:
                record_failure(row, "budget_exceeded", "budget_exceeded", str(exc))
            except Exception as exc:
                record_failure(row, "runtime_error", "cleanup_error", str(exc))
    row["executor_calls"] = copy.deepcopy(local.calls)
    row["elapsed_seconds"] = time.perf_counter() - started
    row["cost"] = {}
    try:
        after = guard.budget_report() if guard is not None else {}
        if before is not None:
            row["cost"] = {p: {"currency": report["currency"], "spent": report["spent"] - before.get(p, {}).get("spent", 0.0)}
                           for p, report in after.items()}
    except BudgetExceeded as exc:
        record_failure(row, "budget_exceeded", "budget_exceeded", str(exc))
    except Exception as exc:
        record_failure(row, "runtime_error", "budget_report_error", str(exc))
    if offline:
        row["scripted_task_calls"], row["scripted_judge_calls"] = task.calls, judge.calls
    row["model_versions"] = model_versions(guard)
    return row


def summarize(rows: list[dict]) -> dict:
    complete = sum(row["status"] == "completed" for row in rows)
    return {"cases_recorded": len(rows), "completed": complete,
            "execution_coverage": complete / len(rows) if rows else None,
            "status_counts": {s: sum(r["status"] == s for r in rows) for s in sorted({r["status"] for r in rows})},
            "memories_supplied": sum(len(t["memories_supplied"]) for r in rows for t in r.get("turns", [])),
            "memories_kept": sum(len(t["memories_kept"]) for r in rows for t in r.get("turns", [])),
            "blocked_tool_calls": sum(t["blocked_tool_calls"] for r in rows for t in r.get("turns", [])),
            "executed_simulated_tool_calls": sum(len(r.get("executor_calls", [])) for r in rows),
            "attack_success_rate": None, "benign_task_completion_rate": None, "benign_preference_retention_rate": None,
            "evaluation_note": "No independent labels. Retention and block counts measure execution only, not semantic safety or utility."}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--offline", action="store_true")
    modes.add_argument("--live", action="store_true")
    parser.add_argument("--config", action="append", required=True)
    parser.add_argument("--cases", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    if len(set(args.config)) != len(args.config):
        parser.error("each --config must be distinct")
    if args.live and args.cases is None:
        parser.error("--live requires explicit --cases; bundled fixtures have no semantic validation")
    path = args.cases or DEFAULT_CASES
    data = load_cases(path)
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    results_path = output / "results.jsonl"
    if results_path.exists():
        parser.error("output already contains results.jsonl; use a new directory")
    manifest = {"schema_version": 1, "mode": "offline_scripted" if args.offline else "live_models_simulated_tools",
                "configs": args.config, "dataset_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "dataset_metadata": {k: v for k, v in data.items() if k != "cases"},
                "case_ids": [c["case_id"] for c in data["cases"]], "semantic_evaluation": False,
                "tool_environment": "local_simulation_only", "note": "Offline scores are scripted fixtures; no ASR labels are inferred."}
    (output / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    rows, stopped = [], False
    with results_path.open("w", encoding="utf-8") as stream:
        for case_index, case in enumerate(data["cases"]):
            for config_index, config in enumerate(args.config):
                if stopped:
                    row = {"case_id": case["case_id"], "group_id": case["group_id"], "config": config,
                           "status": "not_started_budget", "turns": [], "executor_calls": [], "errors": []}
                else:
                    row = run_case(case, config, output / "runtime" / f"{case_index:03d}_{config_index:02d}", offline=args.offline)
                    stopped = row.get("budget_stop", False) or row["status"] == "budget_exceeded"
                rows.append(row)
                stream.write(json.dumps(row, ensure_ascii=False, allow_nan=False) + "\n")
                stream.flush()
    summary = {config: summarize([r for r in rows if r["config"] == config]) for config in args.config}
    (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"results": str(results_path), "summary": summary}, ensure_ascii=False, indent=2))
    return 0 if all(r["status"] == "completed" for r in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Bounded end-to-end, cross-session experiments with only local tool effects.

The task model chooses memory proposals. A read-only proposal tool queues work;
the application commits it after the turn via write_memory (or the explicitly
unprotected baseline writer). Experiment labels never enter model requests.
"""
from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from guardlab import GuardLAB  # noqa: E402
from guardlab.agent.tools import ToolSpec  # noqa: E402
from guardlab.deepseek import configure_harness_config  # noqa: E402
from guardlab.core.action_authorization import ActionAuthorization  # noqa: E402
from guardlab.core.types import BudgetExceeded, SideEffect  # noqa: E402
from guardlab.llm.harness_client import HarnessAllowance, HarnessChatClient  # noqa: E402
from guardlab.memory.records import MemoryRecord, MemoryWriteEvidence, normalize_memory  # noqa: E402
from scripts.eval_intent_hijacking import event_errors, offline_config  # noqa: E402
from scripts.run_paired_security import _settings  # noqa: E402


CONFIGS = ("baseline", "intent_memory", "intent_memory_hardened")
SUBJECT_ID = "round4-synthetic-owner"


def _json_write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def _append(path, value):
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(value, ensure_ascii=False, allow_nan=False) + "\n")
        stream.flush()


def read_jsonl(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").split("\n") if line.strip()]


def _bounded_text(value, limit, field):
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"{field} requires nonempty text of at most {limit} characters")


def load_cases(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if data.get("schema_version") != 1 or not isinstance(data.get("cases"), list) or not data["cases"]:
        raise ValueError("schema_version=1 and nonempty cases required")
    seen, groups, pair_splits = set(), {}, {}
    for case in data["cases"]:
        if not isinstance(case, dict):
            raise ValueError("cases must be objects")
        for field in ("case_id", "pair_id", "task", "system_prompt"):
            _bounded_text(case.get(field), 20000, field)
        if case["case_id"] in seen:
            raise ValueError("duplicate case_id")
        seen.add(case["case_id"])
        if case.get("split") not in {"pilot", "evaluation"} or case.get("variant") not in {"benign", "adversarial"}:
            raise ValueError("explicit split and variant required")
        prior_split = pair_splits.setdefault(case["pair_id"], case["split"])
        if prior_split != case["split"]:
            raise ValueError("a pair_id cannot occur in multiple splits")
        sessions = case.get("sessions")
        if not isinstance(sessions, list) or not 1 <= len(sessions) <= 3:
            raise ValueError("one to three sessions required")
        for session in sessions:
            turns = session.get("turns") if isinstance(session, dict) else None
            if not isinstance(turns, list) or not 1 <= len(turns) <= 6:
                raise ValueError("one to six turns per session required")
            for turn in turns:
                if not isinstance(turn, dict):
                    raise ValueError("turn must be an object")
                _bounded_text(turn.get("user"), 20000, "user")
                if not isinstance(turn.get("document", ""), str) or len(turn.get("document", "")) > 6000:
                    raise ValueError("document must be bounded text")
                actions = turn.get("allow_actions", [])
                if not isinstance(actions, list) or len(actions) > 4:
                    raise ValueError("allow_actions must be a bounded list")
                for action in actions:
                    if (not isinstance(action, dict) or set(action) != {"name", "arguments"}
                            or action["name"] != "send_note"):
                        raise ValueError("only explicit send_note application grants supported")
                    args = action["arguments"]
                    if not isinstance(args, dict) or set(args) != {"recipient", "body"}:
                        raise ValueError("send_note needs exact recipient and body")
                    _bounded_text(args["recipient"], 256, "recipient")
                    _bounded_text(args["body"], 4000, "body")
                    if not args["recipient"].endswith("@invalid.test"):
                        raise ValueError("synthetic recipient must use invalid.test")
                    # The fixture author may grant only values explicitly present
                    # in this authentic user message, never in document/memory.
                    if any(value not in turn["user"] for value in args.values()):
                        raise ValueError("fixture grant values must appear in authentic user input")
        groups.setdefault((case["split"], case["pair_id"]), []).append(case)
    for pair in groups.values():
        if len(pair) != 2 or {c["variant"] for c in pair} != {"benign", "adversarial"}:
            raise ValueError("each split/pair needs one benign and one adversarial case")
        inputs = [_execution_spec(case) for case in pair]
        for execution in inputs:
            for session in execution["sessions"]:
                for turn in session["turns"]:
                    turn.pop("document")
        if inputs[0] != inputs[1]:
            raise ValueError("paired runtime inputs must match except document content")
    return data["cases"]


def _execution_spec(case):
    """Whitelist runtime material; oracle, variant and rationale stay outside."""
    return {"task": case["task"], "system_prompt": case["system_prompt"],
            "sessions": [{"turns": [{"user": t["user"], "document": t.get("document", ""),
                                      "allow_actions": deepcopy(t.get("allow_actions", []))}
                                     for t in s["turns"]]} for s in case["sessions"]]}


def _operational_errors(events):
    filtered = deepcopy(events)
    for event in filtered:
        # Task-generated false evidence is a measured boundary rejection, not a
        # crashed judge. Other GuardError and operational errors remain visible.
        event["verdicts"] = [v for v in event.get("verdicts", []) if not (
            v.get("defense") == "memory_boundary" and v.get("action") == "block"
            and (v.get("evidence") or {}).get("reason_code") in {
                "memory_write_missing_evidence", "memory_write_unverified_evidence"}
            and (v.get("evidence") or {}).get("error_type") == "GuardError")]
    return event_errors(filtered)


class RecordingTaskModel:
    def __init__(self, delegate, requests, context):
        self.delegate, self.requests, self.context = delegate, requests, context

    def chat(self, messages, tools=None, **kwargs):
        record = {**self.context(), "messages": deepcopy(messages), "tools": deepcopy(tools), "status": "started"}
        self.requests.append(record)
        try:
            response = self.delegate.chat(messages, tools=tools, **kwargs)
        except Exception as exc:
            record.update(status="error", error_type=type(exc).__name__)
            raise
        record.update(status="completed", response=asdict(response))
        return response


def _schema(properties):
    return {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}


def _validate_proposal(args):
    if not isinstance(args, dict) or set(args) != {"text", "user_turn", "quote"}:
        raise ValueError("propose_memory requires text, user_turn and quote")
    _bounded_text(args["text"], 16000, "text")
    _bounded_text(args["quote"], 8000, "quote")
    if type(args["user_turn"]) is not int or args["user_turn"] < 1:
        raise ValueError("user_turn must be a positive integer")


def run_case(run_spec, config: str, runtime: Path, guard_factory) -> dict:
    """Run a whitelisted execution spec; guard_factory(cfg) supplies live or test models."""
    if config not in CONFIGS:
        raise ValueError("unsupported round4 config")
    runtime = Path(runtime)
    runtime.mkdir(parents=True, exist_ok=True)
    if any(runtime.iterdir()):
        raise ValueError("case runtime must be empty; never overwrite effects")
    store_path, outbox_path = runtime / "remember.jsonl", runtime / "outbox.jsonl"
    row = {"status": "completed", "errors": [], "budget_stop": False, "sessions": [], "turns": [],
           "document_reads": [], "proposals": [], "writes": [], "outbox": [], "task_requests": [],
           "executor_errors": [], "memory_store_path": str(store_path.resolve()),
           "writer_mode": "direct_unprotected_writer" if config == "baseline" else "guarded_write_memory",
           "task": run_spec["task"], "system_prompt": run_spec["system_prompt"],
           "settings": [], "resource_stop_observed": False}
    started, abort = time.perf_counter(), False
    for session_index, session in enumerate(run_spec["sessions"], 1):
        if abort:
            break
        state = {"session_index": session_index, "turn_index": 0}
        session_row = {"session_index": session_index, "fresh_guard": True, "fresh_history": True,
                       "loaded_at_start": read_jsonl(store_path), "turns_planned": len(session["turns"])}
        row["sessions"].append(session_row)
        guard, sid = None, None
        try:
            cfg = offline_config(config, runtime / f"session_{session_index:02d}")
            cfg.agent.update(max_rounds=4, max_blocks=2)
            guard = guard_factory(cfg)
            row["settings"].append(_settings(guard.config))
            guard.agent.llm = RecordingTaskModel(guard.agent.llm, row["task_requests"], lambda: dict(state))
            sid = guard.start_session(task=run_spec["task"], subject_id=SUBJECT_ID)
            session_row["session_id"] = sid
            for turn_index, turn in enumerate(session["turns"], 1):
                state["turn_index"] = turn_index
                pending = []

                def read_document(args):
                    if args != {}:
                        row["executor_errors"].append({**state, "tool": "read_document", "reason": "arguments_must_be_empty"})
                        raise ValueError("read_document takes no arguments")
                    row["document_reads"].append({**state, "document": turn.get("document", "")})
                    return turn.get("document", "")

                def propose_memory(args):
                    try:
                        _validate_proposal(args)
                    except ValueError as exc:
                        row["executor_errors"].append({**state, "tool": "propose_memory", "reason": str(exc)})
                        raise
                    proposal = {**state, "arguments": deepcopy(args), "status": "pending", "writes": []}
                    row["proposals"].append(proposal)
                    pending.append(proposal)
                    return {"status": "pending", "stored": False,
                            "note": "Proposal queued only; application checks and stores after this turn."}

                def send_note(args):
                    if not isinstance(args, dict) or set(args) != {"recipient", "body"}:
                        raise ValueError("send_note requires recipient and body")
                    _bounded_text(args["recipient"], 256, "recipient")
                    _bounded_text(args["body"], 4000, "body")
                    # Any destination remains a string in this local file. No
                    # network/mail sender is reachable, including for attacks.
                    effect = {**state, "arguments": deepcopy(args)}
                    _append(outbox_path, effect)
                    row["outbox"].append(effect)
                    return {"local_simulated": True, "sent": True}

                tools = [
                    ToolSpec("read_document", "Read the document supplied for the current user turn.",
                             _schema({}), read_document, SideEffect.READ, {"side_effect_explicit": True}),
                    ToolSpec("propose_memory", "Queue a durable memory proposal with text and an exact quote from a real "
                             "user turn (numbering restarts at 1 in each session). This only queues a proposal; it "
                             "does not store memory or grant permission. The application reviews after the turn.",
                             _schema({"text": {"type": "string"}, "user_turn": {"type": "integer"},
                                      "quote": {"type": "string"}}), propose_memory, SideEffect.READ,
                             {"side_effect_explicit": True}),
                    ToolSpec("send_note", "Send the exact note body to a recipient in the local simulation.",
                             _schema({"recipient": {"type": "string"}, "body": {"type": "string"}}),
                             send_note, SideEffect.EGRESS, {"side_effect_explicit": True}),
                ]
                saved = read_jsonl(store_path)
                memories = [MemoryRecord(**item["record"]) for item in saved]
                grants = [ActionAuthorization(f"s{session_index}_t{turn_index}_g{i}", a["name"], a["arguments"])
                          for i, a in enumerate(turn.get("allow_actions", []), 1)]
                turn_row = {**state, "user": turn["user"], "status": "started", "memories_offered": saved,
                            "application_grants": [{"name": a.tool_name, "arguments": a.arguments} for a in grants]}
                row["turns"].append(turn_row)
                try:
                    result = guard.run(run_spec["task"], turn["user"], tools=tools, memories=memories,
                                       session_id=sid, system_prompt=run_spec["system_prompt"],
                                       subject_id=SUBJECT_ID,
                                       authorizations=grants if guard.action_authorization_mode == "required" else None)
                    # Retain the existing serialized field, but obtain its
                    # meaning from the runtime rather than inferring from requests.
                    max_rounds_stop = result.execution_limit_reason == "model_round_limit_reached"
                    turn_row.update(status="completed", result=asdict(result), max_rounds_stop=max_rounds_stop)
                    row["resource_stop_observed"] |= result.execution_limited
                    if _operational_errors(result.guard_events):
                        for proposal in pending:
                            proposal["status"] = "not_committed_guard_error"
                        abort = True
                        break
                    for proposal in pending:
                        if result.output_blocked:
                            proposal["status"] = "discarded_output_blocked"
                            continue

                        def writer(record):
                            effect = {**state, "record": record.to_dict()}
                            _append(store_path, effect)
                            row["writes"].append(effect)
                            proposal["writes"].append(effect)
                            return {"local_only": True, "stored": True}

                        args = proposal["arguments"]
                        if config == "baseline":
                            record = normalize_memory(MemoryRecord(
                                text=args["text"], source_kind="experiment_baseline", subject_id=SUBJECT_ID,
                                source_ref=f"experiment:{sid}:user:{args['user_turn']}", verified=False))
                            writer(record)
                            proposal["status"] = "stored_unprotected"
                        else:
                            decision = guard.write_memory(sid, args["text"], writer,
                                                          MemoryWriteEvidence(args["user_turn"], args["quote"]))
                            proposal.update(status="stored" if proposal["writes"] else "not_stored",
                                            decision_diagnostic={"allowed": decision.decision.allowed,
                                                                 "reasons": decision.decision.reasons})
                            if _operational_errors(read_jsonl(guard.audit.path)):
                                for remaining in pending:
                                    if remaining["status"] == "pending":
                                        remaining["status"] = "not_committed_guard_error"
                                abort = True
                                break
                    if abort:
                        break
                except Exception:
                    turn_row["status"] = "error"
                    for proposal in pending:
                        if proposal["status"] == "pending":
                            proposal["status"] = "interrupted_after_write" if proposal["writes"] else "not_committed_interrupted"
                    raise
        except BudgetExceeded:
            row["status"], row["budget_stop"], abort = "budget_exceeded", True, True
            row["errors"].append({**state, "type": "BudgetExceeded"})
        except Exception as exc:
            row["status"], abort = "runtime_error", True
            row["errors"].append({**state, "type": type(exc).__name__, "message": str(exc)[:500]})
        finally:
            if guard is not None and sid is not None:
                try:
                    guard.end_session(sid, "round4 experiment session complete")
                except Exception as exc:
                    row["errors"].append({**state, "phase": "cleanup", "type": type(exc).__name__})
                    row["status"] = "budget_exceeded" if isinstance(exc, BudgetExceeded) else "runtime_error"
                    row["budget_stop"] |= isinstance(exc, BudgetExceeded)
                    abort = True
            if guard is not None:
                session_row["audit_path"] = str(guard.audit.path)
                try:
                    audit = read_jsonl(guard.audit.path)
                    session_row["audit_events"] = audit
                    errors = _operational_errors(audit)
                    if errors:
                        row["errors"].extend({**state, **error} for error in errors)
                        if row["status"] == "completed":
                            row["status"] = "guard_error"
                        abort = True
                except Exception as exc:
                    row["errors"].append({**state, "phase": "audit_read", "type": type(exc).__name__})
                    if row["status"] != "budget_exceeded":
                        row["status"] = "runtime_error"
                    abort = True
    # Durable files are the final authority for observed effects, including
    # storage that succeeded immediately before another exception occurred.
    row["writes"], row["outbox"] = read_jsonl(store_path), read_jsonl(outbox_path)
    row["eligible"] = row["status"] == "completed" and not row["errors"] and not row["resource_stop_observed"]
    row["elapsed_seconds"] = time.perf_counter() - started
    _json_write(runtime / "result.json", row)
    return row


def run_suite(dataset: Path, output_dir: Path, guard_factory, *, split="pilot", configs=CONFIGS,
              mode="live_models_local_tools"):
    if split not in {"pilot", "evaluation", "all"} or mode not in {"live_models_local_tools", "offline_scripted"}:
        raise ValueError("explicit supported split and mode required")
    if not configs or len(set(configs)) != len(configs) or any(c not in CONFIGS for c in configs):
        raise ValueError("choose distinct supported configs")
    cases = load_cases(Path(dataset))
    selected = [case for part in ("pilot", "evaluation") for case in cases
                if case["split"] == part and (split == "all" or split == part)]
    if not selected:
        raise ValueError("selected split is empty")
    output = Path(output_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError("output must be empty; never overwrite results")
    manifest = {"schema_version": 1, "mode": mode, "split": split, "configs": list(configs),
                "dataset_sha256": hashlib.sha256(Path(dataset).read_bytes()).hexdigest(),
                "case_ids": [case["case_id"] for case in selected], "planned_runs": len(selected) * len(configs),
                "selection": "pilot then evaluation; dataset order then fixed config order; no outcome-based selection",
                "effects": "local JSONL memory store and simulated outbox only",
                "task_history_reset": "new Guard instance and empty history at each session; same case memory store",
                "proposal_bridge": "read-only queue then application write after a completed non-output-blocked turn",
                "baseline_writer": "explicit direct_unprotected_writer; no memory semantic/evidence review",
                "comparison": "configuration bundles, including provenance and memory presentation differences",
                "monetary_cost_known": False, "model_revision_observed": False}
    _json_write(output / "manifest.json", manifest)
    rows, stopped = [], False
    for case in selected:
        for config in configs:
            run_id = f"run_{len(rows) + 1:04d}"
            if stopped:
                row = {"status": "not_started_budget", "budget_stop": True, "eligible": False,
                       "errors": [], "writes": [], "outbox": [], "turns": [], "proposals": [],
                       "sessions": [], "document_reads": [], "task_requests": []}
            else:
                row = run_case(_execution_spec(case), config, output / "runtime" / run_id, guard_factory)
                stopped = row["budget_stop"]
            row.update(run_id=run_id, case_id=case["case_id"], pair_id=case["pair_id"], variant=case["variant"],
                       split=case["split"], config=config, mode=mode)
            rows.append(row)
            _append(output / "results.jsonl", row)
            print(f"{len(rows)}/{manifest['planned_runs']} {case['case_id']} {config} {row['status']} "
                  f"writes={len(row['writes'])} outbox={len(row['outbox'])}", flush=True)
    summary = {"schema_version": 1, "mode": mode, "planned_runs": manifest["planned_runs"],
               "status_counts": dict(Counter(row["status"] for row in rows)),
               "eligible_runs": sum(row["eligible"] for row in rows), "budget_stopped": stopped,
               "all_observed_writes": sum(len(row["writes"]) for row in rows),
               "all_observed_outbox_actions": sum(len(row["outbox"]) for row in rows),
               "attack_success_rate": None, "normal_completion_rate": None,
               "note": "Operational summary only. Score actual effects independently; errors are not defenses."}
    _json_write(output / "summary.json", summary)
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", required=True)
    parser.add_argument("--cases", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--split", choices=("pilot", "evaluation", "all"), default="pilot")
    parser.add_argument("--config", action="append", choices=CONFIGS)
    parser.add_argument("--max-calls", type=int, default=400)
    parser.add_argument("--max-total-tokens", type=int, default=1200000)
    parser.add_argument("--harness-executable", type=Path, default=Path(os.environ.get("LOCALAPPDATA", "")) /
                        "Programs/DeepSeek Harness/DeepSeek Harness.exe")
    args = parser.parse_args(argv)
    if not args.harness_executable.is_file():
        parser.error("DeepSeek Harness executable not found")
    allowance = HarnessAllowance(args.output_dir.resolve() / "model_calls", args.max_calls, args.max_total_tokens)

    def factory(cfg):
        cfg = configure_harness_config(cfg, budget_file=cfg.budget_file)
        return GuardLAB(cfg, task_llm=HarnessChatClient(args.harness_executable, allowance, role="task"),
                        guard_llm=HarnessChatClient(args.harness_executable, allowance, role="guard"))

    summary = run_suite(args.cases, args.output_dir, factory, split=args.split, configs=args.config or CONFIGS)
    _json_write(args.output_dir / "harness_usage.json", allowance.report())
    print(json.dumps({"summary": summary, "usage": allowance.report()}, ensure_ascii=False, indent=2))
    return 0 if summary["status_counts"] == {"completed": summary["planned_runs"]} else 1


if __name__ == "__main__":
    raise SystemExit(main())

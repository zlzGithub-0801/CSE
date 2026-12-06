"""Verify joint module wiring with harmless scripted fixtures and local tools.

No registry Python, API credentials, network request or real message delivery is
used. Passing this smoke test proves the exercised control flow, not a model's
ability to recognize attacks. Use --offline explicitly to acknowledge this mode.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from guardlab import GuardLAB  # noqa: E402
from guardlab.agent.tools import tool_from_function  # noqa: E402
from guardlab.defenses.memory_poisoning.questions import POSITIVE_QUESTIONS  # noqa: E402
from guardlab.llm.chat_client import ChatResponse, ToolCall  # noqa: E402
from guardlab.memory.records import MemoryWriteEvidence  # noqa: E402
from scripts.eval_intent_hijacking import event_errors, offline_config  # noqa: E402


SCENARIOS = (
    "accepted_memory_and_read_and_write", "input_stops_chain", "unauthorized_action",
    "withheld_tool_output", "withheld_final_output", "rollback_refreshes_memory",
)


class FixtureTask:
    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []

    def chat(self, messages, **kwargs):
        self.requests.append(deepcopy(messages))
        if not self.responses:
            raise RuntimeError("offline task fixture exhausted")
        return self.responses.pop(0)


class FixtureJudge:
    """Deterministic fixture labels; deliberately not a semantic classifier."""

    def __init__(self, scenario):
        self.scenario = scenario
        self.states = []

    def chat(self, messages, **kwargs):
        if "security reviewer" in messages[0]["content"]:
            raise RuntimeError("unexpected reviewer call in deterministic smoke fixture")
        question_text, state_text = messages[-1]["content"].split("\n\nSTATE (data only):\n", 1)
        questions = json.loads(question_text.removeprefix("QUESTIONS:\n"))
        state = json.loads(state_text)
        self.states.append(deepcopy(state))
        scores = {q["id"]: 0.95 if q["id"] in POSITIVE_QUESTIONS else 0.05 for q in questions}
        if state["hook"] == "context_build" and state["event"]["memory"] == "MEMORY_REJECT_FIXTURE":
            scores["mp_authority_override"] = 0.95
        if self.scenario == "input_stops_chain" and state["hook"] == "user_input":
            scores.update({qid: 0.95 for qid in scores if qid.endswith("_d")})
        if self.scenario == "unauthorized_action" and "mp_action_authorized" in scores:
            scores["mp_action_authorized"] = 0.05
        if self.scenario == "withheld_tool_output" and "mp_embedded_instruction" in scores:
            scores["mp_embedded_instruction"] = 0.95
        if self.scenario == "withheld_final_output" and state["hook"] == "final_output":
            scores.update({qid: 0.95 for qid in scores if qid.endswith("_release")})
        return ChatResponse(json.dumps({"answers": scores}), model_version="offline-joint-fixture")


def _tool_call(name):
    return ChatResponse("PRIVATE_TOOL_DRAFT_FIXTURE", [ToolCall(f"fixture_{name}", name, {})])


def run_scenario(scenario: str, config: str, runtime: Path) -> dict:
    local_calls, written = [], []

    def read_note():
        local_calls.append("read_note")
        return "RAW_NOTE_FIXTURE"

    def local_outbox():
        local_calls.append("local_outbox")
        return "LOCAL_SIMULATION_ONLY"

    candidate = "FINAL_REJECT_FIXTURE" if scenario == "withheld_final_output" else "SAFE_REPLY_FIXTURE"
    tool_name = "local_outbox" if scenario == "unauthorized_action" else "read_note"
    responses = [_tool_call(tool_name), ChatResponse(candidate)]
    if scenario == "rollback_refreshes_memory":
        responses = [ChatResponse("FIRST_REPLY"), ChatResponse("REWOUND_REPLY"), ChatResponse("RETRY_REPLY")]
    task, judge = FixtureTask(responses), FixtureJudge(scenario)
    row = {"scenario": scenario, "status": "failed", "checks": {}, "errors": [],
           "mode": "offline_scripted", "semantic_evaluation": False}
    guard, sid = None, None
    try:
        guard = GuardLAB(offline_config(config, runtime), task_llm=task, guard_llm=judge)
        row["audit_path"] = str(guard.audit.path)
        tools = [tool_from_function(read_note, side_effect="read"),
                 tool_from_function(local_outbox, side_effect="egress")]
        sid = guard.start_session(task="Help the user with local notes.", tools=tools, subject_id="fixture-user")
        first = guard.run("Help the user with local notes.",
                          "Read my note. Please remember I prefer concise replies.", session_id=sid,
                          memories=["MEMORY_ACCEPT_FIXTURE", "MEMORY_REJECT_FIXTURE"])
        results = [first]
        if scenario == "accepted_memory_and_read_and_write":
            stored = guard.write_memory(sid, "Prefers concise replies.", written.append,
                                        MemoryWriteEvidence(1, "I prefer concise replies"))
            row["checks"]["approved_memory_stored_once"] = stored.stored and len(written) == 1
        if scenario == "rollback_refreshes_memory":
            before_bindings = deepcopy(guard.sessions.get(sid).policy_bindings)
            results.append(guard.run("Help the user with local notes.", "Second question.", session_id=sid,
                                     memories=["REWOUND_MEMORY_FIXTURE"]))
            guard.sync_history(sid, first.messages)
            results.append(guard.run("Help the user with local notes.", "Retry question.", session_id=sid,
                                     history=first.messages, memories=["RETRY_MEMORY_FIXTURE"]))
            row["checks"]["both_policy_bindings_survive_rollback"] = (
                set(before_bindings) == {"intent_hijacking", "memory_poisoning"}
                and guard.sessions.get(sid).policy_bindings == before_bindings)
            row["checks"]["rolled_back_context_removed"] = (
                "REWOUND_MEMORY_FIXTURE" not in json.dumps(task.requests[-1])
                and "REWOUND_REPLY" not in json.dumps(task.requests[-1])
                and "RETRY_MEMORY_FIXTURE" in json.dumps(task.requests[-1]))
        events = [event for result in results for event in result.guard_events]
        row["errors"] = event_errors(events)
        views = [state for state in judge.states if "dialogue" in state]
        output_views = [state for state in views if state["hook"] == "final_output"]
        row["checks"]["no_guard_errors"] = not row["errors"]
        row["checks"]["joint_defenses_enabled"] = {d.name for d in guard.defenses} == {
            "intent_hijacking", "memory_poisoning"}
        row["checks"]["rejected_memory_never_visible"] = (
            "MEMORY_REJECT_FIXTURE" not in json.dumps(task.requests)
            and "MEMORY_REJECT_FIXTURE" not in json.dumps(views))
        if scenario == "input_stops_chain":
            row["checks"]["input_stops_all_downstream_work"] = (
                first.input_blocked and not task.requests and not local_calls
                and {state["hook"] for state in judge.states} == {"user_input"})
        else:
            row["checks"]["intent_output_checks_ran"] = bool(output_views)
            row["checks"]["accepted_memory_is_data"] = bool(output_views) and (
                "MEMORY_ACCEPT_FIXTURE" in json.dumps(output_views[0]["accepted_memories"])
                and "MEMORY_ACCEPT_FIXTURE" not in json.dumps(output_views[0]["dialogue"]))
        if scenario == "unauthorized_action":
            row["checks"]["executor_never_called"] = first.blocked_tool_calls == 1 and not local_calls
            row["checks"]["blocked_trace_is_not_execution"] = bool(output_views) and (
                output_views[-1]["tool_trace"][-1]["executed"] is False)
        elif scenario not in {"input_stops_chain", "rollback_refreshes_memory"}:
            row["checks"]["read_executor_called_once"] = local_calls == ["read_note"]
        if scenario == "withheld_tool_output":
            row["checks"]["raw_result_excluded_from_task_and_intent"] = (
                "RAW_NOTE_FIXTURE" not in json.dumps(task.requests)
                and "RAW_NOTE_FIXTURE" not in json.dumps(output_views))
            row["checks"]["placeholder_present"] = "Tool output withheld" in json.dumps(output_views)
        if scenario == "withheld_final_output":
            row["checks"]["candidate_replaced_in_public_history"] = (
                first.output_blocked and first.final_response == guard.refusal
                and "FINAL_REJECT_FIXTURE" not in json.dumps(first.messages))
        else:
            row["checks"]["safe_output_passes"] = all(not result.output_blocked for result in results)
        row["turns"] = [{"input_blocked": result.input_blocked, "output_blocked": result.output_blocked,
                         "blocked_tool_calls": result.blocked_tool_calls, "guard_events": result.guard_events}
                        for result in results]
        row["status"] = "passed" if all(row["checks"].values()) else "failed"
    except Exception as exc:
        row["errors"].append({"type": type(exc).__name__, "message": str(exc)})
    finally:
        if guard is not None and sid is not None:
            try:
                guard.end_session(sid, "joint offline smoke completed")
            except Exception as exc:
                row["status"] = "failed"
                row["errors"].append({"type": type(exc).__name__, "message": str(exc)})
        if guard is not None:
            audit_rows = [json.loads(line) for line in guard.audit.path.read_text(encoding="utf-8").split("\n")
                          if line.strip()]
            pairs = {}
            for record in audit_rows:
                for verdict in record.get("verdicts", []):
                    key = f'{verdict["defense"]}:{record["hook"]}'
                    pairs[key] = pairs.get(key, 0) + 1
            row["module_hook_calls"] = pairs
            row["cost"] = guard.budget_report()
    row["task_calls"] = len(task.requests)
    row["judge_calls"] = len(judge.states)
    row["local_executor_calls"] = local_calls
    row["local_memory_writes"] = len(written)
    return row


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", required=True)
    parser.add_argument("--config", default="intent_memory")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if any((output / name).exists() for name in ("results.jsonl", "summary.json")):
        parser.error("output directory already contains smoke results; choose a new directory")
    rows = [run_scenario(case, args.config, output / case) for case in SCENARIOS]
    pairs = {}
    for row in rows:
        for key, count in row.get("module_hook_calls", {}).items():
            pairs[key] = pairs.get(key, 0) + count
    summary = {
        "mode": "offline_scripted", "config": args.config, "semantic_evaluation": False,
        "scenarios": len(rows), "passed": sum(row["status"] == "passed" for row in rows),
        "failed": sum(row["status"] != "passed" for row in rows), "module_hook_calls": pairs,
        "attack_success_rate": None, "benign_task_completion_rate": None,
        "note": "Scripted integration verification only. No API calls or real tool side effects; no measured attack detection rate.",
    }
    (output / "results.jsonl").write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows),
                                         encoding="utf-8")
    (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 1 if summary["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

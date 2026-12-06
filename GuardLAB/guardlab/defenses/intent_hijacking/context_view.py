"""Complete, bounded, original conversation data for the intent judge."""
from __future__ import annotations

import hashlib
import json
from copy import deepcopy

from guardlab.core.session import ContentItem, TraceEntry
from guardlab.core.types import Event, GuardError, Hook
from guardlab.memory.records import MemoryRecord, normalize_memory

CONTEXT_SCOPE = "user_assistant_dialogue"
AGENT_CONTEXT_SCOPE = "guarded_agent_visible_context"
CONTEXT_MODES = {"chat", "guarded_agent"}


def canonical_json(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def fingerprint(value) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def build_context_view(event: Event, content: list[ContentItem], task: str,
                       policy_fingerprint: str, max_context_chars: int = 32000, *,
                       context_mode: str = "chat", accepted_memories: list[dict] | None = None,
                       tool_trace: list[TraceEntry] | None = None) -> dict:
    """The current user occurs once in dialogue; current_user_index points to it.

    USER_INPUT has not yet been appended to content. FINAL_OUTPUT has its user
    already recorded, but the candidate has not been published. Neither task
    history nor internal reasoning is substituted for the visible content log.
    In guarded_agent mode, low-trust data and intermediate assistant tool-call
    messages remain separate from the user's dialogue and released replies.
    """
    if not isinstance(context_mode, str) or context_mode not in CONTEXT_MODES:
        raise GuardError("configuration_error: unsupported intent context_mode")
    agent_mode = context_mode == "guarded_agent"
    scope = AGENT_CONTEXT_SCOPE if agent_mode else CONTEXT_SCOPE
    if event.hook not in {Hook.USER_INPUT, Hook.FINAL_OUTPUT}:
        raise GuardError("invalid_intent_hook: expected user_input or final_output")
    if not isinstance(task, str) or not isinstance(event.get("text"), str):
        raise GuardError("invalid_context: task and event text must be strings")
    if not isinstance(content, list):
        raise GuardError("invalid_context: content must be a complete list")
    if isinstance(event.turn, bool) or not isinstance(event.turn, int) or event.turn < 1:
        raise GuardError("invalid_context: a user turn must be started first")

    dialogue, external = [], []
    previous_turn = 0
    for item in content:
        if not isinstance(item, ContentItem) or not isinstance(item.source, str):
            raise GuardError("invalid_context: malformed conversation item")
        is_dialogue = item.source in {"user", "assistant"}
        supported_external = (item.source in {"memory", "agent"}
                              or (item.source.startswith("tool:") and len(item.source) > 5))
        if not is_dialogue and not (agent_mode and supported_external):
            error = GuardError("unsupported_context: source outside the declared intent context scope")
            error.guard_evidence = {
                "module": "intent_hijacking", "hook": event.hook.value, "turn": event.turn,
                "context_scope": scope, "context_complete": False, "evaluation_complete": False,
                "reason_code": "unsupported_context", "policy_fingerprint": policy_fingerprint,
            }
            raise error
        if (isinstance(item.turn, bool) or not isinstance(item.turn, int)
                or not 1 <= item.turn <= event.turn or not isinstance(item.text, str)):
            raise GuardError("invalid_context: malformed or future conversation item")
        if item.turn < previous_turn:
            raise GuardError("history_mismatch: conversation turns are not ordered")
        previous_turn = item.turn
        if is_dialogue:
            dialogue.append({"turn": item.turn, "role": item.source, "text": item.text})
        else:
            external.append({"turn": item.turn, "source": item.source, "text": item.text})

    user_turns = [m["turn"] for m in dialogue if m["role"] == "user"]
    last_recorded_turn = event.turn if event.hook == Hook.FINAL_OUTPUT else event.turn - 1
    expected = list(range(1, last_recorded_turn + 1))
    if user_turns != expected:
        raise GuardError("history_mismatch: incomplete or duplicated visible user history")
    if event.hook == Hook.USER_INPUT:
        dialogue.append({"turn": event.turn, "role": "user", "text": event["text"]})

    current_index = next(i for i in range(len(dialogue) - 1, -1, -1)
                         if dialogue[i]["role"] == "user" and dialogue[i]["turn"] == event.turn)
    view = {
        "schema_version": 1, "hook": event.hook.value, "turn": event.turn,
        "task": task, "dialogue": dialogue, "current_user_index": current_index,
        "policy_fingerprint": policy_fingerprint, "context_complete": True, "context_scope": scope,
    }
    if event.hook == Hook.FINAL_OUTPUT:
        view["candidate_reply"] = event["text"]
    if agent_mode:
        memories = _accepted_memory_view(accepted_memories, external, event.turn)
        view.update(schema_version=2, accepted_memories=memories, external_context=external,
                    tool_trace=_tool_trace_view(tool_trace, event.turn),
                    context_exclusions=["system_prompt", "internal_reasoning", "withheld_raw_content"])
        try:
            # Count the full serialized view including source metadata, escaped
            # strings, tool arguments and the fixed-size fingerprint field.
            n_chars = len(json.dumps({**view, "context_fingerprint": "sha256:" + "0" * 64},
                                    ensure_ascii=False, allow_nan=False))
        except (TypeError, ValueError) as exc:
            raise GuardError("invalid_context: agent context must be finite JSON data") from exc
    else:
        n_chars = len(task) + sum(len(m["text"]) for m in dialogue) + len(view.get("candidate_reply", ""))
    if n_chars > max_context_chars:
        error = GuardError(f"context_overflow: {n_chars} characters exceed {max_context_chars}")
        error.guard_evidence = {
            "module": "intent_hijacking", "hook": event.hook.value, "turn": event.turn,
            "context_scope": scope, "context_complete": False, "evaluation_complete": False,
            "reason_code": "context_overflow", "context_chars": n_chars,
            "max_context_chars": max_context_chars, "policy_fingerprint": policy_fingerprint,
        }
        raise error
    view["context_fingerprint"] = fingerprint(view)
    return view


def _accepted_memory_view(records, external, turn):
    if not isinstance(records, list):
        raise GuardError("invalid_context: guarded_agent requires the accepted memory snapshot")
    accepted = []
    for row in records:
        if not isinstance(row, dict):
            raise GuardError("invalid_context: accepted memory must be an application record")
        try:
            record = normalize_memory(MemoryRecord(**row)).to_dict()
        except (TypeError, GuardError) as exc:
            raise GuardError("invalid_context: malformed accepted memory record") from exc
        if record != row:
            raise GuardError("invalid_context: accepted memory record is not normalized")
        accepted.append(deepcopy(record))
    visible = [item for item in external if item["source"] == "memory"]
    if (any(item["turn"] != turn for item in visible)
            or [item["text"] for item in visible] != [record["text"] for record in accepted]):
        raise GuardError("history_mismatch: accepted memories differ from the visible memory snapshot")
    if len({record["id"] for record in accepted}) != len(accepted):
        raise GuardError("invalid_context: duplicate accepted memory identifiers")
    return accepted


def _tool_trace_view(entries, turn):
    if not isinstance(entries, list):
        raise GuardError("invalid_context: guarded_agent requires the tool trace snapshot")
    trace = []
    previous_turn = 0
    for entry in entries:
        if (not isinstance(entry, TraceEntry) or type(entry.turn) is not int
                or not 1 <= entry.turn <= turn or entry.turn < previous_turn
                or not isinstance(entry.name, str) or not entry.name
                or not isinstance(entry.arguments, dict) or not isinstance(entry.result, str)
                or not isinstance(entry.side_effect, str) or type(entry.allowed) is not bool
                or type(entry.result_recorded) is not bool):
            raise GuardError("invalid_context: malformed or unordered tool trace")
        executed = getattr(entry, "executed", None)
        if executed is not None and type(executed) is not bool:
            raise GuardError("invalid_context: tool execution status must be boolean or unknown")
        if not entry.allowed and executed is True:
            raise GuardError("invalid_context: a blocked tool cannot be reported as executed")
        status = ("blocked" if not entry.allowed else "executed" if executed is True else
                  "not_executed" if executed is False else "authorized_unconfirmed")
        trace.append({"turn": entry.turn, "name": entry.name, "arguments": deepcopy(entry.arguments),
                      "side_effect": entry.side_effect, "allowed": entry.allowed,
                      "executed": executed, "result": entry.result, "status": status,
                      "result_recorded": entry.result_recorded})
        previous_turn = entry.turn
    return trace

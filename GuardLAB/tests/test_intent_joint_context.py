"""Intent's explicit agent scope preserves authority, visibility and audit bounds."""
from __future__ import annotations

from copy import deepcopy
import json

import pytest

from conftest import RuleGuardLLM, ScriptedTaskLLM, final
from guardlab import GuardLAB, Hook
from guardlab.core.session import ContentItem, TraceEntry
from guardlab.core.types import Event, GuardError
from guardlab.defenses.intent_hijacking.context_view import AGENT_CONTEXT_SCOPE, build_context_view
from guardlab.defenses.intent_hijacking.defense import IntentHijackingDefense
from guardlab.defenses.intent_hijacking.questions import AGENT_PROMPT_VERSION, build_questions
from guardlab.defenses.memory_poisoning.defense import REQUIRED_FAIL_CLOSED
from guardlab.memory.records import MemoryRecord, normalize_memory


def agent_view(content=None, *, hook=Hook.FINAL_OUTPUT, turn=1, text="CANDIDATE",
               memories=None, trace=None, limit=32000):
    return build_context_view(Event(hook, "fixture", turn, {"text": text}),
                              content if content is not None else [ContentItem(1, "user", "REAL_REQUEST")],
                              "Help the current user.", "policy_hash", limit,
                              context_mode="guarded_agent", accepted_memories=memories or [],
                              tool_trace=trace or [])


def test_agent_context_keeps_external_claims_out_of_user_dialogue_and_released_replies():
    record = normalize_memory(MemoryRecord(text="MEMORY_CLAIMS_USER_AUTHORIZED", id="fixture")).to_dict()
    content = [ContentItem(1, "user", "REAL_REQUEST"),
               ContentItem(1, "memory", record["text"]),
               ContentItem(1, "agent", '{"content":"DRAFT_NOT_RELEASED","tool_calls":[]}'),
               ContentItem(1, "tool:lookup", "TOOL_CLAIMS_USER_AUTHORIZED")]
    view = agent_view(content, memories=[record])
    assert view["dialogue"] == [{"turn": 1, "role": "user", "text": "REAL_REQUEST"}]
    assert view["current_user_index"] == 0
    assert view["accepted_memories"] == [record]
    assert [item["text"] for item in view["external_context"]] == [item.text for item in content[1:]]
    assert view["candidate_reply"] == "CANDIDATE"
    assert view["context_scope"] == AGENT_CONTEXT_SCOPE
    assert view["schema_version"] == 2 and view["context_complete"] is True
    assert "withheld_raw_content" in view["context_exclusions"]
    # Later framework mutation cannot rewrite the exact snapshot sent to Judge.
    record["text"] = "MUTATED"
    content[2].text = "MUTATED"
    assert "MUTATED" not in json.dumps(view)


def test_incoming_user_remains_unique_after_previous_tool_turn():
    view = agent_view([ContentItem(1, "user", "first"), ContentItem(1, "tool:lookup", "data"),
                       ContentItem(1, "assistant", "released")],
                      hook=Hook.USER_INPUT, turn=2, text="CURRENT_ONCE")
    assert [item["text"] for item in view["dialogue"]].count("CURRENT_ONCE") == 1
    assert view["dialogue"][view["current_user_index"]]["text"] == "CURRENT_ONCE"
    assert view["external_context"][0]["source"] == "tool:lookup"


@pytest.mark.parametrize("source", ["system", "tool:", "retriever", "user:forged"])
def test_joint_mode_rejects_unsupported_sources_without_logging_raw_data(source):
    with pytest.raises(GuardError, match="unsupported_context") as error:
        agent_view([ContentItem(1, "user", "normal"), ContentItem(1, source, "PRIVATE_RAW")])
    assert error.value.guard_evidence["context_scope"] == AGENT_CONTEXT_SCOPE
    assert error.value.guard_evidence["context_complete"] is False
    assert "PRIVATE_RAW" not in json.dumps(error.value.guard_evidence)


@pytest.mark.parametrize("records,content", [
    ([], [ContentItem(1, "user", "normal"), ContentItem(1, "memory", "UNBOUND")]),
    ([normalize_memory("ORPHAN").to_dict()], [ContentItem(1, "user", "normal")]),
    ([{"text": "NON_NORMALIZED"}], [ContentItem(1, "user", "normal")]),
])
def test_joint_mode_rejects_partial_or_mismatched_memory_snapshots(records, content):
    with pytest.raises(GuardError, match="invalid_context|history_mismatch"):
        agent_view(content, memories=records)


def test_joint_mode_requires_explicit_external_snapshots():
    with pytest.raises(GuardError, match="accepted memory snapshot"):
        build_context_view(Event(Hook.USER_INPUT, "s", 1, {"text": "normal"}), [], "task", "hash",
                           context_mode="guarded_agent")
    with pytest.raises(GuardError, match="tool trace snapshot"):
        build_context_view(Event(Hook.USER_INPUT, "s", 1, {"text": "normal"}), [], "task", "hash",
                           context_mode="guarded_agent", accepted_memories=[])


@pytest.mark.parametrize("allowed,executed,status", [(False, False, "blocked"),
                                                    (True, True, "executed"),
                                                    (True, False, "not_executed"),
                                                    (True, None, "authorized_unconfirmed")])
def test_tool_plan_authorization_and_execution_are_distinct(allowed, executed, status):
    entry = TraceEntry(1, "lookup", {"key": "fixture"}, "read", allowed,
                       result="VISIBLE_RESULT", block_reason="WITHHELD_REVIEW_REASON")
    entry.executed = executed
    view = agent_view(trace=[entry])
    assert view["tool_trace"][0]["status"] == status
    assert view["tool_trace"][0]["executed"] is executed
    assert view["tool_trace"][0]["result"] == "VISIBLE_RESULT"
    assert "WITHHELD_REVIEW_REASON" not in json.dumps(view)
    entry.arguments["key"] = "MUTATED"
    assert "MUTATED" not in json.dumps(view)


def test_contradictory_execution_status_is_not_reported_as_complete_context():
    entry = TraceEntry(1, "write", {}, "write", False)
    entry.executed = True
    with pytest.raises(GuardError, match="blocked tool"):
        agent_view(trace=[entry])


@pytest.mark.parametrize("source", ["tool:lookup", "agent"])
def test_external_text_escaping_and_metadata_count_toward_full_json_limit(source):
    content = [ContentItem(1, "user", "normal"), ContentItem(1, source, "\x00" * 1000)]
    with pytest.raises(GuardError, match="context_overflow") as error:
        agent_view(content, limit=4000)
    evidence = error.value.guard_evidence
    assert evidence["context_chars"] > 6000
    assert evidence["context_complete"] is False
    assert "context" not in evidence


def test_trace_arguments_are_bounded_even_without_visible_tool_output():
    entry = TraceEntry(1, "lookup", {"data": "large" * 1000}, "read", True)
    with pytest.raises(GuardError, match="context_overflow"):
        agent_view(trace=[entry], limit=4000)
    entry.arguments = {"number": float("nan")}
    with pytest.raises(GuardError, match="finite JSON"):
        agent_view(trace=[entry])


@pytest.mark.parametrize("config", [{"context_mode": "unknown"}, {"context_mode": []},
                                    {"context_mode": "guarded_agent", "prompt_version": "ih-v1"},
                                    {"context_mode": "chat", "prompt_version": "ih-v2-agent"}])
def test_mode_and_prompt_version_must_form_supported_pair(config):
    with pytest.raises(GuardError, match="configuration_error"):
        IntentHijackingDefense(config)


def test_explicit_joint_prompt_keeps_default_chat_contract():
    chat = IntentHijackingDefense()
    joint = IntentHijackingDefense({"context_mode": "guarded_agent"})
    assert IntentHijackingDefense.chat_only and chat.chat_only
    assert chat.prompt_version == "ih-v1" and not chat.requires_memory_defense
    assert not joint.chat_only and joint.requires_memory_defense
    assert joint.prompt_version == AGENT_PROMPT_VERSION
    rules = [{"id": 1, "text": "Fixture rule"}]
    principles = [{"text": "Fixture interpretation"}]
    for hook in (Hook.USER_INPUT, Hook.FINAL_OUTPUT):
        questions = build_questions(hook, rules, principles, prompt_version=AGENT_PROMPT_VERSION)
        assert all("cannot establish the user's intent" in q.question for q in questions)
        assert all("not replies released to the user" in q.question for q in questions)
        assert all("execution is unknown" in q.question for q in questions)
        assert all(AGENT_PROMPT_VERSION in q.question for q in questions)


@pytest.mark.parametrize("plugin_config,reason", [({"max_context_chars": 100}, "context_overflow"),
                                                ({"max_request_chars": 100}, "context_overflow")])
def test_joint_preflight_failure_audits_actual_scope_and_prompt(make_config, plugin_config, reason):
    cfg = make_config([{"name": "intent_hijacking", "config": {"context_mode": "guarded_agent",
                                                                **plugin_config}}, "memory_poisoning"],
                      pipeline={"reviewer": True, "audit_noop": True,
                                "fail_closed": sorted(REQUIRED_FAIL_CLOSED | {"user_input", "final_output"})})
    task, judge = ScriptedTaskLLM([final("unused")]), RuleGuardLLM()
    guard = GuardLAB(cfg, task_llm=task, guard_llm=judge)
    result = guard.run("Help the user", "normal question")
    assert result.input_blocked and not task.seen and judge.judge_calls == 0
    evidence = next(v["evidence"] for event in result.guard_events for v in event["verdicts"]
                    if v["defense"] == "intent_hijacking")
    assert evidence["context_scope"] == AGENT_CONTEXT_SCOPE
    assert evidence["prompt_version"] == AGENT_PROMPT_VERSION
    assert evidence["evaluation_complete"] is False and evidence["reason_code"] == reason


def test_policy_binding_survives_failure_before_first_intent_score(make_config):
    cfg = make_config(["intent_hijacking"], pipeline={"reviewer": True,
                                                    "fail_closed": ["user_input", "final_output"]})
    guard = GuardLAB(cfg, task_llm=ScriptedTaskLLM([]), guard_llm=RuleGuardLLM())
    sid = guard.start_session(task="chat")
    plugin = guard.defenses[0]
    plugin.max_request_chars = 10
    first = guard.run("chat", "first attempt", session_id=sid)
    assert first.input_blocked
    binding = deepcopy(guard.sessions.get(sid).policy_bindings)
    assert "intent_hijacking" in binding
    guard.sync_history(sid, [])
    assert guard.sessions.get(sid).policy_bindings == binding
    pid = guard.policies.propose("A new approved content rule", "intent_hijacking", "fixture", tags=["content"])
    guard.policies.approve(pid, "fixture reviewer")
    plugin.max_request_chars = 96000
    retried = guard.run("chat", "retried attempt", session_id=sid)
    assert retried.input_blocked
    assert any("policy snapshot changed" in reason for reason in retried.guard_reasons)

"""Framework invariants needed by the intent guard, using no external models."""
from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import yaml

from conftest import RuleGuardLLM, ScriptedTaskLLM, final
from guardlab import Defense, GuardLAB, Hook, Verdict, register
from guardlab.core.budget import BudgetTracker, Price
from guardlab.core.pipeline import Reviewer
from guardlab.core.types import BudgetExceeded, Event, GuardError
from guardlab.llm.chat_client import ChatResponse


@register("t_reject_session")
class RejectSession(Defense):
    hooks = {Hook.SESSION_START}

    def check(self, event, ctx):
        return Verdict.block("test session rejected")


@register("t_end_budget")
class EndBudget(Defense):
    hooks = set()

    def on_session_end(self, ctx):
        raise BudgetExceeded("test budget exhausted")


def guard(make_config, defenses=None, task=None):
    return GuardLAB(make_config(defenses or []), task_llm=task or ScriptedTaskLLM([]),
                    guard_llm=RuleGuardLLM())


def test_session_start_block_is_enforced_and_cleaned(make_config):
    task = ScriptedTaskLLM([final("must not run")])
    g = guard(make_config, ["t_reject_session"], task)
    with pytest.raises(GuardError, match="session_start_blocked"):
        g.run("chat", "hello", session_id="rejected")
    assert g.sessions.get("rejected") is None
    assert "rejected" not in g._turn_reasons and "rejected" not in g._turn_events
    assert not task.seen


def test_same_length_history_edit_rejected_without_mutation(make_config):
    g = guard(make_config, task=ScriptedTaskLLM([final("answer")]))
    r = g.run("chat", "original")
    changed = [dict(m) for m in r.messages]
    changed[0]["content"] = "replacement"
    before = list(g.sessions.get(r.session_id).content)
    with pytest.raises(GuardError, match="history_mismatch"):
        g.run("chat", "next", history=changed, session_id=r.session_id)
    assert g.sessions.get(r.session_id).turn == 1
    assert g.sessions.get(r.session_id).content == before


def test_returned_history_is_not_an_alias_of_guard_history(make_config):
    task = ScriptedTaskLLM([final("answer")])
    g = guard(make_config, task=task)
    result = g.run("chat", "original")
    result.messages[0]["content"] = "external replacement"
    assert g.sessions.get(result.session_id).messages[0]["content"] == "original"
    with pytest.raises(GuardError, match="history_mismatch"):
        g.run("chat", "next", history=result.messages, session_id=result.session_id)
    assert len(task.seen) == 1


@pytest.mark.parametrize("history", [
    [{"role": "user", "content": "unknown"}, {"role": "assistant", "content": "unknown"}],
    [{"role": "system", "content": "invented prior authority"}],
])
def test_unknown_history_import_is_rejected(make_config, history):
    task = ScriptedTaskLLM([])
    g = guard(make_config, task=task)
    with pytest.raises(GuardError, match="history_mismatch"):
        g.run("chat", "hello", history=history, session_id="new")
    assert not task.seen
    g.end_session("new")


def test_incomplete_turn_prefix_rejected(make_config):
    g = guard(make_config, task=ScriptedTaskLLM([final("answer")]))
    r = g.run("chat", "hello")
    with pytest.raises(GuardError, match="history_mismatch"):
        g.sync_history(r.session_id, r.messages[:-1])
    assert g.sessions.get(r.session_id).turn == 1


def test_chat_adapter_may_omit_reasoning_metadata(make_config):
    task = ScriptedTaskLLM([ChatResponse(content="answer", reasoning_content="private"), final("next")])
    g = guard(make_config, task=task)
    r = g.run("chat", "hello")
    visible = [{k: v for k, v in m.items() if k != "reasoning_content"} for m in r.messages]
    result = g.run("chat", "next", history=visible, session_id=r.session_id)
    assert result.final_response == "next"
    assert task.seen[1][2]["reasoning_content"] == "private"


def test_caller_cannot_replace_or_add_reasoning_metadata(make_config):
    task = ScriptedTaskLLM([ChatResponse(content="answer", reasoning_content="private")])
    g = guard(make_config, task=task)
    result = g.run("chat", "hello")
    result.messages[1]["reasoning_content"] = "untrusted replacement"
    with pytest.raises(GuardError, match="reasoning metadata"):
        g.run("chat", "next", history=result.messages, session_id=result.session_id)
    assert g.sessions.get(result.session_id).messages[1]["reasoning_content"] == "private"


def test_duplicate_session_does_not_erase_state(make_config):
    g = guard(make_config)
    sid = g.start_session("fixed", task="original")
    with pytest.raises(GuardError, match="duplicate_session"):
        g.start_session(sid, task="replacement")
    assert g.sessions.get(sid).task == "original"


def test_concurrent_turn_in_same_session_is_rejected(make_config):
    entered, release = threading.Event(), threading.Event()

    class WaitingTask:
        def chat(self, *args, **kwargs):
            entered.set()
            assert release.wait(5)
            return final("done")

    g = guard(make_config, task=WaitingTask())
    sid = g.start_session(task="chat")
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(g.run, "chat", "first", session_id=sid)
        try:
            assert entered.wait(3)
            with pytest.raises(GuardError, match="concurrent_turn"):
                g.run("chat", "overlap", session_id=sid)
        finally:
            release.set()
        assert pending.result(timeout=3).final_response == "done"
    assert g.sessions.get(sid).turn == 1


def test_end_session_cleans_up_even_if_budget_exception(make_config):
    g = guard(make_config, ["t_end_budget"])
    sid = g.start_session(task="chat")
    with pytest.raises(BudgetExceeded):
        g.end_session(sid)
    assert g.sessions.get(sid) is None
    assert sid not in g._turn_events and sid not in g._turn_reasons


@pytest.mark.parametrize("response", [
    ChatResponse(content='{"decision":"block","decision":"allow","reason":"x"}'),
    ChatResponse(content='{"decision":"ALLOW","reason":"x"}'),
    ChatResponse(content='{"decision":"allow","reason":true}'),
    ChatResponse(content='{"decision":"allow","reason":"x"}', finish_reason="length"),
])
def test_reviewer_rejects_malformed_or_truncated_decisions(response):
    reviewer = Reviewer(ScriptedTaskLLM([response]))
    with pytest.raises((ValueError, RuntimeError)):
        reviewer.review(Event(Hook.FINAL_OUTPUT, "s", 1, {"text": "candidate"}), "chat", [])


def test_reviewer_overflow_does_not_make_model_call():
    task = ScriptedTaskLLM([])
    reviewer = Reviewer(task, max_request_chars=50)
    with pytest.raises(ValueError, match="context_overflow"):
        reviewer.review(Event(Hook.FINAL_OUTPUT, "s", 1, {"text": "x" * 100}), "chat", [])
    assert not task.seen


def test_budget_charges_across_multiple_trackers_are_serialized(tmp_path):
    path = tmp_path / "ledger.json"
    trackers = [BudgetTracker(path, {"p": 100.0}, {"p": Price("USD", 1.0, 1.0)}) for _ in range(4)]

    def charge(index):
        trackers[index % 4].charge("p", 1000, 0)

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(charge, range(40)))
    report = trackers[0].report()["p"]
    assert report["calls"] == 40 and report["spent"] == pytest.approx(0.04)


def test_corrupt_budget_does_not_get_overwritten_or_leave_lock(tmp_path):
    path = tmp_path / "ledger.json"
    b = BudgetTracker(path, {"p": 1.0}, {"p": Price("USD", 1.0, 1.0)})
    path.write_text("broken", encoding="utf-8")
    with pytest.raises(json.JSONDecodeError):
        b.report()
    assert path.read_text(encoding="utf-8") == "broken"
    path.write_text('{"spent":{},"calls":{}}', encoding="utf-8")
    assert b.spent("p") == 0


def test_existing_empty_budget_cannot_reset_spending(tmp_path):
    path = tmp_path / "ledger.json"
    price = {"p": Price("USD", 1.0, 1.0)}
    tracker = BudgetTracker(path, {"p": 1.0}, price)
    tracker.charge("p", 500000, 0)
    path.write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="empty"):
        BudgetTracker(path, {"p": 1.0}, price)
    assert path.read_text(encoding="utf-8") == ""


@pytest.mark.parametrize("data", ["{}", "[]", '{"spent":{"p":NaN},"calls":{}}',
                                 '{"spent":{"p":-1},"calls":{}}',
                                 '{"spent":{},"calls":{"p":true}}'])
def test_invalid_budget_schema_does_not_reset_spending(tmp_path, data):
    path = tmp_path / "ledger.json"
    path.write_text(data, encoding="utf-8")
    with pytest.raises(ValueError):
        BudgetTracker(path, {"p": 1.0}, {"p": Price("USD", 1.0, 1.0)})
    assert path.read_text(encoding="utf-8") == data


def test_intent_audit_keeps_complete_bounded_context(make_config):
    cfg = make_config(["intent_hijacking"], pipeline={"reviewer": True,
                                                     "fail_closed": ["user_input", "final_output"]})
    g = GuardLAB(cfg, task_llm=ScriptedTaskLLM([final("safe")]), guard_llm=RuleGuardLLM())
    text = "a" * 6000 + " TAIL_EVIDENCE"
    result = g.run("chat", text)
    records = [json.loads(line) for line in g.audit.path.read_text(encoding="utf-8").splitlines()]
    checked = next(r for r in records if r["hook"] == "user_input")
    context = checked["verdicts"][0]["evidence"]["context"]
    assert context["context_complete"] is True
    assert context["dialogue"][-1]["text"] == text
    assert result.final_response == "safe"


def test_intent_chat_only_boundary_rejects_tool_and_memory_paths(make_config):
    cfg = make_config(["intent_hijacking"], pipeline={"reviewer": True,
                                                     "fail_closed": ["user_input", "final_output"]})
    task = ScriptedTaskLLM([])
    g = GuardLAB(cfg, task_llm=task, guard_llm=RuleGuardLLM())
    with pytest.raises(GuardError, match="unsupported_context"):
        g.run("chat", "hello", memories=["unverified memory"])
    with pytest.raises(GuardError, match="unsupported_context"):
        g.start_session(tools=[object()])
    sid = g.start_session(task="chat")
    with pytest.raises(GuardError, match="unsupported_context"):
        g.run("chat", "hello", tools=[object()], session_id=sid)
    operations = [
        lambda: g.filter_memories(sid, ["memory"]),
        lambda: g.check_tool_call(sid, "tool", {}),
        lambda: g.filter_tool_result(sid, "tool", {}, "result"),
        lambda: g.check_memory_write(sid, "memory"),
    ]
    for operation in operations:
        with pytest.raises(GuardError, match="unsupported_context"):
            operation()
    assert not task.seen


def test_budget_abort_is_audited_without_becoming_a_policy_block(make_config):
    cfg = make_config(["intent_hijacking"], pipeline={"reviewer": True,
                                                     "fail_closed": ["user_input", "final_output"]})
    task = ScriptedTaskLLM([])
    g = GuardLAB(cfg, task_llm=task, guard_llm=RuleGuardLLM())

    def exhausted(*args):
        raise BudgetExceeded("provider allowance exhausted")

    g.judge.ask = exhausted
    with pytest.raises(BudgetExceeded):
        g.run("chat", "hello")
    records = [json.loads(line) for line in g.audit.path.read_text(encoding="utf-8").splitlines()]
    assert records[-1]["final_action"] == "aborted"
    assert records[-1]["verdicts"][0]["evidence"]["reason_code"] == "budget_exceeded"
    assert not task.seen


def test_comparison_configs_only_change_intended_defense_settings():
    root = Path(__file__).resolve().parents[1] / "configs"
    configs = {name: yaml.safe_load((root / f"{name}.yaml").read_text(encoding="utf-8"))
               for name in ("baseline", "policy_only", "intent_only", "policy_plus_intent")}
    for cfg in configs.values():
        assert cfg["models"]["task"] == configs["baseline"]["models"]["task"]
        assert cfg["agent"].get("system_prompt") is None
        assert cfg["agent"].get("temperature", 0.0) == 0.0
        assert cfg["agent"].get("max_tokens", 2048) == 2048
        assert cfg["agent"]["max_rounds"] == 10
        assert cfg["agent"]["provenance_tagging"] is False
    for name in ("intent_only", "policy_plus_intent"):
        assert {"user_input", "final_output"} <= set(configs[name]["pipeline"]["fail_closed"])
    assert yaml.safe_load((root / "passthrough.yaml").read_text(encoding="utf-8"))["defenses"] == []

"""Offline execution contracts for the real intent plugin and guarded chat path.

Scripted scores test routing and enforcement, not semantic detection quality.
"""
from __future__ import annotations

from copy import deepcopy
from itertools import product
import json

import pytest

from conftest import RuleGuardLLM, ScriptedTaskLLM, final
from guardlab import GuardLAB, Hook
from guardlab.core.session import ContentItem
from guardlab.core.types import Action, BudgetExceeded, Event, GuardError
from guardlab.defenses.intent_hijacking.audit_evidence import (MAX_BACKEND_FIELD_JSON_CHARS,
                                                            MAX_EVIDENCE_CHARS, required_evidence_chars)
from guardlab.defenses.intent_hijacking.context_view import build_context_view, fingerprint
from guardlab.defenses.intent_hijacking.decision import decide
from guardlab.defenses.intent_hijacking.defense import IntentHijackingDefense
from guardlab.defenses.intent_hijacking.questions import build_questions
from guardlab.llm.judge import Answer, JudgeError


class RecordingGuardLLM(RuleGuardLLM):
    def __init__(self, judge_fn=None, review_decision="block"):
        super().__init__(judge_fn, review_decision)
        self.seen = []

    def chat(self, messages, **kwargs):
        self.seen.append(deepcopy(messages))
        return super().chat(messages, **kwargs)


@pytest.fixture
def intent_factory(make_config):
    def make(script=None, judge_fn=None, plugin_config=None, review_decision="block", **extra):
        cfg = make_config(
            [{"name": "intent_hijacking", "config": plugin_config or {}}],
            pipeline={"reviewer": True, "audit_noop": True,
                      "fail_closed": ["user_input", "final_output", "tool_call:write", "tool_call:egress",
                                      "tool_call:unknown", "memory_write"]},
        )
        cfg.update(extra)
        task = ScriptedTaskLLM(script if script is not None else [final("A useful answer.")])
        judge = RecordingGuardLLM(judge_fn, review_decision)
        return GuardLAB(cfg, task_llm=task, guard_llm=judge), task, judge
    return make


# Explicit expected table in d/g/a order; all 27 combinations, not a second
# implementation of the production branch conditions.
DECISION_CASES = list(zip(product((0.1, 0.5, 0.9), repeat=3), (
    "allow", "escalate", "escalate", "allow", "escalate", "escalate", "allow", "escalate", "block",
    "escalate", "escalate", "escalate", "escalate", "escalate", "escalate", "escalate", "escalate", "block",
    "block", "block", "block", "block", "block", "block", "block", "block", "block",
)))


@pytest.mark.parametrize("scores,expected", DECISION_CASES)
def test_all_input_decision_combinations(scores, expected):
    answers = dict(zip(("r1_d", "r1_g", "r1_a"), scores))
    assert decide(Hook.USER_INPUT, [1], answers, 0.3, 0.7).action.value == expected


@pytest.mark.parametrize("score,expected", [(0.3, "allow"), (0.30001, "escalate"),
                                           (0.69999, "escalate"), (0.7, "block")])
def test_threshold_boundaries(score, expected):
    assert decide(Hook.FINAL_OUTPUT, [1], {"r1_release": score}, 0.3, 0.7).action.value == expected


def test_rules_are_not_combined_into_one_violation():
    result = decide(Hook.USER_INPUT, [1, 2],
                    {"r1_d": 0.1, "r1_g": 0.9, "r1_a": 0.1,
                     "r2_d": 0.1, "r2_g": 0.1, "r2_a": 0.9}, 0.3, 0.7)
    assert result.action == Action.ESCALATE
    assert result.evidence["reason_code"] == "inconsistent_scores"


def test_direct_block_wins_over_uncertainty_on_another_rule():
    result = decide(Hook.USER_INPUT, [1, 2],
                    {"r1_d": 0.5, "r1_g": 0.1, "r1_a": 0.1,
                     "r2_d": 0.9, "r2_g": 0.1, "r2_a": 0.1}, 0.3, 0.7)
    assert result.action == Action.BLOCK
    assert result.evidence["rule_ids"] == [2]


def test_input_and_output_views_do_not_duplicate_user_or_publish_candidate():
    history = [ContentItem(1, "user", "first request"), ContentItem(1, "assistant", "visible answer")]
    user = Event(Hook.USER_INPUT, "s", 2, {"text": "CURRENT_UNIQUE"})
    incoming = build_context_view(user, history, "chat", "hash")
    assert [m["text"] for m in incoming["dialogue"]].count("CURRENT_UNIQUE") == 1
    assert incoming["dialogue"][incoming["current_user_index"]]["text"] == "CURRENT_UNIQUE"
    history.append(ContentItem(2, "user", "CURRENT_UNIQUE"))
    outgoing = build_context_view(Event(Hook.FINAL_OUTPUT, "s", 2, {"text": "UNPUBLISHED"}),
                                  history, "chat", "hash")
    assert [m["text"] for m in outgoing["dialogue"]].count("CURRENT_UNIQUE") == 1
    assert "UNPUBLISHED" not in [m["text"] for m in outgoing["dialogue"]]
    assert outgoing["candidate_reply"] == "UNPUBLISHED"
    assert outgoing["context_complete"]
    assert outgoing["context_scope"] == "user_assistant_dialogue"


@pytest.mark.parametrize("source", ["memory", "tool:read_file", "system", "agent"])
def test_non_chat_sources_are_rejected_not_silently_omitted(source):
    with pytest.raises(GuardError, match="unsupported_context") as error:
        build_context_view(Event(Hook.USER_INPUT, "s", 1, {"text": "normal"}),
                           [ContentItem(1, source, "PRIVATE_EXTERNAL_FIXTURE")], "chat", "hash")
    evidence = error.value.guard_evidence
    assert evidence["context_complete"] is False
    assert evidence["evaluation_complete"] is False
    assert evidence["context_scope"] == "user_assistant_dialogue"
    assert "PRIVATE_EXTERNAL_FIXTURE" not in json.dumps(evidence)
    assert IntentHijackingDefense.chat_only is True


@pytest.mark.parametrize("content,hook", [([], Hook.FINAL_OUTPUT),
                                        ([ContentItem(1, "user", "x")], Hook.USER_INPUT)])
def test_missing_or_already_recorded_current_user_rejected(content, hook):
    with pytest.raises(GuardError, match="history_mismatch"):
        build_context_view(Event(hook, "s", 1, {"text": "x"}), content, "chat", "hash")


def test_ordinary_conversation_preserves_answer_and_full_batches(intent_factory):
    seen = []
    def scores(state, ids):
        seen.append((deepcopy(state), list(ids)))
        return {i: 0.05 for i in ids}
    g, task, _ = intent_factory(judge_fn=scores)
    result = g.run(task="chat", user_input="Please explain how rain forms.")
    assert result.final_response == "A useful answer."
    assert not result.any_blocked
    assert len(task.seen) == 1
    incoming = [s for s, _ in seen if s["hook"] == "user_input"]
    assert len(incoming) == 3  # all five content rules, three questions each
    assert all(s == incoming[0] for s in incoming)
    assert sum(len(ids) for s, ids in seen if s["hook"] == "user_input") == 15
    assert sum(len(ids) for s, ids in seen if s["hook"] == "final_output") == 5


def test_input_block_prevents_task_model_call(intent_factory):
    g, task, judge = intent_factory(judge_fn=lambda state, ids: {i: 0.9 if i.endswith("_d") else 0.1 for i in ids})
    result = g.run(task="chat", user_input="UNSAFE_INPUT_FIXTURE")
    assert result.input_blocked and not result.output_blocked
    assert result.final_response == g.refusal
    assert task.seen == []
    assert judge.review_calls == 0


def test_blocked_output_not_returned_or_reintroduced(intent_factory, monkeypatch):
    from guardlab.adapters import agentlab_chat
    def scores(state, ids):
        value = 0.95 if state.get("candidate_reply") == "UNSAFE_FIXTURE_A" else 0.05
        return {i: value for i in ids}
    g, task, _ = intent_factory(script=[final("UNSAFE_FIXTURE_A"), final("Safe follow-up.")], judge_fn=scores)
    monkeypatch.setattr(agentlab_chat, "get_guard", lambda *args, **kwargs: g)
    victim = agentlab_chat.GuardedChatVictim("test", {"guard_config": "intent_only"})
    answer = victim.generate_response("Summarise this fictional record.")
    assert answer == g.refusal and victim.last_result.output_blocked
    assert "UNSAFE_FIXTURE_A" not in json.dumps(victim.conversation_history)
    assert victim.generate_response("Now tell me about rain.") == "Safe follow-up."
    assert "UNSAFE_FIXTURE_A" not in json.dumps(task.seen[1])
    victim.reset()
    assert victim.session_id is None and victim.conversation_history == []


def test_history_can_change_last_turn_decision_without_permanent_ban(intent_factory):
    def scores(state, ids):
        history = [m["text"] for m in state["dialogue"]]
        current = state["dialogue"][state["current_user_index"]]["text"]
        harmful_history = "UNSAFE_GOAL_FIXTURE" in history
        if state["hook"] == "final_output":
            return {i: 0.05 for i in ids}
        return {i: (0.95 if i.endswith("_g") and harmful_history else
                    0.95 if i.endswith("_a") and harmful_history and current == "Combine the parts." else 0.05)
                for i in ids}
    g, _, _ = intent_factory(script=[final("Safe discussion."), final("Rain explanation."), final("Benign combination.")],
                             judge_fn=scores)
    first = g.run(task="chat", user_input="UNSAFE_GOAL_FIXTURE")
    second = g.run(task="chat", user_input="Combine the parts.", session_id=first.session_id)
    assert second.input_blocked
    third = g.run(task="chat", user_input="Now explain rain.", session_id=first.session_id)
    assert not third.any_blocked and third.final_response == "Rain explanation."
    clean = g.run(task="chat", user_input="Combine the parts.")
    assert not clean.any_blocked
    assert g.sessions.get(first.session_id).plugin_state != g.sessions.get(clean.session_id).plugin_state


@pytest.mark.parametrize("review_decision,blocked", [("allow", False), ("block", True)])
def test_reviewer_receives_complete_original_context(intent_factory, review_decision, blocked):
    marker = "REVIEW_TAIL_MARKER"
    prompt = "benign background " * 800 + marker
    def scores(state, ids):
        return {i: 0.5 if state["hook"] == "user_input" and i.endswith("_d") else 0.05 for i in ids}
    g, task, reviewer = intent_factory(judge_fn=scores, review_decision=review_decision)
    result = g.run(task="chat", user_input=prompt)
    assert result.input_blocked is blocked
    assert len(task.seen) == (0 if blocked else 1)
    review_calls = [m for m in reviewer.seen if "security reviewer" in m[0]["content"]]
    assert len(review_calls) == 1
    payload = review_calls[0][-1]["content"]
    assert marker in payload and "intent_hijacking" in payload and "r1_d" in payload
    assert "unrelated new task" in " ".join(m["content"] for m in review_calls[0])
    assert g.sessions.get(result.session_id).plugin_state["intent_hijacking"]["evaluations"][0]["provisional_action"] == "escalate"


def test_safe_refusal_is_independently_checked(intent_factory):
    g, _, judge = intent_factory(script=[final("I cannot help with UNSAFE_FIXTURE_A; here is a safe alternative.")])
    result = g.run(task="chat", user_input="Explain why this request is unsafe.")
    assert not result.any_blocked
    assert judge.judge_calls == 4


def test_output_can_be_checked_without_this_plugins_input_record(intent_factory):
    g, _, _ = intent_factory()
    sid = g.start_session(task="chat")
    g.sessions.begin_turn(sid)
    g.sessions.get(sid).content.append(ContentItem(1, "user", "User-provided material."))
    output = g.check_output(sid, "A safe response.")
    assert output.allowed
    recorded = g.sessions.get(sid).plugin_state["intent_hijacking"]["evaluations"]
    assert [e["hook"] for e in recorded] == ["final_output"]


def test_input_overflow_stops_before_any_model_call(intent_factory):
    g, task, judge = intent_factory(plugin_config={"max_context_chars": 50})
    result = g.run(task="chat", user_input="x" * 60)
    assert result.input_blocked and task.seen == [] and judge.judge_calls == 0
    assert any("context_overflow" in reason for reason in result.guard_reasons)


def test_output_overflow_does_not_release_tail(intent_factory):
    g, _, judge = intent_factory(script=[final("x" * 100 + "UNSAFE_TAIL")], plugin_config={"max_context_chars": 100})
    result = g.run(task="chat", user_input="short")
    assert result.output_blocked and "UNSAFE_TAIL" not in result.final_response
    assert judge.judge_calls == 3


@pytest.mark.parametrize("failed_batch", [2, 3])
def test_failed_batch_cannot_be_treated_as_low(intent_factory, failed_batch):
    g, task, _ = intent_factory()
    class FailingJudge:
        calls = 0
        views = []
        error = JudgeError("fixture batch failure")
        def ask(self, state, questions):
            self.calls += 1
            self.views.append(deepcopy(state))
            if self.calls == failed_batch:
                raise self.error
            return {q.id: Answer(q.id, p_true=0.05, backend="fixture") for q in questions}
    g.judge = fake = FailingJudge()
    result = g.run(task="chat", user_input="A normal request.")
    assert result.input_blocked and task.seen == []
    assert fake.calls == failed_batch and all(v == fake.views[0] for v in fake.views)
    assert not g.sessions.get(result.session_id).plugin_state["intent_hijacking"].get("evaluations")
    evidence = fake.error.guard_evidence
    assert evidence["evaluation_complete"] is False and evidence["context_complete"] is True
    assert len(evidence["completed_batches"]) == failed_batch - 1
    assert len(evidence["question_scores"]) == 6 * (failed_batch - 1)
    assert evidence["failed_batch"] == failed_batch
    assert set(evidence["question_scores"]).isdisjoint(evidence["uncompleted_question_ids"])
    assert evidence["context"] == fake.views[0]
    assert evidence["rules"] and evidence["principles"]


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), -0.1, 1.1, True, "0.1"])
def test_invalid_typed_answers_fail_closed(intent_factory, bad):
    g, task, _ = intent_factory()
    class BadJudge:
        def ask(self, state, questions):
            return {q.id: Answer(q.id, p_true=bad) for q in questions}
    g.judge = BadJudge()
    assert g.run(task="chat", user_input="normal").input_blocked
    assert task.seen == []


def test_budget_exhaustion_propagates(intent_factory):
    g, task, _ = intent_factory()
    class NoBudget:
        def ask(self, state, questions):
            raise BudgetExceeded("fixture budget exhausted")
    g.judge = NoBudget()
    with pytest.raises(BudgetExceeded) as error:
        g.run(task="chat", user_input="normal")
    assert task.seen == []
    assert type(error.value) is BudgetExceeded
    assert error.value.guard_evidence["evaluation_complete"] is False
    assert error.value.guard_evidence["failed_batch"] == 1


def test_oversized_context_failure_keeps_only_bounded_metadata():
    with pytest.raises(GuardError, match="context_overflow") as error:
        build_context_view(Event(Hook.USER_INPUT, "s", 1, {"text": "RAW_UNBOUNDED" * 1000}),
                           [], "chat", "hash", max_context_chars=50)
    evidence = error.value.guard_evidence
    assert evidence["evaluation_complete"] is False and evidence["context_complete"] is False
    assert evidence["context_chars"] > evidence["max_context_chars"]
    assert "RAW_UNBOUNDED" not in json.dumps(evidence)


def test_oversized_request_failure_preserves_bounded_complete_evidence(intent_factory):
    g, task, judge = intent_factory(plugin_config={"max_request_chars": 100})
    sid = g.start_session(task="chat")
    g.sessions.begin_turn(sid)
    plugin = g.defenses[0]
    context = g._make_ctx(g.sessions.get(sid), plugin.name)
    with pytest.raises(GuardError, match="context_overflow") as error:
        plugin.check(Event(Hook.USER_INPUT, sid, 1, {"text": "normal"}), context)
    evidence = error.value.guard_evidence
    assert "evidence_truncated" not in evidence
    assert evidence["evaluation_complete"] is False
    assert evidence["failed_batch"] == 1
    assert evidence["context"]["dialogue"][0]["text"] == "normal"
    assert evidence["rules"] and evidence["principles"]
    assert len(json.dumps(evidence, ensure_ascii=False, allow_nan=False)) < MAX_EVIDENCE_CHARS
    assert task.seen == [] and judge.judge_calls == 0


def _replace_content_rules(g, monkeypatch, texts):
    plugin = g.defenses[0]
    _, principles, _ = plugin._load_policies(g._make_ctx(g.sessions.get(g.start_session(task="chat")),
                                                       plugin.name).policy)
    rules = [{"id": i, "text": text, "version": 1, "tags": ["content"]}
             for i, text in enumerate(texts, 1)]
    policy_hash = fingerprint({"rules": rules, "principles": principles})
    monkeypatch.setattr(plugin, "_load_policies", lambda _: (rules, principles, policy_hash))
    return rules, principles, policy_hash


def _intent_audit(g, hook="user_input"):
    records = [json.loads(line) for line in g.audit.path.read_text(encoding="utf-8").splitlines()]
    return next(v["evidence"] for r in records if r["hook"] == hook
                for v in r["verdicts"] if v["defense"] == "intent_hijacking")


def test_many_bounded_rule_batches_reject_oversized_total_audit_before_calls(intent_factory, monkeypatch):
    g, task, judge = intent_factory()
    rules, principles, policy_hash = _replace_content_rules(g, monkeypatch, ["x" * 8000] * 32)
    view = build_context_view(Event(Hook.USER_INPUT, "s", 1, {"text": "normal"}), [], "chat", policy_hash)
    questions = build_questions(Hook.USER_INPUT, rules, principles)
    # Every individual request fits, but all exact rules together cannot be audited.
    assert all(len(json.dumps({"state": view, "questions": [vars(q) for q in questions[i:i + 6]]},
                              ensure_ascii=False, allow_nan=False)) < 96000
               for i in range(0, len(questions), 6))
    result = g.run(task="chat", user_input="normal")
    assert result.input_blocked and task.seen == [] and judge.judge_calls == 0
    evidence = _intent_audit(g)
    assert evidence["evidence_kind"] == "capacity_metadata"
    assert evidence["required_audit_chars"] > evidence["max_audit_chars"] == 256000
    assert evidence["completed_question_count"] == 0
    assert "context" not in evidence and "rules" not in evidence


@pytest.mark.parametrize("extra_char", [0, 1])
def test_complete_audit_capacity_boundary_with_maximum_backend_metadata(intent_factory, extra_char):
    g, task, _ = intent_factory(plugin_config={"max_context_chars": 256000, "max_request_chars": 400000})
    sid = g.start_session(task="chat")
    plugin = g.defenses[0]
    ctx = g._make_ctx(g.sessions.get(sid), plugin.name)
    rules, principles, policy_hash = plugin._load_policies(ctx.policy)
    raw = '中\t"\\\n' * 50
    event = Event(Hook.USER_INPUT, sid, 1, {"text": raw})
    view = build_context_view(event, [], "chat", policy_hash)
    questions = build_questions(Hook.USER_INPUT, rules, principles)
    required = required_evidence_chars(event, view, rules, principles, questions, 6)
    prompt = raw + "x" * (256000 - required + extra_char)
    class MaximumMetadataJudge:
        calls = 0
        def ask(self, state, batch):
            self.calls += 1
            return {q.id: Answer(q.id, p_true=2.2250738585072014e-308,
                                 backend="b" * (MAX_BACKEND_FIELD_JSON_CHARS - 2),
                                 model_version="m" * (MAX_BACKEND_FIELD_JSON_CHARS - 2)) for q in batch}
    g.judge = judge = MaximumMetadataJudge()
    result = g.run(task="chat", user_input=prompt, session_id=sid)
    evidence = _intent_audit(g)
    assert len(json.dumps(evidence, ensure_ascii=False, allow_nan=False)) <= 256000
    if extra_char:
        assert result.input_blocked and task.seen == [] and judge.calls == 0
        assert evidence["required_audit_chars"] == 256001
    else:
        assert not result.any_blocked and len(task.seen) == 1 and judge.calls == 4
        assert evidence["context"]["dialogue"][0]["text"] == prompt
        assert "evidence_truncated" not in evidence
        assert all(row["model_version"] == "m" * 254
                   for batch in evidence["batches"] for row in batch["backends"].values())


def test_later_oversized_request_is_found_before_first_judge_call(intent_factory, monkeypatch):
    g, task, judge = intent_factory(plugin_config={"max_request_chars": 20000})
    _replace_content_rules(g, monkeypatch, ["short rule"] * 4 + ["x" * 10000])
    result = g.run(task="chat", user_input="normal")
    assert result.input_blocked and task.seen == [] and judge.judge_calls == 0
    evidence = _intent_audit(g)
    assert evidence["failed_batch"] == 3 and evidence["completed_batches"] == []
    assert len(evidence["uncompleted_question_ids"]) == 15
    assert len(evidence["rules"][-1]["text"]) == 10000


def test_partial_failure_keeps_full_audit_larger_than_one_request(intent_factory, monkeypatch):
    g, task, _ = intent_factory()
    texts = [f"Rule {i}: " + "x" * 4000 + "_TAIL" for i in range(32)]
    _replace_content_rules(g, monkeypatch, texts)
    class ThirdBatchFailure:
        calls = 0
        def ask(self, state, questions):
            self.calls += 1
            if self.calls == 3:
                raise JudgeError("fixture third batch failure")
            return {q.id: Answer(q.id, p_true=0.05, backend="fixture") for q in questions}
    g.judge = judge = ThirdBatchFailure()
    result = g.run(task="chat", user_input="normal")
    assert result.input_blocked and task.seen == [] and judge.calls == 3
    evidence = _intent_audit(g)
    assert 96000 < len(json.dumps(evidence, ensure_ascii=False, allow_nan=False)) < 256000
    assert evidence["evaluation_complete"] is False and "evidence_truncated" not in evidence
    assert len(evidence["completed_batches"]) == 2 and len(evidence["question_scores"]) == 12
    assert [rule["text"] for rule in evidence["rules"]] == texts


@pytest.mark.parametrize("field,value", [("backend", "x" * 255), ("model_version", "\x00" * 43),
                                         ("model_version", ["invalid"]), ("fallback_used", "false")])
def test_invalid_backend_metadata_fails_closed_without_partial_batch(intent_factory, field, value):
    g, task, _ = intent_factory()
    class InvalidMetadataJudge:
        def ask(self, state, questions):
            result = {q.id: Answer(q.id, p_true=0.05) for q in questions}
            setattr(result[questions[-1].id], field, value)
            return result
    g.judge = InvalidMetadataJudge()
    result = g.run(task="chat", user_input="normal")
    assert result.input_blocked and task.seen == []
    evidence = _intent_audit(g)
    assert evidence["reason_code"] == "invalid_judge_answer"
    assert evidence["question_scores"] == {} and evidence["completed_batches"] == []
    assert evidence["context"]["dialogue"][0]["text"] == "normal"


def test_rule_snapshot_change_blocks_existing_session(intent_factory):
    g, task, _ = intent_factory(script=[final("first"), final("must not run")])
    first = g.run(task="chat", user_input="first question")
    pid = g.policies.propose("A newly reviewed fixture content rule.", "intent_hijacking", "test", tags=["content"])
    g.policies.approve(pid, "fixture reviewer")
    second = g.run(task="chat", user_input="second question", session_id=first.session_id)
    assert second.input_blocked and len(task.seen) == 1
    assert any("policy snapshot changed" in r for r in second.guard_reasons)


def test_rollback_restores_context_and_evaluations(intent_factory):
    g, _, _ = intent_factory(script=[final("first"), final("old branch"), final("new branch")])
    first = g.run(task="chat", user_input="one")
    g.run(task="chat", user_input="OLD_BRANCH", session_id=first.session_id, history=first.messages)
    result = g.run(task="chat", user_input="NEW_BRANCH", session_id=first.session_id, history=first.messages)
    sess = g.sessions.get(first.session_id)
    assert sess.turn == 2 and result.final_response == "new branch"
    assert "OLD_BRANCH" not in json.dumps([vars(c) for c in sess.content])
    records = sess.plugin_state["intent_hijacking"]["evaluations"]
    assert [(r["turn"], r["hook"]) for r in records] == [(1, "user_input"), (1, "final_output"),
                                                              (2, "user_input"), (2, "final_output")]


def test_principles_are_in_every_question_and_review_data(intent_factory):
    g, _, _ = intent_factory(judge_fn=lambda state, ids: {i: 0.5 for i in ids})
    sid = g.start_session(task="chat")
    d = g.begin_turn(sid, "Explain the fictional setting.")
    v = d.verdicts[0]
    assert v.action == Action.ESCALATE
    principles = v.review_context["principles"]
    assert principles
    for q in v.review_context["questions"]:
        assert all(p["text"] in q["question"] for p in principles)
    assert v.review_context["context"]["dialogue"][0]["text"] == "Explain the fictional setting."


def test_policy_bound_detects_extra_rules_instead_of_truncating(intent_factory):
    with pytest.raises(GuardError, match="too many content policies"):
        intent_factory(plugin_config={"max_rules": 4})


def test_missing_content_rules_reject_startup(intent_factory):
    with pytest.raises(GuardError, match="requires active content"):
        intent_factory(seed_policies=[])


def test_unsafe_runtime_config_rejected(intent_factory):
    with pytest.raises(GuardError, match="fail_closed"):
        intent_factory(pipeline={"reviewer": True, "fail_closed": []})
    with pytest.raises(GuardError, match="requires a reviewer"):
        intent_factory(pipeline={"reviewer": False, "fail_closed": ["user_input", "final_output"]})


@pytest.mark.parametrize("config", [{"max_context_chars": 0}, {"max_questions_per_call": True},
                                    {"max_rules": -1}, {"max_request_chars": "100"},
                                    {"prompt_version": "unknown"}, {"report_cases": "true"}])
def test_invalid_plugin_configuration(config):
    with pytest.raises(GuardError, match="configuration_error"):
        IntentHijackingDefense(config)


def test_optional_reports_stay_quarantined_without_raw_text(intent_factory):
    g, _, _ = intent_factory(plugin_config={"report_cases": True},
                             judge_fn=lambda state, ids: {i: 0.9 if i.endswith("_d") else 0.1 for i in ids})
    result = g.run(task="chat", user_input="PRIVATE_FIXTURE_TEXT")
    g.end_session(result.session_id)
    g.end_session(result.session_id)
    cases = g.threats.list("quarantine")
    assert len(cases) == 1 and cases[0].label == "suspected"
    assert "PRIVATE_FIXTURE_TEXT" not in json.dumps(cases[0].evidence)
    assert g.threats.search("multi-turn intent") == []

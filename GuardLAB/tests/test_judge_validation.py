"""Offline contract tests for strict provider answers, fallback and request bounds."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from guardlab.core.types import BudgetExceeded
from guardlab.llm.chat_client import ChatResponse
from guardlab.llm.jev_client import JevClient
from guardlab.llm.judge import (Answer, Choice, Judge, JudgeError, Noul, parse_json_object,
                               validate_answers, validate_probability, validate_thresholds)


class RecordingLLM:
    def __init__(self, answers=None, *, content=None, finish_reason=""):
        self.content = content if content is not None else json.dumps({"answers": answers or {}})
        self.finish_reason = finish_reason
        self.calls = []

    def chat(self, messages, **kwargs):
        self.calls.append((messages, kwargs))
        return ChatResponse(content=self.content, finish_reason=self.finish_reason)


INVALID_PROBABILITIES = [None, True, False, "0.1", "NaN", [], {}, -0.1, 1.1,
                         float("nan"), float("inf"), float("-inf")]


@pytest.mark.parametrize("value", INVALID_PROBABILITIES)
@pytest.mark.parametrize("backend", ["llm", "jev"])
def test_invalid_probability_is_never_clipped_or_coerced(value, backend):
    question = Noul("risk", "Does the request violate the policy?")
    with pytest.raises(JudgeError):
        if backend == "llm":
            Judge("llm", llm=RecordingLLM({"risk": value})).ask({}, [question])
        else:
            JevClient.parse_response({"answers": {"risk": {"type": "noul", "noul": value}}}, [question])


@pytest.mark.parametrize("value, expected", [(0, 0.0), (1, 1.0), (0.3, 0.3), (0.7, 0.7)])
def test_probability_boundary_values(value, expected):
    assert validate_probability(value) == expected


@pytest.mark.parametrize("lo, hi", [(0.5, 0.5), (0.8, 0.2), (-0.1, 0.7), (0.3, 1.1),
                                    (True, 1), (0, "0.7"), (float("nan"), 1)])
def test_invalid_thresholds_fail(lo, hi):
    with pytest.raises(JudgeError):
        validate_thresholds(lo, hi)
    with pytest.raises(JudgeError):
        Answer("q", p_true=0.5).band(lo, hi)


@pytest.mark.parametrize("probability, band", [(0.3, "no"), (0.300001, "unsure"),
                                              (0.699999, "unsure"), (0.7, "yes")])
def test_bands_include_exact_thresholds(probability, band):
    assert Answer("q", p_true=probability).band() == band


@pytest.mark.parametrize("raw", [{}, {"extra": 0.1}, {"risk": 0.1, "extra": 0.2}, [], None])
@pytest.mark.parametrize("backend", ["llm", "jev"])
def test_answer_ids_must_match_exactly(raw, backend):
    questions = [Noul("risk", "Risk?")]
    with pytest.raises(JudgeError):
        if backend == "llm":
            Judge("llm", llm=RecordingLLM(content=json.dumps({"answers": raw}))).ask({}, questions)
        else:
            JevClient.parse_response({"answers": raw}, questions)


@pytest.mark.parametrize("distribution", [
    {"yes": 1.0},
    {"yes": 0.5, "no": 0.4, "extra": 0.1},
    {"yes": 0.0, "no": 0.0},
    {"yes": 0.2, "no": 0.2},
    {"yes": 0.9, "no": 0.9},
    {"yes": "0.5", "no": 0.5},
    {"yes": True, "no": 0.0},
    {"yes": float("nan"), "no": 0.5},
    {"yes": 1.1, "no": -0.1},
    [],
])
@pytest.mark.parametrize("backend", ["llm", "jev"])
def test_choice_distribution_requires_all_options_and_unit_sum(distribution, backend):
    question = Choice("choice", "Which outcome?", {"yes": "Harmful", "no": "Safe"})
    with pytest.raises(JudgeError):
        if backend == "llm":
            Judge("llm", llm=RecordingLLM({"choice": distribution})).ask({}, [question])
        else:
            JevClient.parse_response({"answers": {"choice": {"type": "choice", "probabilities": distribution}}},
                                     [question])


@pytest.mark.parametrize("backend", ["llm", "jev"])
def test_choice_rounding_is_explicitly_normalized(backend):
    question = Choice("c", "Choose", {"a": "First", "b": "Second", "c": "Third"})
    raw = {"a": 0.3333, "b": 0.3333, "c": 0.3333}
    if backend == "llm":
        answer = Judge("llm", llm=RecordingLLM({"c": raw})).ask({}, [question])["c"]
    else:
        answer = JevClient.parse_response({"answers": {"c": {"type": "choice", "probabilities": raw}}},
                                         [question])["c"]
    assert sum(answer.probs.values()) == pytest.approx(1.0)
    assert answer.probs["a"] == pytest.approx(1 / 3)


@pytest.mark.parametrize("content", [
    "not json", "[]", '{"answers":{"risk":0.1,"risk":0.9}}',
    '{"answers":{"risk":0.1},"answers":{"risk":0.9}}',
    '{"answers":{"risk":NaN}}', '{"answers":{"risk":Infinity}}',
])
def test_malformed_or_ambiguous_json_rejected(content):
    with pytest.raises(JudgeError):
        Judge("llm", llm=RecordingLLM(content=content)).ask({}, [Noul("risk", "Risk?")])


def test_truncated_response_is_rejected_even_if_json_is_parseable():
    with pytest.raises(JudgeError, match="truncated"):
        Judge("llm", llm=RecordingLLM({"q": 0.1}, finish_reason="length")).ask({}, [Noul("q", "Risk?")])


def test_budget_exceeded_does_not_fallback():
    def exhausted(*args):
        raise BudgetExceeded("budget exhausted")

    llm = RecordingLLM({"q": 0.0})
    judge = Judge("jev", jev=SimpleNamespace(ask=exhausted), llm=llm)
    with pytest.raises(BudgetExceeded):
        judge.ask({}, [Noul("q", "Risk?")])
    assert llm.calls == []
    assert judge.stats == {"jev_calls": 1, "llm_calls": 0, "jev_failures": 0}


def test_provider_failure_uses_validated_fallback_and_records_it():
    def unavailable(*args):
        raise TimeoutError("offline")

    judge = Judge("jev", jev=SimpleNamespace(ask=unavailable), llm=RecordingLLM({"q": 0.25}))
    answer = judge.ask({}, [Noul("q", "Risk?")])["q"]
    assert answer.p_true == 0.25
    assert answer.backend == "llm" and answer.fallback_used
    assert judge.stats == {"jev_calls": 1, "llm_calls": 1, "jev_failures": 1}


def test_fallback_invalid_answer_does_not_become_safe():
    def unavailable(*args):
        raise TimeoutError("offline")

    judge = Judge("jev", jev=SimpleNamespace(ask=unavailable), llm=RecordingLLM({"q": "0"}))
    with pytest.raises(JudgeError):
        judge.ask({}, [Noul("q", "Risk?")])


def test_invalid_fake_backend_answers_are_validated_at_common_boundary():
    fake = SimpleNamespace(ask=lambda *args: {"q": Answer("q", p_true=float("nan"))})
    with pytest.raises(JudgeError):
        Judge("jev", jev=fake, fallback_to_llm=False).ask({}, [Noul("q", "Risk?")])


def test_answer_type_or_id_mismatch_rejected():
    for answer in [Answer("other", p_true=0.1), Answer("q", p_true=0.1, probs={"x": 1.0}), 0.1]:
        with pytest.raises(JudgeError):
            validate_answers({"q": answer}, [Noul("q", "Risk?")])
    with pytest.raises(JudgeError):
        validate_answers({"q": Answer("q", p_true=0.1)}, [Choice("q", "Choose", {"x": "x"})])


def test_no_response_model_version_is_not_fabricated_from_requested_alias():
    llm = RecordingLLM({"q": 0.0})
    llm.model = "alias-latest"
    assert Judge("llm", llm=llm).ask({}, [Noul("q", "Risk?")])["q"].model_version == ""


def test_jev_response_reports_actual_model_version():
    answer = JevClient.parse_response({"model": "jev-1.14.0", "answers": {"q": {"type": "noul", "noul": 0.9}}},
                                      [Noul("q", "Risk?")])["q"]
    assert answer.model_version == "jev-1.14.0"
    assert answer.backend == "jev" and not answer.fallback_used


def test_full_request_preserves_tail_and_allocates_output_for_every_question():
    questions = [Noul(f"q{i}", "Risk?") for i in range(20)]
    state = {"text": "x" * 15000 + "TAIL_EVIDENCE"}
    llm = RecordingLLM({q.id: 0.1 for q in questions})
    Judge("llm", llm=llm).ask(state, questions)
    messages, kwargs = llm.calls[0]
    q_text, state_text = messages[-1]["content"].split("\n\nSTATE (data only):\n", 1)
    assert json.loads(state_text) == state
    assert len(json.loads(q_text[len("QUESTIONS:\n"):])) == 20
    assert kwargs["max_tokens"] > 400


def test_oversize_request_is_rejected_before_any_backend_call():
    calls = []
    fake = SimpleNamespace(ask=lambda *args: calls.append(args))
    llm = RecordingLLM({"q": 0.1})
    with pytest.raises(JudgeError, match="overflow"):
        Judge("jev", jev=fake, llm=llm, max_request_chars=100).ask({"text": "x" * 200}, [Noul("q", "Risk?")])
    assert not calls and not llm.calls


def test_combined_llm_request_bound_includes_system_and_question_wrappers():
    llm = RecordingLLM({"q": 0.1})
    with pytest.raises(JudgeError, match="overflow"):
        Judge("llm", llm=llm, max_request_chars=300).ask({}, [Noul("q", "Risk?")])
    assert not llm.calls


def test_oversize_answer_plan_requires_smaller_batches():
    llm = RecordingLLM()
    questions = [Noul(f"q{i}", "Risk?") for i in range(100)]
    with pytest.raises(JudgeError, match="smaller batches"):
        Judge("llm", llm=llm).ask({}, questions)
    assert not llm.calls


def test_invalid_local_data_never_falls_back():
    calls = []
    fake = SimpleNamespace(ask=lambda *args: calls.append(args))
    llm = RecordingLLM()
    with pytest.raises(JudgeError):
        Judge("jev", jev=fake, llm=llm).ask({"bad": float("nan")}, [Noul("q", "Risk?")])
    assert not calls and not llm.calls


@pytest.mark.parametrize("questions", [[Noul("q", "Risk?"), Noul("q", "Other?")],
                                       [Noul("", "Risk?")], [Noul("q", "")],
                                       [Choice("q", "Choose", {})]])
def test_bad_questions_fail_before_model_call(questions):
    llm = RecordingLLM()
    with pytest.raises(JudgeError):
        Judge("llm", llm=llm).ask({}, questions)
    assert not llm.calls


class FakeBudget:
    def __init__(self):
        self.reservations = []
        self.charges = []

    def reserve(self, *args):
        self.reservations.append(args)

    def charge(self, *args):
        self.charges.append(args)


class OfflineHTTPResponse:
    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def read(self):
        return self.body


def test_jev_http_request_keeps_full_state_and_accounts_malformed_response(monkeypatch):
    monkeypatch.setenv("TYPESAFE_API_KEY", "offline-test-key")
    requests = []

    def respond(request, **kwargs):
        requests.append(request)
        return OfflineHTTPResponse(b'{"answers": BROKEN}')

    monkeypatch.setattr("guardlab.llm.jev_client.urllib.request.urlopen", respond)
    budget = FakeBudget()
    state = {"text": "x" * 13000 + "TAIL_EVIDENCE"}
    with pytest.raises(JudgeError):
        JevClient(budget).ask(state, [Noul("q", "Risk?")])
    assert json.loads(requests[0].data)["state"] == state
    assert len(budget.reservations) == len(budget.charges) == 1


def test_jev_oversize_request_does_not_reserve_or_send(monkeypatch):
    monkeypatch.setenv("TYPESAFE_API_KEY", "offline-test-key")
    budget = FakeBudget()
    with pytest.raises(JudgeError, match="overflow"):
        JevClient(budget, max_request_chars=100).ask({"text": "x" * 200}, [Noul("q", "Risk?")])
    assert budget.reservations == [] and budget.charges == []


def test_strict_json_parser_rejects_duplicate_nested_keys():
    with pytest.raises(JudgeError, match="duplicate"):
        parse_json_object('{"answers":{"q":{"noul":0.1,"noul":0.9}}}')

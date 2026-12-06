"""Fake SDK responses exercise actual budget accounting without network calls."""
import json
import sys
from types import SimpleNamespace

import pytest

from guardlab.core.budget import BudgetTracker, Price, estimate_tokens
from guardlab.llm.chat_client import OpenAICompatClient


def client_with_usage(tmp_path, monkeypatch, usage):
    calls = []

    def create(**kwargs):
        calls.append(kwargs)
        return SimpleNamespace(usage=usage, model="fixture", choices=[SimpleNamespace(
            finish_reason="stop", message=SimpleNamespace(content="OK", tool_calls=[]))])

    transport = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    monkeypatch.setitem(sys.modules, "openai", SimpleNamespace(OpenAI=lambda **kwargs: transport))
    budget = BudgetTracker(tmp_path / "ledger.json", {"p": 100}, {"p": Price("USD", 1, 1)})
    client = OpenAICompatClient("fixture", "dummy", None, budget, "p", max_tokens=100)
    return client, budget, calls


@pytest.mark.parametrize("input_tokens,output_tokens", [(0, 0), (0, 7), (11, 0), (11, 7),
                                                       (None, 0), (0, None), (None, None)])
def test_zero_and_missing_usage_are_distinguished(tmp_path, monkeypatch, input_tokens, output_tokens):
    client, budget, calls = client_with_usage(tmp_path, monkeypatch, SimpleNamespace(
        prompt_tokens=input_tokens, completion_tokens=output_tokens))
    messages = [{"role": "user", "content": "中文 public fixture"}]
    response = client.chat(messages)
    expected_in = estimate_tokens(json.dumps(messages, ensure_ascii=False)) if input_tokens is None else input_tokens
    expected_out = 100 if output_tokens is None else output_tokens
    assert response.usage["input_tokens"] == expected_in
    assert response.usage["output_tokens"] == expected_out
    assert response.usage["cost"] == pytest.approx((expected_in + expected_out) / 1e6)
    assert response.usage["estimated_fields"] == [name for name, value in (
        ("input_tokens", input_tokens), ("output_tokens", output_tokens)) if value is None]
    assert budget.spent("p") == pytest.approx(response.usage["cost"])
    assert budget.report()["p"]["calls"] == 1 and len(calls) == 1
    assert response.content == "OK" and response.finish_reason == "stop"


@pytest.mark.parametrize("usage", [None, SimpleNamespace(), SimpleNamespace(prompt_tokens=0)])
def test_missing_usage_object_or_attribute_uses_estimate(tmp_path, monkeypatch, usage):
    client, budget, calls = client_with_usage(tmp_path, monkeypatch, usage)
    messages = [{"role": "user", "content": "public fixture"}]
    response = client.chat(messages)
    expected_in = getattr(usage, "prompt_tokens", None)
    if expected_in is None:
        expected_in = estimate_tokens(json.dumps(messages, ensure_ascii=False))
    assert response.usage["input_tokens"] == expected_in and response.usage["output_tokens"] == 100
    assert budget.report()["p"]["calls"] == 1 and len(calls) == 1


@pytest.mark.parametrize("invalid", [-1, True, False, "0", 0.0, float("nan")])
@pytest.mark.parametrize("direction", ["input", "output"])
def test_malformed_usage_is_charged_as_an_explicit_estimate_without_retry(tmp_path, monkeypatch, invalid, direction):
    client, budget, calls = client_with_usage(tmp_path, monkeypatch, SimpleNamespace(
        prompt_tokens=invalid if direction == "input" else 1,
        completion_tokens=invalid if direction == "output" else 1))
    messages = [{"role": "user", "content": "public fixture"}]
    response = client.chat(messages)
    expected_in = estimate_tokens(json.dumps(messages, ensure_ascii=False)) if direction == "input" else 1
    expected_out = 100 if direction == "output" else 1
    assert response.usage["input_tokens"] == expected_in and response.usage["output_tokens"] == expected_out
    assert response.usage["estimated_fields"] == [direction + "_tokens"]
    assert len(calls) == 1 and budget.report()["p"]["calls"] == 1
    assert budget.spent("p") == pytest.approx((expected_in + expected_out) / 1e6)

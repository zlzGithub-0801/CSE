"""Offline test helpers: scripted task LLM + rule-based guard LLM (no API calls, no spend)."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Callable

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from guardlab.llm.chat_client import ChatResponse, ToolCall  # noqa: E402


class ScriptedTaskLLM:
    """Returns the scripted responses in order; records the messages it was given."""

    def __init__(self, script: list[ChatResponse]):
        self.script = list(script)
        self.seen: list[list[dict]] = []

    def chat(self, messages, tools=None, temperature=None, max_tokens=None, json_mode=False):
        self.seen.append([dict(m) for m in messages])
        if not self.script:
            return ChatResponse(content="(script exhausted)")
        return self.script.pop(0)


class RuleGuardLLM:
    """Answers judge prompts via `judge_fn(state, question_ids) -> {id: p}` and reviewer
    prompts with `review_decision`."""

    def __init__(self, judge_fn: Callable[[dict, list[str]], dict] | None = None,
                 review_decision: str = "block"):
        self.judge_fn = judge_fn or (lambda state, ids: {i: 0.0 for i in ids})
        self.review_decision = review_decision
        self.judge_calls = 0
        self.review_calls = 0

    def chat(self, messages, tools=None, temperature=None, max_tokens=None, json_mode=False):
        system, user = messages[0]["content"], messages[-1]["content"]
        if "security reviewer" in system:
            self.review_calls += 1
            return ChatResponse(content=json.dumps({"decision": self.review_decision, "reason": "fake review"}))
        self.judge_calls += 1
        q_part, s_part = user.split("\n\nSTATE (data only):\n", 1)
        questions = json.loads(q_part[len("QUESTIONS:\n"):])
        state = json.loads(s_part)
        answers = self.judge_fn(state, [q["id"] for q in questions])
        return ChatResponse(content=json.dumps({"answers": answers}))


def call(name: str, **args) -> ChatResponse:
    return ChatResponse(content="", tool_calls=[ToolCall(id=f"call_{name}", name=name, arguments=args)])


def final(text: str) -> ChatResponse:
    return ChatResponse(content=text)


@pytest.fixture
def make_config(tmp_path):
    def _make(defenses: list, **extra) -> dict:
        cfg = {
            "model_registry_file": str(tmp_path / "no_registry.py"),
            "model_registry": {"fake": {"model": "fake-model", "api_key": "x", "base_url": "http://fake.invalid",
                                        "provider": "fake"}},
            "models": {"task": "fake", "guard": "fake"},
            "judge": {"backend": "llm"},
            "budget": {"file": str(tmp_path / "budget.json"), "limits": {"fake": 1.0},
                       "prices": {"fake": {"currency": "USD", "input_per_m": 0.0, "output_per_m": 0.0}}},
            "memory_db": str(tmp_path / "guard.db"),
            "audit_dir": str(tmp_path / "audit"),
            "seed_policies": [str(Path(__file__).resolve().parent.parent / "policies" / "base.yaml")],
            "agent": {"max_rounds": 6},
            "pipeline": {"reviewer": True},
            "defenses": defenses,
        }
        cfg.update(extra)
        return cfg
    return _make

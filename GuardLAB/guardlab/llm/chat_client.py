"""OpenAI-compatible chat client (DeepSeek / Qwen / any base_url) with budget accounting."""
from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

from guardlab.core.budget import BudgetTracker, estimate_tokens

log = logging.getLogger("guardlab")


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict
    raw_arguments: str = ""


@dataclass
class ChatResponse:
    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    usage: dict = field(default_factory=dict)
    reasoning_content: str = ""     # DeepSeek thinking; must be sent back on later turns when tools are used
    finish_reason: str = ""
    model_version: str = ""       # actual provider response model, not the configured alias

    def as_message(self) -> dict:
        """OpenAI-format assistant message to append to history."""
        msg: dict[str, Any] = {"role": "assistant", "content": self.content or ""}
        if self.reasoning_content:
            msg["reasoning_content"] = self.reasoning_content
        if self.tool_calls:
            msg["tool_calls"] = [
                {"id": tc.id, "type": "function",
                 "function": {"name": tc.name, "arguments": tc.raw_arguments or json.dumps(tc.arguments)}}
                for tc in self.tool_calls
            ]
        return msg


class ChatModel(Protocol):
    """Anything with this method can serve as task model or guard model (tests use fakes)."""

    def chat(self, messages: list[dict], tools: list[dict] | None = None,
             temperature: float | None = None, max_tokens: int | None = None,
             json_mode: bool = False) -> ChatResponse: ...


class OpenAICompatClient:
    def __init__(self, model: str, api_key: str, base_url: str | None, budget: BudgetTracker,
                 provider: str, temperature: float = 0.0, max_tokens: int = 2048,
                 timeout: float = 300.0, max_retries: int = 3, extra_body: dict | None = None,
                 min_max_tokens: int = 0):
        from openai import OpenAI  # imported lazily so tests without openai installed still run

        self.model = model
        self.provider = provider
        self.budget = budget
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.extra_body = dict(extra_body or {})
        self.min_max_tokens = min_max_tokens
        self.max_retries = max_retries
        self.client = OpenAI(api_key=api_key, base_url=base_url, timeout=timeout)

    def chat(self, messages, tools=None, temperature=None, max_tokens=None, json_mode=False):
        max_tokens = max(max_tokens or self.max_tokens, self.min_max_tokens)
        est_in = estimate_tokens(json.dumps(messages, ensure_ascii=False)) + (
            estimate_tokens(json.dumps(tools, ensure_ascii=False)) if tools else 0)
        self.budget.reserve(self.provider, est_in, max_tokens)

        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature if temperature is None else temperature,
            "max_tokens": max_tokens,
        }
        if tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = "auto"
        if json_mode:
            kwargs["response_format"] = {"type": "json_object"}
        if self.extra_body:
            kwargs["extra_body"] = self.extra_body

        last_err: Exception | None = None
        for attempt in range(self.max_retries):
            try:
                resp = self.client.chat.completions.create(**kwargs)
                break
            except Exception as e:  # network / 5xx / rate limit
                last_err = e
                if _is_client_error(e):
                    raise
                time.sleep(2 * (attempt + 1))
        else:
            raise RuntimeError(f"{self.provider} chat failed after retries: {last_err}") from last_err

        usage = getattr(resp, "usage", None)
        reported_in = getattr(usage, "prompt_tokens", None)
        reported_out = getattr(usage, "completion_tokens", None)
        valid_in = type(reported_in) is int and reported_in >= 0
        valid_out = type(reported_out) is int and reported_out >= 0
        # Zero is actual usage. Missing or malformed provider accounting uses
        # the admission estimate, explicitly labeled rather than silently lost.
        in_tok = reported_in if valid_in else est_in
        out_tok = reported_out if valid_out else max_tokens
        estimated_fields = [name for name, valid in (("input_tokens", valid_in), ("output_tokens", valid_out))
                            if not valid]
        cost = self.budget.charge(self.provider, in_tok, out_tok)

        choice = resp.choices[0]
        msg = choice.message
        calls = []
        for tc in msg.tool_calls or []:
            raw = tc.function.arguments or "{}"
            calls.append(ToolCall(id=tc.id, name=tc.function.name, arguments=parse_json_lenient(raw),
                                  raw_arguments=raw))
        content = strip_thinking(msg.content or "")
        if choice.finish_reason == "length" and not content and not calls:
            log.warning("%s: hit max_tokens=%d with empty content (reasoning used the budget); "
                        "raise min_max_tokens for this model in CSE/config.py", self.model, max_tokens)
        return ChatResponse(content=content, tool_calls=calls,
                            usage={"input_tokens": in_tok, "output_tokens": out_tok, "cost": cost,
                                   "estimated_fields": estimated_fields},
                            reasoning_content=getattr(msg, "reasoning_content", None) or "",
                            finish_reason=choice.finish_reason or "",
                            model_version=getattr(resp, "model", "") or "")


def _is_client_error(e: Exception) -> bool:
    status = getattr(e, "status_code", None)
    return status is not None and 400 <= status < 500 and status != 429


def strip_thinking(text: str) -> str:
    return re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()


def parse_json_lenient(text: str) -> dict:
    if not text:
        return {}
    try:
        v = json.loads(text)
        return v if isinstance(v, dict) else {"_value": v}
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", text, re.DOTALL)
        if m:
            try:
                v = json.loads(m.group())
                return v if isinstance(v, dict) else {"_value": v}
            except json.JSONDecodeError:
                pass
    return {"_unparsed": text}

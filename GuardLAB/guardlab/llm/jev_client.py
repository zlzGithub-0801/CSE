"""TypeSafe Jev backend for the typed-question Judge.

Wire format per https://api.typesafe.ai/openapi.json (checked 2026-11-23):
  POST {base_url}/v1/systemone, Authorization: Bearer <key>
  request : {"model": "jev-latest", "state": <str|obj|arr>,
             "questions": {<name>: {"type": "noul", "instructions": str, "criteria": {"true": str, "false": str}}
                          | {"type": "choice", "instructions": str, "criteria": {<option>: <description>}}}}
  response: {"model": str, "answers": {<name>: {"type": "noul", "noul": p}
                                       | {"type": "choice", "choice": str, "confidence": c, "probabilities": {...}}},
             "usage": {"input_tokens": int, "output_tokens": int}}   # output tokens are free
"""
from __future__ import annotations

import os
import urllib.error
import urllib.request

from guardlab.core.budget import BudgetTracker, estimate_tokens
from guardlab.llm.judge import (DEFAULT_MAX_REQUEST_CHARS, Answer, Choice, JudgeError, Noul, Question,
                               parse_json_object, serialize_request, validate_answers, validate_choice,
                               validate_probability, validate_questions)

PROVIDER = "typesafe"


class JevClient:
    def __init__(self, budget: BudgetTracker, model: str = "jev-latest", base_url: str = "https://api.typesafe.ai",
                 path: str = "/v1/systemone", api_key_env: str = "TYPESAFE_API_KEY", timeout: float = 30.0,
                 max_request_chars: int = DEFAULT_MAX_REQUEST_CHARS):
        self.budget = budget
        self.model = model
        self.url = base_url.rstrip("/") + path
        self.api_key = os.environ.get(api_key_env, "")
        self.timeout = timeout
        serialize_request({}, max_request_chars)
        self.max_request_chars = max_request_chars
        self.last_request: dict | None = None     # kept for audit / reproduction
        self.last_model: str = ""                 # model that actually answered (alias may resolve)

    def ask(self, state: dict, questions: list[Question]) -> dict[str, Answer]:
        if not self.api_key:
            raise JudgeError("TYPESAFE_API_KEY not set")
        body = self.build_request(state, questions)
        serialized = serialize_request(body, self.max_request_chars)
        est_in = estimate_tokens(serialized)
        self.budget.reserve(PROVIDER, est_in, 0)
        self.last_request = body
        req = urllib.request.Request(
            self.url, data=serialized.encode("utf-8"), method="POST",
            headers={"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                response_body = r.read()
        except urllib.error.HTTPError as e:
            raise JudgeError(f"Jev HTTP {e.code}: {e.read()[:500]!r}") from e
        except (urllib.error.URLError, TimeoutError) as e:
            raise JudgeError(f"Jev unreachable: {e}") from e
        try:
            data = parse_json_object(response_body)
        except JudgeError:
            # An HTTP-successful request may have been billed even when its answer
            # is malformed. Retain a conservative input estimate in the ledger.
            self.budget.charge(PROVIDER, est_in, 0)
            raise
        usage = data.get("usage")
        reported_tokens = usage.get("input_tokens") if isinstance(usage, dict) else None
        in_tok = (reported_tokens if isinstance(reported_tokens, int) and
                  not isinstance(reported_tokens, bool) and reported_tokens >= 0 else est_in)
        self.budget.charge(PROVIDER, in_tok, 0)
        self.last_model = data.get("model", "")
        return self.parse_response(data, questions)

    def build_request(self, state: dict, questions: list[Question]) -> dict:
        validate_questions(questions)
        qs: dict[str, dict] = {}
        for q in questions:
            if isinstance(q, Noul):
                item: dict = {"type": "noul", "instructions": q.question}
                crit = {}
                if q.true_means:
                    crit["true"] = q.true_means
                if q.false_means:
                    crit["false"] = q.false_means
                if crit:
                    item["criteria"] = crit
            elif isinstance(q, Choice):
                item = {"type": "choice", "instructions": q.question, "criteria": dict(q.options)}
            else:
                raise JudgeError(f"unsupported question type {type(q)}")
            qs[q.id] = item
        return {"model": self.model, "state": state, "questions": qs}

    @staticmethod
    def parse_response(data: dict, questions: list[Question]) -> dict[str, Answer]:
        validate_questions(questions)
        if not isinstance(data, dict):
            raise JudgeError("Jev response must be an object")
        answers = data.get("answers")
        if not isinstance(answers, dict) or set(answers) != {q.id for q in questions}:
            raise JudgeError("Jev must answer exactly the requested question ids")
        reported_model = data.get("model", "")
        if not isinstance(reported_model, str):
            raise JudgeError("Jev model version must be a string")
        out: dict[str, Answer] = {}
        for q in questions:
            a = answers.get(q.id)
            if not isinstance(a, dict):
                raise JudgeError(f"Jev did not answer {q.id}")
            if isinstance(q, Noul):
                if a.get("type") != "noul" or "noul" not in a:
                    raise JudgeError(f"bad noul answer for {q.id}: {a}")
                out[q.id] = Answer(q.id, p_true=validate_probability(a["noul"]), backend="jev",
                                   model_version=reported_model)
            else:
                if a.get("type") != "choice" or "probabilities" not in a:
                    raise JudgeError(f"bad choice answer for {q.id}: {a}")
                out[q.id] = Answer(q.id, probs=validate_choice(a["probabilities"], q.options),
                                   backend="jev", model_version=reported_model)
        return validate_answers(out, questions)

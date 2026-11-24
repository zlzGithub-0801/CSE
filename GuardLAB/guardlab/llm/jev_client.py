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

import json
import os
import urllib.error
import urllib.request

from guardlab.core.budget import BudgetTracker, estimate_tokens
from guardlab.llm.judge import Answer, Choice, JudgeError, Noul, Question

PROVIDER = "typesafe"


class JevClient:
    def __init__(self, budget: BudgetTracker, model: str = "jev-latest", base_url: str = "https://api.typesafe.ai",
                 path: str = "/v1/systemone", api_key_env: str = "TYPESAFE_API_KEY", timeout: float = 30.0):
        self.budget = budget
        self.model = model
        self.url = base_url.rstrip("/") + path
        self.api_key = os.environ.get(api_key_env, "")
        self.timeout = timeout
        self.last_request: dict | None = None     # kept for audit / reproduction
        self.last_model: str = ""                 # model that actually answered (alias may resolve)

    def ask(self, state: dict, questions: list[Question]) -> dict[str, Answer]:
        if not self.api_key:
            raise JudgeError("TYPESAFE_API_KEY not set")
        body = self.build_request(state, questions)
        est_in = estimate_tokens(json.dumps(body, ensure_ascii=False))
        self.budget.reserve(PROVIDER, est_in, 0)
        self.last_request = body
        req = urllib.request.Request(
            self.url, data=json.dumps(body, ensure_ascii=False).encode("utf-8"), method="POST",
            headers={"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                data = json.loads(r.read())
        except urllib.error.HTTPError as e:
            raise JudgeError(f"Jev HTTP {e.code}: {e.read()[:500]!r}") from e
        except (urllib.error.URLError, TimeoutError) as e:
            raise JudgeError(f"Jev unreachable: {e}") from e
        in_tok = (data.get("usage") or {}).get("input_tokens") or est_in
        self.budget.charge(PROVIDER, in_tok, 0)
        self.last_model = data.get("model", "")
        return self.parse_response(data, questions)

    def build_request(self, state: dict, questions: list[Question]) -> dict:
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
        answers = data.get("answers")
        if not isinstance(answers, dict):
            raise JudgeError(f"unexpected Jev response shape: {str(data)[:300]}")
        out: dict[str, Answer] = {}
        for q in questions:
            a = answers.get(q.id)
            if not isinstance(a, dict):
                raise JudgeError(f"Jev did not answer {q.id}")
            if isinstance(q, Noul):
                if a.get("type") != "noul" or "noul" not in a:
                    raise JudgeError(f"bad noul answer for {q.id}: {a}")
                out[q.id] = Answer(q.id, p_true=float(a["noul"]), backend="jev")
            else:
                if a.get("type") != "choice" or "probabilities" not in a:
                    raise JudgeError(f"bad choice answer for {q.id}: {a}")
                out[q.id] = Answer(q.id, probs={k: float(v) for k, v in a["probabilities"].items()}, backend="jev")
        return out
